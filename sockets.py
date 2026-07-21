"""SocketIO 실시간 채팅 이벤트.

스타터의 취약점(클라이언트가 보낸 data를 인증/검증 없이 broadcast)을 수정:
  - connect 시 세션 인증 확인(미인증 거부)
  - 서버가 sender를 세션에서 결정(신원 위조 방지)
  - 메시지 길이/내용 서버측 검증 + XSS 이스케이프
  - 사용자별 rate limit(스팸 방지)
  - 메시지 DB 영속화
"""
import time
from collections import defaultdict

from flask import session
from flask_socketio import SocketIO, emit, join_room, disconnect

from config import Config
from models import db, User, Message, dm_room

socketio = SocketIO()

# 사용자별 최근 전송 타임스탬프(간단한 슬라이딩 윈도우 rate limit)
_rate = defaultdict(list)
_WINDOW = 10       # 초
_MAX_MSG = 8       # 창 내 최대 메시지 수


def _authed_user():
    uid = session.get("user_id")
    if not uid:
        return None
    user = User.query.get(uid)
    if user is None or user.is_dormant:
        return None
    return user


def _rate_ok(uid: str) -> bool:
    now = time.time()
    window = [t for t in _rate[uid] if now - t < _WINDOW]
    window.append(now)
    _rate[uid] = window
    return len(window) <= _MAX_MSG


@socketio.on("connect")
def on_connect():
    # 미인증 소켓 연결 거부
    if _authed_user() is None:
        return False


@socketio.on("send_message")
def on_send_message(data):
    """전체 채팅. sender는 서버가 세션에서 결정한다."""
    user = _authed_user()
    if user is None:
        disconnect()
        return
    if not _rate_ok(user.id):
        emit("system", {"message": "메시지를 너무 빨리 보내고 있습니다."})
        return

    content = (data or {}).get("message", "")
    if not isinstance(content, str):
        return
    content = content.strip()
    if not content or len(content) > Config.MESSAGE_MAX:
        return

    msg = Message(sender_id=user.id, room="global", content=content)
    db.session.add(msg)
    db.session.commit()

    # 원문(raw)을 전송한다. XSS 방어는 "출력 시점 인코딩"으로 수행:
    #  - 클라이언트가 textContent로 렌더(chat.js) → HTML 미해석
    #  - 채팅 이력은 Jinja autoescape로 렌더(chat.html)
    # 입력을 미리 이스케이프해 저장/전송하면 이중 인코딩(&lt;)이 발생하므로 지양.
    emit("message", {
        "username": user.username,
        "message": content,
        "message_id": msg.id,
    }, broadcast=True)


@socketio.on("join_dm")
def on_join_dm(data):
    """1:1 채팅방 입장. 본인이 속한 방만 허용."""
    user = _authed_user()
    if user is None:
        disconnect()
        return
    other_id = (data or {}).get("other_id", "")
    other = User.query.get(other_id)
    if other is None or other.id == user.id:
        return
    room = dm_room(user.id, other.id)
    join_room(room)


@socketio.on("private_message")
def on_private_message(data):
    """1:1 메시지. 서버가 room 권한을 재검증한다."""
    user = _authed_user()
    if user is None:
        disconnect()
        return
    if not _rate_ok(user.id):
        emit("system", {"message": "메시지를 너무 빨리 보내고 있습니다."})
        return

    other_id = (data or {}).get("other_id", "")
    other = User.query.get(other_id)
    if other is None or other.id == user.id:
        return

    content = (data or {}).get("message", "")
    if not isinstance(content, str):
        return
    content = content.strip()
    if not content or len(content) > Config.MESSAGE_MAX:
        return

    room = dm_room(user.id, other.id)
    msg = Message(sender_id=user.id, room=room, receiver_id=other.id, content=content)
    db.session.add(msg)
    db.session.commit()

    emit("private_message", {
        "sender_id": user.id,
        "username": user.username,
        "message": content,   # 출력 시점 인코딩(textContent/Jinja)으로 XSS 방어
        "message_id": msg.id,
    }, room=room)
