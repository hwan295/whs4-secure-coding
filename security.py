"""보안 유틸리티: 접근제어 데코레이터, 보안 헤더, 파일 업로드 검증.

각 통제는 Phase 4 보안 문서의 항목과 1:1로 대응한다.
"""
import os
import imghdr
from functools import wraps

from flask import session, redirect, url_for, flash, abort, g
from werkzeug.utils import secure_filename

from models import User


def current_user():
    """세션의 user_id로 현재 사용자 조회. 요청 컨텍스트 내 캐시."""
    if "user_id" not in session:
        return None
    if not hasattr(g, "_current_user"):
        g._current_user = User.query.get(session["user_id"])
    return g._current_user


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user = current_user()
        if user is None:
            flash("로그인이 필요합니다.")
            return redirect(url_for("login"))
        if user.is_dormant:
            # 휴면 계정은 세션을 파기하고 접근 차단
            session.clear()
            flash("휴면 처리된 계정입니다. 관리자에게 문의하세요.")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user = current_user()
        if user is None:
            return redirect(url_for("login"))
        if not user.is_admin:
            abort(403)
        return view(*args, **kwargs)
    return wrapped


def apply_security_headers(response):
    """모든 응답에 보안 헤더 부여."""
    # 인라인 스크립트 미사용 + socket.io를 로컬 vendoring → script-src는 'self'만 허용.
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "connect-src 'self' ws: wss:; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    return response


# --- 파일 업로드 검증 ---
def _detect_image_type(stream):
    """매직 바이트로 실제 이미지 형식 판별(확장자 위조 방지)."""
    header = stream.read(512)
    stream.seek(0)
    fmt = imghdr.what(None, header)
    if fmt == "jpeg":
        return "jpg"
    return fmt


def validate_and_save_image(file_storage, upload_folder, allowed_ext):
    """업로드 이미지 검증 후 저장. 성공 시 저장 파일명, 실패 시 (None, error)."""
    if file_storage is None or file_storage.filename == "":
        return None, None  # 이미지는 선택 항목

    filename = secure_filename(file_storage.filename)
    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    if ext not in allowed_ext:
        return None, "허용되지 않는 파일 확장자입니다."

    # 확장자만 믿지 않고 실제 콘텐츠(매직바이트) 확인
    real = _detect_image_type(file_storage.stream)
    if real is None or real not in allowed_ext:
        return None, "이미지 파일이 아니거나 손상되었습니다."

    import uuid
    safe_name = f"{uuid.uuid4().hex}.{real}"
    os.makedirs(upload_folder, exist_ok=True)
    file_storage.save(os.path.join(upload_folder, safe_name))
    return safe_name, None
