"""SQLAlchemy ORM 모델.

스타터의 raw sqlite3 스키마(user/product/report)를 ORM으로 옮기고,
지갑(balance)/역할(role)/상태(status)/신고집계/거래/메시지 테이블로 확장.
ORM 파라미터 바인딩으로 SQL 인젝션을 구조적으로 방어한다.
"""
import uuid
from datetime import datetime

from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash

db = SQLAlchemy()


def _uuid():
    return str(uuid.uuid4())


class User(db.Model):
    __tablename__ = "user"
    id = db.Column(db.String, primary_key=True, default=_uuid)
    username = db.Column(db.String(20), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    bio = db.Column(db.String(500), default="")
    balance = db.Column(db.Integer, nullable=False, default=0)
    role = db.Column(db.String(10), nullable=False, default="user")     # user | admin
    status = db.Column(db.String(10), nullable=False, default="active")  # active | dormant
    failed_logins = db.Column(db.Integer, nullable=False, default=0)
    locked_until = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def set_password(self, password: str):
        # pbkdf2:sha256 + 고유 salt 자동 적용. 평문 저장 금지.
        # (일부 OpenSSL 빌드에 scrypt가 없어 명시적으로 pbkdf2 지정)
        self.password_hash = generate_password_hash(password, method="pbkdf2:sha256")

    def check_password(self, password: str) -> bool:
        return check_password_hash(self.password_hash, password)

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"

    @property
    def is_dormant(self) -> bool:
        return self.status == "dormant"


class Product(db.Model):
    __tablename__ = "product"
    id = db.Column(db.String, primary_key=True, default=_uuid)
    title = db.Column(db.String(100), nullable=False)
    description = db.Column(db.String(2000), nullable=False)
    price = db.Column(db.Integer, nullable=False)
    image_path = db.Column(db.String(255), nullable=True)
    seller_id = db.Column(db.String, db.ForeignKey("user.id"), nullable=False, index=True)
    status = db.Column(db.String(10), nullable=False, default="active")  # active | blocked
    report_count = db.Column(db.Integer, nullable=False, default=0)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    seller = db.relationship("User", backref="products")


class Report(db.Model):
    __tablename__ = "report"
    id = db.Column(db.String, primary_key=True, default=_uuid)
    reporter_id = db.Column(db.String, db.ForeignKey("user.id"), nullable=False, index=True)
    target_type = db.Column(db.String(10), nullable=False)  # user | product
    target_id = db.Column(db.String, nullable=False, index=True)
    reason = db.Column(db.String(500), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    # 동일 신고자-대상 조합 중복 신고 방지
    __table_args__ = (
        db.UniqueConstraint("reporter_id", "target_id", name="uq_report_once"),
    )


class Transfer(db.Model):
    __tablename__ = "transfer"
    id = db.Column(db.String, primary_key=True, default=_uuid)
    sender_id = db.Column(db.String, db.ForeignKey("user.id"), nullable=False, index=True)
    receiver_id = db.Column(db.String, db.ForeignKey("user.id"), nullable=False, index=True)
    amount = db.Column(db.Integer, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class Message(db.Model):
    __tablename__ = "message"
    id = db.Column(db.String, primary_key=True, default=_uuid)
    sender_id = db.Column(db.String, db.ForeignKey("user.id"), nullable=False, index=True)
    room = db.Column(db.String(100), nullable=False, default="global", index=True)
    receiver_id = db.Column(db.String, db.ForeignKey("user.id"), nullable=True)
    content = db.Column(db.String(500), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    sender = db.relationship("User", foreign_keys=[sender_id])


def dm_room(uid_a: str, uid_b: str) -> str:
    """두 사용자 id로 결정적(deterministic) 1:1 채팅방 키 생성."""
    return "dm:" + ":".join(sorted([uid_a, uid_b]))
