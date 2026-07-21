"""WTForms 폼 정의.

Flask-WTF 기반으로 (1) CSRF 토큰 자동 삽입/검증, (2) 서버측 입력 검증을
선언적으로 제공한다. 모든 상태 변경 요청은 이 폼을 통과한다.
"""
from flask_wtf import FlaskForm
from flask_wtf.file import FileField, FileAllowed
from wtforms import StringField, PasswordField, TextAreaField, IntegerField
from wtforms.validators import (
    DataRequired, Length, Regexp, NumberRange, EqualTo, Optional,
)

from config import Config as C


class RegisterForm(FlaskForm):
    username = StringField("아이디", validators=[
        DataRequired(),
        Length(min=C.USERNAME_MIN, max=C.USERNAME_MAX),
        Regexp(r"^[A-Za-z0-9_]+$", message="영문/숫자/밑줄만 사용할 수 있습니다."),
    ])
    password = PasswordField("비밀번호", validators=[
        DataRequired(),
        Length(min=C.PASSWORD_MIN, max=C.PASSWORD_MAX),
    ])
    confirm = PasswordField("비밀번호 확인", validators=[
        DataRequired(), EqualTo("password", message="비밀번호가 일치하지 않습니다."),
    ])


class LoginForm(FlaskForm):
    username = StringField("아이디", validators=[DataRequired(), Length(max=C.USERNAME_MAX)])
    password = PasswordField("비밀번호", validators=[DataRequired(), Length(max=C.PASSWORD_MAX)])


class BioForm(FlaskForm):
    bio = TextAreaField("소개글", validators=[Optional(), Length(max=C.BIO_MAX)])


class PasswordChangeForm(FlaskForm):
    current_password = PasswordField("현재 비밀번호", validators=[DataRequired()])
    new_password = PasswordField("새 비밀번호", validators=[
        DataRequired(), Length(min=C.PASSWORD_MIN, max=C.PASSWORD_MAX),
    ])
    confirm = PasswordField("새 비밀번호 확인", validators=[
        DataRequired(), EqualTo("new_password", message="비밀번호가 일치하지 않습니다."),
    ])


class ProductForm(FlaskForm):
    title = StringField("상품명", validators=[DataRequired(), Length(max=C.TITLE_MAX)])
    description = TextAreaField("상품 설명", validators=[DataRequired(), Length(max=C.DESC_MAX)])
    price = IntegerField("가격", validators=[DataRequired(), NumberRange(min=0, max=C.PRICE_MAX)])
    image = FileField("상품 사진", validators=[
        Optional(),
        FileAllowed(list(C.ALLOWED_IMAGE_EXTENSIONS), "이미지 파일만 업로드할 수 있습니다."),
    ])


class ReportForm(FlaskForm):
    target_type = StringField("대상 유형", validators=[
        DataRequired(), Regexp(r"^(user|product)$", message="대상 유형이 올바르지 않습니다."),
    ])
    target_id = StringField("대상 ID", validators=[DataRequired(), Length(max=64)])
    reason = TextAreaField("신고 사유", validators=[
        DataRequired(), Length(min=C.REASON_MIN, max=C.REASON_MAX),
    ])


class TransferForm(FlaskForm):
    receiver_username = StringField("받는 사람 아이디", validators=[
        DataRequired(), Length(max=C.USERNAME_MAX),
    ])
    amount = IntegerField("보낼 금액", validators=[
        DataRequired(), NumberRange(min=1, max=C.PRICE_MAX),
    ])


class EmptyForm(FlaskForm):
    """CSRF 토큰만 필요한 단순 POST(삭제/차단/휴면 등)용."""
    pass
