"""애플리케이션 설정.

보안 관련 상수/정책을 한곳에서 관리한다. 비밀 키 등 민감값은
환경변수에서 읽고, 없으면 개발용 임시값을 생성한다(운영에서는 반드시 주입).
"""
import os
import secrets


class Config:
    # --- 비밀 키: 환경변수 우선, 없으면 매 실행 랜덤 생성 ---
    # 스타터의 하드코딩된 'secret!' 를 제거하기 위함.
    SECRET_KEY = os.environ.get("SECRET_KEY") or secrets.token_hex(32)

    # --- 데이터베이스 ---
    basedir = os.path.abspath(os.path.dirname(__file__))
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL", "sqlite:///" + os.path.join(basedir, "market.db")
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # --- 세션 쿠키 보안 ---
    SESSION_COOKIE_HTTPONLY = True          # JS에서 쿠키 접근 차단(XSS 완화)
    SESSION_COOKIE_SAMESITE = "Lax"         # CSRF 완화
    # 운영(HTTPS)에서는 환경변수로 True 주입
    SESSION_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", "0") == "1"
    PERMANENT_SESSION_LIFETIME = 60 * 60    # 세션 만료 1시간

    # --- 파일 업로드 ---
    UPLOAD_FOLDER = os.path.join(basedir, "uploads")
    MAX_CONTENT_LENGTH = 5 * 1024 * 1024    # 최대 5MB
    ALLOWED_IMAGE_EXTENSIONS = {"png", "jpg", "jpeg", "gif", "webp"}

    # --- 정책 상수 ---
    INITIAL_BALANCE = 10000                 # 신규 가입 시 지갑 초기 잔액
    REPORT_BLOCK_THRESHOLD = 3              # 상품 차단 임계 신고수
    REPORT_DORMANT_THRESHOLD = 3            # 유저 휴면 임계 신고수
    MAX_FAILED_LOGINS = 5                   # 로그인 실패 잠금 임계
    LOCK_MINUTES = 5                        # 잠금 지속 시간(분)

    # 검증 한계
    USERNAME_MIN, USERNAME_MAX = 4, 20
    PASSWORD_MIN, PASSWORD_MAX = 8, 128
    BIO_MAX = 500
    TITLE_MAX = 100
    DESC_MAX = 2000
    PRICE_MAX = 1_000_000_000
    REASON_MIN, REASON_MAX = 5, 500
    MESSAGE_MAX = 500
