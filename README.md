# Tiny Second-hand Shopping Platform (Secure Coding)

중고거래 플랫폼을 **시큐어 코딩** 원칙에 따라 구현한 프로젝트입니다.
필수 기능을 완성하면서 보안 약점을 식별·제거하는 데 중점을 두었습니다.

- 스택: **Flask + Flask-SocketIO + SQLAlchemy(SQLite)**
- 인증: 서버 세션 + 비밀번호 해시(pbkdf2:sha256)
- 보안: CSRF, 입력검증(WTForms), 접근제어, 보안헤더(CSP), Rate limit, 소켓 인증

---

## 주요 기능

| 영역 | 기능 |
|---|---|
| 유저 | 회원가입/로그인, 프로필(소개글), 비밀번호 변경, 타 유저 조회 |
| 상품 | 등록(이미지 업로드), 목록/상세, 수정/삭제(소유자), 검색 |
| 소통 | 실시간 전체 채팅, 1:1 채팅 (WebSocket) |
| 신고 | 유저·상품 신고, N회 누적 시 자동 차단/휴면, 중복신고 방지 |
| 송금 | 가상 지갑 기반 유저 간 송금(원자적 트랜잭션, 잔액검증) |
| 관리자 | 사용자 휴면 관리, 상품 차단, 신고 내역 검토 |

---

## 환경 설정 (Environment Setup)

### 요구사항
- Python 3.9+
- (권장) Linux/macOS. Windows는 WSL 권장.

### 방법 A — conda
```bash
git clone https://github.com/hwan295/whs4-secure-coding.git secure-coding
cd secure-coding
conda env create -f enviroments.yaml
conda activate secure_coding
pip install -r requirements.txt
```

### 방법 B — venv
```bash
git clone https://github.com/hwan295/whs4-secure-coding.git secure-coding
cd secure-coding
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

---

## 실행 방법 (Usage)

### 1. (선택) 환경변수 설정
```bash
# 미설정 시 SECRET_KEY는 실행마다 랜덤 생성됩니다.
export SECRET_KEY=$(python -c "import secrets;print(secrets.token_hex(32))")

# 관리자 계정 시드 (지정 시에만 생성)
export ADMIN_USERNAME=admin
export ADMIN_PASSWORD=change_this_password

# HTTPS 환경에서 배포할 경우
export SESSION_COOKIE_SECURE=1
```

### 2. 서버 실행
```bash
python app.py
# 기본 http://127.0.0.1:5001  (PORT 환경변수로 변경 가능)
# 예: PORT=8000 python app.py
```
> macOS는 5000번 포트를 ControlCenter(AirPlay)가 점유하므로 기본 포트를 **5001**로 설정했습니다.

### 3. (선택) 데모 데이터 시드
```bash
python scripts/seed.py
# seller01 / buyer01 (비밀번호: password123), 예시 상품 3개 생성
```

### 4. (선택) 외부 접속 — ngrok
```bash
ngrok http 5001
```

---

## 테스트 (Testing)

```bash
python scripts/verify_all.py    # 요구사항 매핑 통합 검증 (41/41 PASS)
python scripts/smoke_test.py    # 핵심 플로우 스모크 테스트 (18/18 PASS)
```

---

## 프로젝트 구조

```
secure-coding/
├── app.py              # 앱 팩토리 + 라우트 + 도메인 로직
├── models.py           # SQLAlchemy ORM 모델 (5 테이블)
├── forms.py            # WTForms (CSRF + 입력 검증)
├── security.py         # 접근제어 데코레이터 · 보안헤더 · 업로드 검증
├── sockets.py          # SocketIO 채팅 (인증 · 검증 · rate limit)
├── config.py           # 설정 및 보안 정책 상수
├── templates/          # Jinja2 템플릿 (autoescape)
├── static/             # CSS · 외부 JS · vendored socket.io
├── uploads/            # 업로드된 상품 이미지 (런타임 생성)
├── scripts/            # seed / 테스트 스크립트
└── requirements.txt
```

---

## 보안 요약

적용한 주요 보안 조치:

- 비밀번호 → **pbkdf2:sha256 + salt** (평문 미저장)
- 비밀 키 → **환경변수/랜덤 생성**
- CSRF 보호 전무 → **Flask-WTF 토큰**
- 서버측 입력검증 부재 → **WTForms 화이트리스트**
- SocketIO 신원위조·미인증 → **세션 인증 + 서버가 sender 결정**
- XSS → **출력시점 인코딩 + CSP `script-src 'self'`**
- 접근제어(소유자/관리자), 무차별대입 잠금, 세션고정 방어
- 송금 원자적 트랜잭션, 신고 남용 방지, 파일 업로드 검증
- `debug=True`(RCE) 제거, 보안 헤더, 에러 정보 비노출

---

## 출처

WHS 시큐어코딩 실습 과제로 작성했습니다. 초기 골격은 [ugonfor/secure-coding](https://github.com/ugonfor/secure-coding)을 참고했습니다.
