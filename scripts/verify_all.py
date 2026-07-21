"""필수 요구사항 전체 검증 (Phase 5 테스트 증거).

각 체크를 요구사항 ID(FR-*/NFR-*)에 매핑해 출력한다.
- 기능 검증: Flask test client (CSRF는 기능테스트에서만 비활성화)
- 실시간 채팅: Flask-SocketIO test client
- 보안 검증: 별도 CSRF-enabled 앱으로 토큰 누락 거부 확인
"""
import os, sys, base64, io, tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config import Config
from app import create_app
from models import db, User, Product, Message

# 1x1 유효 PNG (매직바이트 검증 통과용)
PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
)

results = []
def check(rid, name, cond):
    results.append((cond, rid, name))
    print(f"[{'PASS' if cond else 'FAIL'}] {rid:8} {name}")

def mkconfig(csrf=False):
    d = tempfile.mkdtemp()
    class T(Config):
        TESTING = True
        WTF_CSRF_ENABLED = csrf
        RATELIMIT_ENABLED = False
        SQLALCHEMY_DATABASE_URI = "sqlite:///" + os.path.join(d, "t.db")
        UPLOAD_FOLDER = os.path.join(d, "uploads")
    return T

def reg(c, u, p="password123"):
    return c.post("/register", data={"username": u, "password": p, "confirm": p}, follow_redirects=True)
def login(c, u, p="password123"):
    return c.post("/login", data={"username": u, "password": p}, follow_redirects=True)


def main():
    app = create_app(mkconfig())
    c = app.test_client()

    # ---------- 유저 관리 ----------
    reg(c, "alice"); reg(c, "bobby")
    with app.app_context():
        alice = User.query.filter_by(username="alice").first()
    check("FR-U01", "회원가입 생성", alice is not None)
    check("NFR-SEC01", "비밀번호 해시저장(평문 아님)",
          alice and alice.password_hash != "password123" and alice.check_password("password123"))
    check("FR-T01", "가입 시 지갑 초기잔액", alice.balance == Config.INITIAL_BALANCE)

    r = reg(c, "alice")  # 중복
    check("FR-U02", "아이디 중복 방지", "이미 존재" in r.get_data(as_text=True))

    r = login(c, "alice")
    check("FR-U03", "로그인 성공", "로그인 성공" in r.get_data(as_text=True))

    r = c.post("/profile", data={"bio": "안녕하세요 소개글", "bio_submit": "1"}, follow_redirects=True)
    check("FR-U05", "소개글(bio) 수정", "안녕하세요 소개글" in r.get_data(as_text=True))

    # 비밀번호 변경: 현재비번 틀리면 거부
    r = c.post("/profile/password", data={"current_password": "wrongpw",
              "new_password": "newpass1234", "confirm": "newpass1234"}, follow_redirects=True)
    check("FR-U06a", "비번변경 현재비번 오류 거부", "현재 비밀번호가 올바르지 않" in r.get_data(as_text=True))
    r = c.post("/profile/password", data={"current_password": "password123",
              "new_password": "newpass1234", "confirm": "newpass1234"}, follow_redirects=True)
    c.get("/logout")
    r = login(c, "alice", "newpass1234")
    check("FR-U06b", "비번변경 후 새 비번 로그인", "로그인 성공" in r.get_data(as_text=True))

    # 타 유저 프로필 조회 + 민감정보 비노출
    with app.app_context():
        bob = User.query.filter_by(username="bobby").first()
    r = c.get(f"/user/{bob.id}")
    body = r.get_data(as_text=True)
    check("FR-U04", "타 유저 프로필 조회", "bobby" in body and r.status_code == 200)
    check("NFR-SEC", "프로필에 password_hash 비노출", bob.password_hash not in body)

    # ---------- 상품 관리 ----------
    r = c.post("/product/new", data={"title": "노트북", "description": "설명텍스트비밀",
              "price": "500"}, content_type="multipart/form-data", follow_redirects=True)
    check("FR-P01", "상품 등록", "노트북" in r.get_data(as_text=True))

    # 이미지 업로드(유효 PNG)
    r = c.post("/product/new", data={"title": "카메라", "description": "이미지상품",
              "price": "300", "image": (io.BytesIO(PNG), "photo.png")},
              content_type="multipart/form-data", follow_redirects=True)
    with app.app_context():
        cam = Product.query.filter_by(title="카메라").first()
    check("FR-P02a", "상품 이미지 업로드 저장", cam and cam.image_path is not None)

    # 위조 이미지(.png 확장자지만 실제는 텍스트) 거부
    r = c.post("/product/new", data={"title": "위조", "description": "가짜이미지",
              "price": "100", "image": (io.BytesIO(b"not an image"), "fake.png")},
              content_type="multipart/form-data", follow_redirects=True)
    check("NFR-SEC15", "위조 이미지(매직바이트) 거부", "이미지 파일이 아니" in r.get_data(as_text=True))

    with app.app_context():
        laptop = Product.query.filter_by(title="노트북").first()
        pid = laptop.id

    r = c.get("/dashboard")
    body = r.get_data(as_text=True)
    check("FR-P03", "목록은 상품명만(설명 비노출)", "노트북" in body and "설명텍스트비밀" not in body)

    r = c.get(f"/product/{pid}")
    check("FR-P04", "상품 상세페이지(설명 표시)", "설명텍스트비밀" in r.get_data(as_text=True))

    # 비로그인 상세 조회 가능(공개)
    c2 = app.test_client()
    r = c2.get(f"/product/{pid}")
    check("FR-P05", "상품은 누구나 조회(비로그인)", r.status_code == 200 and "노트북" in r.get_data(as_text=True))

    # 상품 수정(소유자)
    r = c.post(f"/product/{pid}/edit", data={"title": "노트북수정", "description": "설명텍스트비밀",
              "price": "600"}, content_type="multipart/form-data", follow_redirects=True)
    check("FR-P06", "상품 수정(소유자)", "노트북수정" in r.get_data(as_text=True))

    # 비소유자 수정 차단
    login(c2, "bobby")
    r = c2.get(f"/product/{pid}/edit")
    check("NFR-SEC09", "비소유자 상품수정 403", r.status_code == 403)

    # ---------- 검색 ----------
    r = c.get("/search?q=노트북")
    check("FR-S01", "상품 검색", "노트북수정" in r.get_data(as_text=True))
    r = c.get("/search?q=" + "노트")
    check("FR-S02", "부분일치 검색", "노트북수정" in r.get_data(as_text=True))
    # SQLi/특수문자 안전
    r = c.get("/search?q=" + "' OR '1'='1")
    check("FR-S03", "검색 SQLi 안전(에러 없음)", r.status_code == 200)

    # ---------- 실시간 채팅(SocketIO) ----------
    sio = app.socketio.test_client(app, flask_test_client=c)
    check("NFR-SEC10a", "인증된 소켓 연결 허용", sio.is_connected())
    sio.emit("send_message", {"message": "채팅 <b>테스트</b>"})
    recv = sio.get_received()
    msg = next((r for r in recv if r["name"] == "message"), None)
    def payload(ev):
        a = ev["args"]
        return a[0] if isinstance(a, list) else a
    check("FR-C01a", "전체채팅 브로드캐스트 수신", msg is not None)
    check("NFR-SEC10b", "채팅 sender를 서버가 결정(위조불가)",
          msg and payload(msg)["username"] == "alice")
    with app.app_context():
        check("FR-C01b", "채팅 메시지 DB 저장", Message.query.filter_by(room="global").count() >= 1)

    # 미인증 소켓 연결 거부
    anon = app.test_client()
    sio2 = app.socketio.test_client(app, flask_test_client=anon)
    check("NFR-SEC10c", "미인증 소켓 연결 거부", not sio2.is_connected())

    # 1:1 채팅 메시지 저장
    sio.emit("join_dm", {"other_id": bob.id})
    sio.emit("private_message", {"other_id": bob.id, "message": "1대1 안녕"})
    sio.get_received()
    with app.app_context():
        check("FR-C02", "1:1 채팅 메시지 저장", Message.query.filter(Message.receiver_id == bob.id).count() >= 1)

    # ---------- 송금 ----------
    with app.app_context():
        a0 = User.query.filter_by(username="alice").first().balance
    r = c.post("/transfer", data={"receiver_username": "bobby", "amount": "200"}, follow_redirects=True)
    with app.app_context():
        a1 = User.query.filter_by(username="alice").first().balance
        b1 = User.query.filter_by(username="bobby").first().balance
    check("FR-T02", "유저간 송금(차감+입금)", a1 == a0 - 200 and b1 == Config.INITIAL_BALANCE + 200)
    r = c.post("/transfer", data={"receiver_username": "bobby", "amount": "99999999"}, follow_redirects=True)
    check("FR-T03", "잔액부족 송금 차단", "잔액이 부족" in r.get_data(as_text=True))
    r = c.post("/transfer", data={"receiver_username": "alice", "amount": "10"}, follow_redirects=True)
    check("FR-T04", "자기 자신 송금 차단", "자기 자신" in r.get_data(as_text=True))

    # ---------- 신고 + 자동 모더레이션 ----------
    # 상품 신고 3회(서로 다른 유저) → 자동 차단
    for u in ("carol01", "carol02"):
        reg(c2, u)  # c2 registers (logs out handled by register not requiring auth)
    reporters = ["alice", "bobby", "carol01"]
    for i, u in enumerate(reporters, 1):
        cc = app.test_client(); login(cc, u, "newpass1234" if u == "alice" else "password123")
        cc.post("/report", data={"target_type": "product", "target_id": pid,
                "reason": "허위 매물 신고합니다"}, follow_redirects=True)
        with app.app_context():
            st = Product.query.get(pid).status
    check("FR-M02", "상품 3회 신고 시 자동 차단", st == "blocked")

    # 유저 신고 3회 → 자동 휴면
    for i, u in enumerate(["alice", "carol01", "carol02"], 1):
        cc = app.test_client(); login(cc, u, "newpass1234" if u == "alice" else "password123")
        cc.post("/report", data={"target_type": "user", "target_id": bob.id,
                "reason": "불량 사용자 신고합니다"}, follow_redirects=True)
    with app.app_context():
        check("FR-M03", "유저 3회 신고 시 자동 휴면", User.query.get(bob.id).status == "dormant")

    # 휴면 유저 로그인 차단
    cc = app.test_client()
    r = login(cc, "bobby")
    check("FR-M03b", "휴면 유저 로그인 차단", "휴면" in r.get_data(as_text=True))

    # 중복 신고 방지
    cc = app.test_client(); login(cc, "alice", "newpass1234")
    r = cc.post("/report", data={"target_type": "product", "target_id": pid,
            "reason": "또 신고합니다"}, follow_redirects=True)
    check("FR-M04", "중복 신고 방지", "이미 신고한 대상" in r.get_data(as_text=True))

    # ---------- 관리자 ----------
    with app.app_context():
        admin = User(username="admin1", role="admin", balance=100)
        admin.set_password("adminpass123"); db.session.add(admin); db.session.commit()
    ac = app.test_client(); login(ac, "admin1", "adminpass123")
    r = ac.get("/admin")
    check("FR-A05a", "관리자 페이지 접근(admin)", r.status_code == 200 and "관리자 대시보드" in r.get_data(as_text=True))
    # 일반유저 관리자 접근 403
    r = c.get("/admin")
    check("FR-A05b", "일반유저 관리자 접근 403", r.status_code == 403)
    # 관리자 휴면 해제
    r = ac.post(f"/admin/user/{bob.id}/toggle_dormant", follow_redirects=True)
    with app.app_context():
        check("FR-A02", "관리자 유저 휴면 토글", User.query.get(bob.id).status == "active")
    # 관리자 상품 차단 토글
    r = ac.post(f"/admin/product/{pid}/toggle_block", follow_redirects=True)
    with app.app_context():
        check("FR-A03", "관리자 상품 차단 토글", Product.query.get(pid).status == "active")

    # ---------- 보안(비기능) ----------
    r = c.get("/")
    h = r.headers
    check("NFR-SEC12", "보안 헤더(CSP/XFO/XCTO)",
          "Content-Security-Policy" in h and h.get("X-Frame-Options") == "DENY"
          and h.get("X-Content-Type-Options") == "nosniff")
    check("NFR-SEC06", "세션쿠키 HttpOnly/SameSite",
          app.config["SESSION_COOKIE_HTTPONLY"] and app.config["SESSION_COOKIE_SAMESITE"] == "Lax")

    # CSRF: 토큰 없는 POST 거부 (별도 CSRF-enabled 앱)
    app2 = create_app(mkconfig(csrf=True))
    cx = app2.test_client()
    r = cx.post("/register", data={"username": "nocsrf01", "password": "password123", "confirm": "password123"})
    check("NFR-SEC02", "CSRF 토큰 없는 POST 거부(400)", r.status_code == 400)

    # ---------- 요약 ----------
    passed = sum(1 for ok, _, _ in results if ok)
    print(f"\n===== {passed}/{len(results)} PASSED =====")
    fails = [(rid, name) for ok, rid, name in results if not ok]
    if fails:
        print("실패 항목:")
        for rid, name in fails:
            print(f"  - {rid} {name}")
    sys.exit(0 if passed == len(results) else 1)


if __name__ == "__main__":
    main()
