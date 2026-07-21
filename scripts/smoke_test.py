"""빠른 기능 스모크 테스트(test client). CSRF는 테스트에서만 비활성화."""
import os, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config import Config
from app import create_app
from models import db, User, Product


class TestConfig(Config):
    TESTING = True
    WTF_CSRF_ENABLED = False
    SQLALCHEMY_DATABASE_URI = "sqlite:///" + os.path.join(tempfile.mkdtemp(), "t.db")
    RATELIMIT_ENABLED = False


def run():
    app = create_app(TestConfig)
    c = app.test_client()
    ok = []

    def check(name, cond):
        ok.append(cond)
        print(("PASS" if cond else "FAIL"), name)

    # 회원가입 + 해시 저장 확인
    c.post("/register", data={"username": "alice", "password": "password123",
                              "confirm": "password123"}, follow_redirects=True)
    c.post("/register", data={"username": "bobby", "password": "password123",
                              "confirm": "password123"}, follow_redirects=True)
    with app.app_context():
        alice = User.query.filter_by(username="alice").first()
        check("register creates user", alice is not None)
        check("password is hashed (not plaintext)",
              alice and alice.password_hash != "password123" and alice.check_password("password123"))
        check("initial balance granted", alice.balance == Config.INITIAL_BALANCE)

    # 로그인
    r = c.post("/login", data={"username": "alice", "password": "password123"}, follow_redirects=True)
    check("login works", "로그인 성공" in r.get_data(as_text=True) or r.status_code == 200)

    # 상품 등록
    r = c.post("/product/new", data={"title": "노트북", "description": "좋은 상태",
                                     "price": "500"}, follow_redirects=True)
    check("product created", "노트북" in r.get_data(as_text=True))
    with app.app_context():
        pid = Product.query.filter_by(title="노트북").first().id

    # 대시보드 목록은 이름/가격만 (설명 비노출)
    r = c.get("/dashboard")
    body = r.get_data(as_text=True)
    check("dashboard shows title", "노트북" in body)
    check("dashboard hides description", "좋은 상태" not in body)

    # 검색
    r = c.get("/search?q=노트")
    check("search finds product", "노트북" in r.get_data(as_text=True))

    # 송금: alice -> bob 200
    r = c.post("/transfer", data={"receiver_username": "bobby", "amount": "200"}, follow_redirects=True)
    with app.app_context():
        a = User.query.filter_by(username="alice").first()
        b = User.query.filter_by(username="bobby").first()
        check("transfer debits sender", a.balance == Config.INITIAL_BALANCE - 200)
        check("transfer credits receiver", b.balance == Config.INITIAL_BALANCE + 200)

    # 잔액 초과 송금 차단
    r = c.post("/transfer", data={"receiver_username": "bobby", "amount": "999999999"}, follow_redirects=True)
    check("overdraft blocked", "잔액이 부족" in r.get_data(as_text=True))
    with app.app_context():
        a = User.query.filter_by(username="alice").first()
        check("balance unchanged after failed transfer", a.balance == Config.INITIAL_BALANCE - 200)

    # 권한: 로그아웃 후 상품수정 접근 차단
    c.get("/logout")
    r = c.get(f"/product/{pid}/edit")
    check("edit requires login (redirect)", r.status_code in (302, 401))

    # bob 로그인 후 남의 상품 수정 → 403
    c.post("/login", data={"username": "bobby", "password": "password123"})
    r = c.get(f"/product/{pid}/edit")
    check("non-owner edit forbidden (403)", r.status_code == 403)

    # 신고 3회(서로 다른 유저) → 상품 자동 차단. 라우트를 통해 실제 로직 검증.
    for uname in ("carol01", "carol02"):
        c.get("/logout")
        c.post("/register", data={"username": uname, "password": "password123",
                                  "confirm": "password123"}, follow_redirects=True)
    reporters = ["bobby", "carol01", "carol02"]
    for i, uname in enumerate(reporters, start=1):
        c.get("/logout")
        c.post("/login", data={"username": uname, "password": "password123"})
        c.post("/report", data={"target_type": "product", "target_id": pid,
                                "reason": "허위 매물입니다"}, follow_redirects=True)
        with app.app_context():
            status = Product.query.get(pid).status
        if i < Config.REPORT_BLOCK_THRESHOLD:
            check(f"product active after {i} report(s)", status == "active")
        else:
            check(f"product AUTO-BLOCKED at {i} reports", status == "blocked")

    # 중복 신고 방지: 같은 유저가 재신고 → 거부(신고수 증가 안 함)
    c.get("/logout"); c.post("/login", data={"username": "bobby", "password": "password123"})
    r = c.post("/report", data={"target_type": "product", "target_id": pid,
                                "reason": "또 신고합니다"}, follow_redirects=True)
    check("duplicate report blocked", "이미 신고한 대상" in r.get_data(as_text=True))

    print("\n%d/%d passed" % (sum(ok), len(ok)))
    sys.exit(0 if all(ok) else 1)


if __name__ == "__main__":
    run()
