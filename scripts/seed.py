"""데모/개발용 시드 데이터 생성."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app import create_app
from models import db, User, Product

app = create_app()
with app.app_context():
    if User.query.filter_by(username="seller01").first():
        print("이미 시드됨"); sys.exit(0)
    users = {}
    for name in ("seller01", "buyer01"):
        u = User(username=name, balance=10000)
        u.set_password("password123")
        db.session.add(u); users[name] = u
    db.session.commit()
    for title, price, desc in [
        ("아이폰 13 미개봉", 700000, "미개봉 새상품입니다."),
        ("접이식 자전거", 120000, "생활기스 있으나 상태 좋음."),
        ("게이밍 키보드", 45000, "적축, 사용감 적음."),
    ]:
        db.session.add(Product(title=title, price=price, description=desc,
                               seller_id=users["seller01"].id))
    db.session.commit()
    print("시드 완료: seller01 / buyer01 (pw: password123), 상품 3개")
