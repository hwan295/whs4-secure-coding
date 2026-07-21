"""Tiny Second-hand Shopping Platform — 보안 하드닝 버전.

스타터(ugonfor/secure-coding)의 app.py를 SQLAlchemy ORM + Flask-WTF(CSRF) +
Flask-Limiter(rate limit) 기반으로 재작성하고, 요구된 기능(비번변경/이미지/
상품수정삭제/1:1채팅/신고자동차단/송금/검색/관리자)을 추가했다.
"""
import logging
from datetime import datetime, timedelta

from flask import (
    Flask, render_template, request, redirect, url_for, session, flash,
    abort, send_from_directory,
)
from flask_wtf import CSRFProtect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from sqlalchemy import or_

from config import Config
from models import db, User, Product, Report, Transfer, Message, dm_room
from forms import (
    RegisterForm, LoginForm, BioForm, PasswordChangeForm, ProductForm,
    ReportForm, TransferForm, EmptyForm,
)
from security import (
    current_user, login_required, admin_required,
    apply_security_headers, validate_and_save_image,
)

csrf = CSRFProtect()
limiter = Limiter(key_func=get_remote_address, default_limits=["600 per hour"])

# 감사 로그(민감 활동): 파일로 분리 기록
audit = logging.getLogger("audit")
audit.setLevel(logging.INFO)
_handler = logging.FileHandler("audit.log")
_handler.setFormatter(logging.Formatter("%(asctime)s %(message)s"))
audit.addHandler(_handler)


def create_app(config=Config):
    app = Flask(__name__)
    app.config.from_object(config)

    db.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)

    # 실시간 채팅(sockets.py에서 이벤트 등록)
    from sockets import socketio
    socketio.init_app(app, cors_allowed_origins=[])

    register_routes(app)
    register_error_handlers(app)
    app.after_request(apply_security_headers)

    # 현재 사용자/EmptyForm을 템플릿 전역으로 노출(CSRF 토큰용)
    @app.context_processor
    def inject_globals():
        return {"current_user": current_user(), "csrf_form": EmptyForm()}

    with app.app_context():
        db.create_all()
        _ensure_admin(app)

    app.socketio = socketio
    return app


def _ensure_admin(app):
    """환경변수로 관리자 시드(없으면 생성). 데모/채점 편의."""
    import os
    admin_user = os.environ.get("ADMIN_USERNAME", "admin")
    admin_pw = os.environ.get("ADMIN_PASSWORD")
    if not admin_pw:
        return  # 비밀번호 미지정 시 자동 생성하지 않음
    if User.query.filter_by(username=admin_user).first() is None:
        u = User(username=admin_user, role="admin", balance=app.config["INITIAL_BALANCE"])
        u.set_password(admin_pw)
        db.session.add(u)
        db.session.commit()


# ------------------------------------------------------------------ routes
def register_routes(app):
    C = app.config

    @app.route("/")
    def index():
        if current_user():
            return redirect(url_for("dashboard"))
        return render_template("index.html")

    # ---- 인증 ----
    @app.route("/register", methods=["GET", "POST"])
    @limiter.limit("10 per hour", methods=["POST"])
    def register():
        form = RegisterForm()
        if form.validate_on_submit():
            username = form.username.data
            if User.query.filter_by(username=username).first():
                flash("이미 존재하는 사용자명입니다.")
                return redirect(url_for("register"))
            user = User(username=username, balance=C["INITIAL_BALANCE"])
            user.set_password(form.password.data)
            db.session.add(user)
            db.session.commit()
            flash("회원가입이 완료되었습니다. 로그인 해주세요.")
            return redirect(url_for("login"))
        return render_template("register.html", form=form)

    @app.route("/login", methods=["GET", "POST"])
    @limiter.limit("10 per minute", methods=["POST"])
    def login():
        form = LoginForm()
        if form.validate_on_submit():
            user = User.query.filter_by(username=form.username.data).first()
            now = datetime.utcnow()

            # 계정 잠금 확인(무차별 대입 방어)
            if user and user.locked_until and user.locked_until > now:
                flash("로그인 시도가 많아 계정이 잠겼습니다. 잠시 후 다시 시도하세요.")
                return redirect(url_for("login"))

            if user and user.check_password(form.password.data):
                if user.is_dormant:
                    flash("휴면 처리된 계정입니다. 관리자에게 문의하세요.")
                    return redirect(url_for("login"))
                user.failed_logins = 0
                user.locked_until = None
                db.session.commit()
                session.clear()
                session["user_id"] = user.id
                session.permanent = True
                flash("로그인 성공!")
                return redirect(url_for("dashboard"))

            # 실패 처리(사용자 존재 여부를 노출하지 않는 동일 메시지)
            if user:
                user.failed_logins += 1
                if user.failed_logins >= C["MAX_FAILED_LOGINS"]:
                    user.locked_until = now + timedelta(minutes=C["LOCK_MINUTES"])
                    user.failed_logins = 0
                    audit.info(f"LOGIN_LOCK user={user.username}")
                db.session.commit()
            flash("아이디 또는 비밀번호가 올바르지 않습니다.")
            return redirect(url_for("login"))
        return render_template("login.html", form=form)

    @app.route("/logout")
    def logout():
        session.clear()
        flash("로그아웃되었습니다.")
        return redirect(url_for("index"))

    # ---- 대시보드 / 검색 ----
    @app.route("/dashboard")
    def dashboard():
        # 목록은 이름·가격만(상세는 클릭 시). 차단 상품 제외.
        products = (Product.query.filter_by(status="active")
                    .order_by(Product.created_at.desc()).all())
        return render_template("dashboard.html", products=products)

    @app.route("/search")
    def search():
        q = (request.args.get("q") or "").strip()[:100]
        results = []
        if q:
            # ORM like 바인딩(SQLi 방어). % 와일드카드는 이스케이프.
            like = "%" + q.replace("%", r"\%").replace("_", r"\_") + "%"
            results = (Product.query
                       .filter(Product.status == "active", Product.title.ilike(like))
                       .order_by(Product.created_at.desc()).all())
        return render_template("search.html", query=q, products=results)

    # ---- 프로필 / 비밀번호 ----
    @app.route("/profile", methods=["GET", "POST"])
    @login_required
    def profile():
        user = current_user()
        bio_form = BioForm(obj=user)
        pw_form = PasswordChangeForm()
        if bio_form.validate_on_submit() and "bio_submit" in request.form:
            user.bio = bio_form.bio.data or ""
            db.session.commit()
            flash("프로필이 업데이트되었습니다.")
            return redirect(url_for("profile"))
        my_products = Product.query.filter_by(seller_id=user.id).all()
        transfers = (Transfer.query
                     .filter(or_(Transfer.sender_id == user.id, Transfer.receiver_id == user.id))
                     .order_by(Transfer.created_at.desc()).limit(20).all())
        return render_template("profile.html", user=user, bio_form=bio_form,
                               pw_form=pw_form, my_products=my_products,
                               transfers=transfers)

    @app.route("/profile/password", methods=["POST"])
    @login_required
    def change_password():
        user = current_user()
        form = PasswordChangeForm()
        if form.validate_on_submit():
            if not user.check_password(form.current_password.data):
                flash("현재 비밀번호가 올바르지 않습니다.")
                return redirect(url_for("profile"))
            user.set_password(form.new_password.data)
            db.session.commit()
            audit.info(f"PASSWORD_CHANGE user={user.username}")
            flash("비밀번호가 변경되었습니다.")
        else:
            flash("비밀번호 변경 입력이 올바르지 않습니다.")
        return redirect(url_for("profile"))

    @app.route("/user/<user_id>")
    def user_profile(user_id):
        user = User.query.get_or_404(user_id)
        products = Product.query.filter_by(seller_id=user.id, status="active").all()
        # 민감정보(password_hash/balance)는 템플릿에 넘기지 않음
        return render_template("user_profile.html", profile_user=user, products=products)

    # ---- 상품 ----
    @app.route("/product/new", methods=["GET", "POST"])
    @login_required
    def new_product():
        form = ProductForm()
        if form.validate_on_submit():
            image_name, err = validate_and_save_image(
                form.image.data, C["UPLOAD_FOLDER"], C["ALLOWED_IMAGE_EXTENSIONS"])
            if err:
                flash(err)
                return redirect(url_for("new_product"))
            product = Product(
                title=form.title.data, description=form.description.data,
                price=form.price.data, image_path=image_name,
                seller_id=current_user().id,
            )
            db.session.add(product)
            db.session.commit()
            flash("상품이 등록되었습니다.")
            return redirect(url_for("view_product", product_id=product.id))
        return render_template("new_product.html", form=form)

    @app.route("/product/<product_id>")
    def view_product(product_id):
        product = Product.query.get_or_404(product_id)
        if product.status == "blocked":
            flash("차단된 상품입니다.")
            return redirect(url_for("dashboard"))
        return render_template("view_product.html", product=product,
                               seller=product.seller)

    @app.route("/product/<product_id>/edit", methods=["GET", "POST"])
    @login_required
    def edit_product(product_id):
        product = Product.query.get_or_404(product_id)
        # 소유자 확인(수평 권한상승 방어)
        if product.seller_id != current_user().id:
            abort(403)
        form = ProductForm(obj=product)
        if form.validate_on_submit():
            product.title = form.title.data
            product.description = form.description.data
            product.price = form.price.data
            image_name, err = validate_and_save_image(
                form.image.data, C["UPLOAD_FOLDER"], C["ALLOWED_IMAGE_EXTENSIONS"])
            if err:
                flash(err)
                return redirect(url_for("edit_product", product_id=product.id))
            if image_name:
                product.image_path = image_name
            db.session.commit()
            flash("상품이 수정되었습니다.")
            return redirect(url_for("view_product", product_id=product.id))
        return render_template("edit_product.html", form=form, product=product)

    @app.route("/product/<product_id>/delete", methods=["POST"])
    @login_required
    def delete_product(product_id):
        product = Product.query.get_or_404(product_id)
        user = current_user()
        # 소유자 또는 관리자만
        if product.seller_id != user.id and not user.is_admin:
            abort(403)
        if not EmptyForm().validate_on_submit():
            abort(400)
        db.session.delete(product)
        db.session.commit()
        flash("상품이 삭제되었습니다.")
        return redirect(url_for("dashboard"))

    @app.route("/uploads/<path:filename>")
    def uploaded_file(filename):
        # send_from_directory가 경로 이탈(../)을 차단
        return send_from_directory(C["UPLOAD_FOLDER"], filename)

    # ---- 신고 + 자동 차단/휴면 ----
    @app.route("/report", methods=["GET", "POST"])
    @login_required
    @limiter.limit("20 per hour", methods=["POST"])
    def report():
        form = ReportForm()
        # 쿼리스트링으로 대상 프리필(GET)
        if request.method == "GET":
            form.target_type.data = request.args.get("type", "")
            form.target_id.data = request.args.get("id", "")
        if form.validate_on_submit():
            user = current_user()
            ttype, tid = form.target_type.data, form.target_id.data

            # 대상 존재 검증
            target = (User.query.get(tid) if ttype == "user"
                      else Product.query.get(tid))
            if target is None:
                flash("신고 대상을 찾을 수 없습니다.")
                return redirect(url_for("report"))
            if ttype == "user" and tid == user.id:
                flash("자기 자신은 신고할 수 없습니다.")
                return redirect(url_for("report"))

            # 중복 신고 방지(유니크 제약 + 사전 체크)
            dup = Report.query.filter_by(reporter_id=user.id, target_id=tid).first()
            if dup:
                flash("이미 신고한 대상입니다.")
                return redirect(url_for("report"))

            db.session.add(Report(reporter_id=user.id, target_type=ttype,
                                  target_id=tid, reason=form.reason.data))
            # 누적 신고수 집계 후 임계 초과 시 자동 조치
            _apply_moderation(ttype, tid, target)
            db.session.commit()
            audit.info(f"REPORT by={user.username} type={ttype} target={tid}")
            flash("신고가 접수되었습니다.")
            return redirect(url_for("dashboard"))
        return render_template("report.html", form=form)

    # ---- 송금 ----
    @app.route("/transfer", methods=["GET", "POST"])
    @login_required
    @limiter.limit("30 per hour", methods=["POST"])
    def transfer():
        form = TransferForm()
        user = current_user()
        if form.validate_on_submit():
            receiver = User.query.filter_by(username=form.receiver_username.data).first()
            amount = form.amount.data
            if receiver is None:
                flash("받는 사람을 찾을 수 없습니다.")
                return redirect(url_for("transfer"))
            if receiver.id == user.id:
                flash("자기 자신에게 송금할 수 없습니다.")
                return redirect(url_for("transfer"))
            try:
                _do_transfer(user.id, receiver.id, amount)
            except ValueError as e:
                flash(str(e))
                return redirect(url_for("transfer"))
            audit.info(f"TRANSFER from={user.username} to={receiver.username} amt={amount}")
            flash(f"{amount}원을 {receiver.username}님께 송금했습니다.")
            return redirect(url_for("profile"))
        return render_template("transfer.html", form=form, balance=user.balance)

    # ---- 1:1 채팅 ----
    @app.route("/chat/<user_id>")
    @login_required
    def chat(user_id):
        other = User.query.get_or_404(user_id)
        me = current_user()
        if other.id == me.id:
            abort(400)
        room = dm_room(me.id, other.id)
        history = (Message.query.filter_by(room=room)
                   .order_by(Message.created_at.asc()).limit(100).all())
        return render_template("chat.html", other=other, room=room, history=history)

    # ---- 관리자 ----
    @app.route("/admin")
    @admin_required
    def admin():
        users = User.query.order_by(User.created_at.desc()).all()
        products = Product.query.order_by(Product.created_at.desc()).all()
        reports = Report.query.order_by(Report.created_at.desc()).all()
        return render_template("admin.html", users=users, products=products,
                               reports=reports)

    @app.route("/admin/user/<user_id>/toggle_dormant", methods=["POST"])
    @admin_required
    def admin_toggle_dormant(user_id):
        if not EmptyForm().validate_on_submit():
            abort(400)
        u = User.query.get_or_404(user_id)
        u.status = "active" if u.is_dormant else "dormant"
        db.session.commit()
        audit.info(f"ADMIN_DORMANT user={u.username} -> {u.status}")
        flash(f"{u.username} 상태: {u.status}")
        return redirect(url_for("admin"))

    @app.route("/admin/product/<product_id>/toggle_block", methods=["POST"])
    @admin_required
    def admin_toggle_block(product_id):
        if not EmptyForm().validate_on_submit():
            abort(400)
        p = Product.query.get_or_404(product_id)
        p.status = "active" if p.status == "blocked" else "blocked"
        db.session.commit()
        audit.info(f"ADMIN_BLOCK product={p.id} -> {p.status}")
        flash(f"상품 상태: {p.status}")
        return redirect(url_for("admin"))


# ------------------------------------------------------------ domain logic
def _apply_moderation(ttype, tid, target):
    """신고 누적 임계 초과 시 상품 차단 / 유저 휴면 자동 전환.

    호출 시점에 이번 신고 Report는 세션에 add된 상태다. flush로 반영한 뒤
    집계하면 방금 신고를 포함한 정확한 누적 신고수가 된다(중복 카운트 방지).
    """
    from flask import current_app
    db.session.flush()
    count = Report.query.filter_by(target_id=tid).count()
    if ttype == "product":
        target.report_count = count
        if count >= current_app.config["REPORT_BLOCK_THRESHOLD"]:
            target.status = "blocked"
            audit.info(f"AUTO_BLOCK product={tid} reports={count}")
    else:  # user
        if count >= current_app.config["REPORT_DORMANT_THRESHOLD"]:
            target.status = "dormant"
            audit.info(f"AUTO_DORMANT user={tid} reports={count}")


def _do_transfer(sender_id, receiver_id, amount):
    """원자적 송금. 잔액 부족/음수 방지, 조건부 UPDATE로 경합 방어."""
    if amount <= 0:
        raise ValueError("송금액은 1원 이상이어야 합니다.")
    # 조건부 차감: balance >= amount 인 행만 감소(음수 잔액 원천 차단)
    updated = (User.query
               .filter(User.id == sender_id, User.balance >= amount)
               .update({User.balance: User.balance - amount},
                       synchronize_session=False))
    if updated == 0:
        db.session.rollback()
        raise ValueError("잔액이 부족합니다.")
    User.query.filter(User.id == receiver_id).update(
        {User.balance: User.balance + amount}, synchronize_session=False)
    db.session.add(Transfer(sender_id=sender_id, receiver_id=receiver_id, amount=amount))
    db.session.commit()


# ---------------------------------------------------------- error handlers
def register_error_handlers(app):
    @app.errorhandler(400)
    def bad_request(e):
        return render_template("error.html", code=400, msg="잘못된 요청입니다."), 400

    @app.errorhandler(403)
    def forbidden(e):
        return render_template("error.html", code=403, msg="접근 권한이 없습니다."), 403

    @app.errorhandler(404)
    def not_found(e):
        return render_template("error.html", code=404, msg="페이지를 찾을 수 없습니다."), 404

    @app.errorhandler(429)
    def too_many(e):
        return render_template("error.html", code=429, msg="요청이 너무 많습니다. 잠시 후 다시 시도하세요."), 429

    @app.errorhandler(500)
    def server_error(e):
        # 내부 스택/DB 정보 비노출
        return render_template("error.html", code=500, msg="서버 오류가 발생했습니다."), 500


app = create_app()

if __name__ == "__main__":
    import os
    port = int(os.environ.get("PORT", 5001))
    # debug=False: Werkzeug 디버거(RCE) 및 스택 노출 방지
    app.socketio.run(app, host="127.0.0.1", port=port, debug=False,
                     allow_unsafe_werkzeug=True)
