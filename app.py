"""
Aadhaar Pre-Enrolment & Service Management Platform — v5
Roles: admin, csc_operator (self-register), aadhaar_operator (admin-created only)

Features:
- CSC operator self-registration + login
- Aadhaar operator login with admin-issued credentials only
- Separate admin login URL (/admin/login)
- Mock payment gateway with token + datetime + token number
- Aadhaar operator submits proof of completion
- Admin approves completed work and sets commission split (per task)
- Wallet system: CSC pays -> escrow -> on approval split to operator + admin; on rejection -> refund to CSC
- In-app notifications (free, no SMTP)
- PWA: installable, offline shell, persistent login (remember=True)
- All unauthorized actions show a friendly popup, never crash the site
- Render one-click deploy (render.yaml + DATABASE_URL fallback to SQLite)
"""
import os, io, uuid, secrets, socket, json
from datetime import datetime, date, timedelta
from functools import wraps

import bcrypt
from flask import (Flask, render_template, request, redirect, url_for, flash,
                   jsonify, send_file, abort, session)
from flask_sqlalchemy import SQLAlchemy
from flask_login import (LoginManager, UserMixin, login_user, logout_user,
                         login_required, current_user)
from flask_migrate import Migrate
from werkzeug.utils import secure_filename
from werkzeug.exceptions import HTTPException
from sqlalchemy import func, or_
from reportlab.pdfgen import canvas
from reportlab.lib.pagesizes import A4

# ----------------- App Configuration -----------------
app = Flask(__name__)
os.makedirs(os.path.join(app.root_path, "instance"), exist_ok=True)
DEFAULT_DB = "sqlite:///" + os.path.join(app.root_path, "instance", "aadhaar.db")
db_url = os.environ.get("DATABASE_URL", "").strip() or DEFAULT_DB
if db_url.startswith("postgres://"):
    db_url = db_url.replace("postgres://", "postgresql://", 1)
if db_url.startswith("postgresql://"):
    try:
        host = db_url.split("@", 1)[1].split("/", 1)[0].split(":")[0]
        socket.gethostbyname(host)
    except Exception:
        print("[WARN] DB host unreachable; falling back to SQLite")
        db_url = DEFAULT_DB

app.config.update(
    SQLALCHEMY_DATABASE_URI=db_url,
    SQLALCHEMY_TRACK_MODIFICATIONS=False,
    SECRET_KEY=os.environ.get("SECRET_KEY", secrets.token_hex(32)),
    MAX_CONTENT_LENGTH=15 * 1024 * 1024,
    UPLOAD_FOLDER=os.path.join(app.root_path, "static", "uploads"),
    PROOF_FOLDER=os.path.join(app.root_path, "static", "proofs"),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    REMEMBER_COOKIE_DURATION=timedelta(days=30),
    PERMANENT_SESSION_LIFETIME=timedelta(days=30),
)
os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
os.makedirs(app.config["PROOF_FOLDER"], exist_ok=True)

db = SQLAlchemy(app)
migrate = Migrate(app, db)
login_manager = LoginManager(app)
login_manager.login_view = "login"
login_manager.login_message = "Please sign in to continue."
login_manager.login_message_category = "error"

ALLOWED_EXT = {"png", "jpg", "jpeg", "pdf"}
ROLES = ("admin", "csc_operator", "aadhaar_operator")
ROLE_LABEL = {"admin": "Admin", "csc_operator": "CSC Operator", "aadhaar_operator": "Aadhaar Operator"}

DEFAULT_FEE = float(os.environ.get("DEFAULT_FEE", "100"))
ADMIN_DEFAULT_USER = os.environ.get("ADMIN_USERNAME", "admin")
ADMIN_DEFAULT_PASS = os.environ.get("ADMIN_PASSWORD", "admin123")


# ----------------- Models -----------------
class User(UserMixin, db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=True)
    mobile = db.Column(db.String(15), nullable=True)
    password_hash = db.Column(db.String(255), nullable=False)
    password_plain = db.Column(db.String(255), nullable=True)  # admin can view
    full_name = db.Column(db.String(120))
    role = db.Column(db.String(30), default="csc_operator", index=True)
    branch_id = db.Column(db.Integer, db.ForeignKey("branches.id"), nullable=True)
    is_active = db.Column(db.Boolean, default=True)
    wallet_balance = db.Column(db.Float, default=0.0)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    last_login = db.Column(db.DateTime)
    failed_logins = db.Column(db.Integer, default=0)

    def set_password(self, pw):
        self.password_hash = bcrypt.hashpw(pw.encode(), bcrypt.gensalt()).decode()
        self.password_plain = pw

    def check_password(self, pw):
        try:
            return bcrypt.checkpw(pw.encode(), self.password_hash.encode())
        except Exception:
            return False


class Branch(db.Model):
    __tablename__ = "branches"
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    address = db.Column(db.Text)
    city = db.Column(db.String(80))
    phone = db.Column(db.String(20))
    manager_name = db.Column(db.String(120))
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class Enrolment(db.Model):
    __tablename__ = "enrolments"
    id = db.Column(db.Integer, primary_key=True)
    ref_no = db.Column(db.String(40), unique=True, index=True)
    token_number = db.Column(db.String(20), index=True)

    csc_operator_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    branch_id = db.Column(db.Integer, db.ForeignKey("branches.id"))

    aadhaar_operator_id = db.Column(db.Integer, db.ForeignKey("users.id"))
    urn = db.Column(db.String(40))
    eid = db.Column(db.String(40))
    aadhaar_number = db.Column(db.String(20))
    processed_at = db.Column(db.DateTime)
    proof_file = db.Column(db.String(255))   # proof uploaded by aadhaar operator

    service_type = db.Column(db.String(40))
    full_name = db.Column(db.String(120))
    father_name = db.Column(db.String(120))
    dob = db.Column(db.Date)
    gender = db.Column(db.String(10))
    address_line = db.Column(db.Text)
    city = db.Column(db.String(80))
    state = db.Column(db.String(80))
    pincode = db.Column(db.String(10))
    mobile = db.Column(db.String(15))
    email = db.Column(db.String(120))
    existing_aadhaar = db.Column(db.String(20))

    fee = db.Column(db.Float, default=0.0)
    payment_method = db.Column(db.String(20))
    payment_status = db.Column(db.String(20), default="pending")  # pending/paid/refunded
    payment_token = db.Column(db.String(40))
    paid_at = db.Column(db.DateTime)

    # Commission (admin-set, per-task, on approval)
    operator_commission = db.Column(db.Float, default=0.0)
    admin_commission = db.Column(db.Float, default=0.0)
    approved_by_admin = db.Column(db.Boolean, default=False)
    approved_at = db.Column(db.DateTime)

    status = db.Column(db.String(30), default="awaiting_payment", index=True)
    # awaiting_payment -> pending_aadhaar -> in_progress -> submitted -> approved | rejected -> refunded
    operator_notes = db.Column(db.Text)
    rejection_reason = db.Column(db.Text)

    created_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    csc = db.relationship("User", foreign_keys=[csc_operator_id])
    aop = db.relationship("User", foreign_keys=[aadhaar_operator_id])
    branch = db.relationship("Branch")


class Document(db.Model):
    __tablename__ = "documents"
    id = db.Column(db.Integer, primary_key=True)
    enrolment_id = db.Column(db.Integer, db.ForeignKey("enrolments.id"))
    doc_type = db.Column(db.String(40))
    file_name = db.Column(db.String(255))
    stored_name = db.Column(db.String(255))
    uploaded_at = db.Column(db.DateTime, default=datetime.utcnow)


class ActivityLog(db.Model):
    __tablename__ = "activity_logs"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"))
    action = db.Column(db.String(120))
    detail = db.Column(db.Text)
    ip = db.Column(db.String(60))
    created_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)


class Notification(db.Model):
    __tablename__ = "notifications"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), index=True)
    title = db.Column(db.String(200))
    body = db.Column(db.Text)
    link = db.Column(db.String(200))
    is_read = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)


class WalletTxn(db.Model):
    __tablename__ = "wallet_txns"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), index=True)
    enrolment_id = db.Column(db.Integer, db.ForeignKey("enrolments.id"))
    amount = db.Column(db.Float)   # +credit / -debit
    kind = db.Column(db.String(30))  # payment, commission, refund, payout
    note = db.Column(db.String(200))
    created_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)


class Expense(db.Model):
    __tablename__ = "expenses"
    id = db.Column(db.Integer, primary_key=True)
    branch_id = db.Column(db.Integer, db.ForeignKey("branches.id"))
    category = db.Column(db.String(40))
    amount = db.Column(db.Float)
    note = db.Column(db.String(200))
    spent_on = db.Column(db.Date, default=date.today)


# ----------------- Helpers -----------------
@login_manager.user_loader
def load_user(uid):
    return db.session.get(User, int(uid))


def log(action, detail=""):
    try:
        uid = current_user.id if current_user.is_authenticated else None
        db.session.add(ActivityLog(user_id=uid, action=action, detail=detail, ip=request.remote_addr))
        db.session.commit()
    except Exception:
        db.session.rollback()


def notify(user_id, title, body, link=""):
    try:
        db.session.add(Notification(user_id=user_id, title=title, body=body, link=link))
        db.session.commit()
    except Exception:
        db.session.rollback()


def roles_required(*roles):
    """Friendly auth gate - never abort/500, always show popup-style flash + redirect."""
    def deco(fn):
        @wraps(fn)
        def wrap(*a, **kw):
            if not current_user.is_authenticated:
                flash("Please sign in to continue.", "error")
                return redirect(url_for("login", next=request.path))
            if current_user.role not in roles:
                flash(f"⚠️ You are not authorised for this action. Required: {', '.join(ROLE_LABEL[r] for r in roles)}", "error")
                return redirect(url_for("dashboard"))
            return fn(*a, **kw)
        return wrap
    return deco


def allowed_file(name):
    return "." in name and name.rsplit(".", 1)[1].lower() in ALLOWED_EXT


def gen_ref():
    return "PE" + datetime.utcnow().strftime("%y%m%d") + secrets.token_hex(3).upper()


def gen_token():
    """Daily token number like T-20260607-0001"""
    today = datetime.utcnow().strftime("%Y%m%d")
    cnt = Enrolment.query.filter(Enrolment.token_number.like(f"T-{today}-%")).count() + 1
    return f"T-{today}-{cnt:04d}"


FEE_MAP = {"new": DEFAULT_FEE, "update_mobile": 50, "update_address": 50,
           "name_correction": 100, "dob_correction": 100, "biometric": 100}
SERVICE_LABEL = {"new": "New Aadhaar", "update_mobile": "Mobile Update",
                 "update_address": "Address Update", "name_correction": "Name Correction",
                 "dob_correction": "DOB Correction", "biometric": "Biometric Update"}


@app.context_processor
def inject_globals():
    unread = 0
    if current_user.is_authenticated:
        try:
            unread = Notification.query.filter_by(user_id=current_user.id, is_read=False).count()
        except Exception:
            unread = 0
    return dict(ROLE_LABEL=ROLE_LABEL, SERVICE_LABEL=SERVICE_LABEL, unread_count=unread)


# ----------------- Error handler (never shuts down site) -----------------
@app.errorhandler(Exception)
def handle_any_error(e):
    code = e.code if isinstance(e, HTTPException) else 500
    msg = e.description if isinstance(e, HTTPException) else f"{type(e).__name__}: {e}"
    print("[ERROR]", code, msg)
    db.session.rollback()
    if request.path.startswith("/api/"):
        return jsonify(error=str(msg)), code
    # auth/permission errors -> friendly popup, never raw page
    if code in (401, 403):
        flash(f"⚠️ {msg or 'You are not authorised. Please contact your admin.'}", "error")
        try:
            return redirect(url_for("dashboard") if current_user.is_authenticated else url_for("login"))
        except Exception:
            return redirect("/")
    try:
        return render_template("error.html", code=code, message=msg), code
    except Exception:
        return f"Error {code}: {msg}", code


# ============================================================
# AUTH
# ============================================================
@app.route("/")
def index():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))
    return render_template("landing.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    """Login for CSC and Aadhaar operators (role tabs). Admin uses /admin/login."""
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))
    selected_role = request.args.get("role", "csc_operator")
    if selected_role not in ("csc_operator", "aadhaar_operator"):
        selected_role = "csc_operator"

    if request.method == "POST":
        ident = request.form.get("identifier", "").strip()
        pw = request.form.get("password", "")
        role_choice = request.form.get("role", "csc_operator")
        user = User.query.filter(or_(User.username == ident, User.email == ident, User.mobile == ident)).first()
        if user and user.role == "admin":
            flash("Admins must sign in via the admin URL.", "error")
            return redirect(url_for("admin_login"))
        if user and user.is_active and user.check_password(pw):
            if user.role != role_choice:
                flash(f"This account is registered as {ROLE_LABEL.get(user.role,'')}. Please pick the correct tab.", "error")
                return render_template("login.html", selected_role=role_choice)
            user.last_login = datetime.utcnow()
            user.failed_logins = 0
            db.session.commit()
            login_user(user, remember=True)
            session.permanent = True
            log("login", user.role)
            nxt = request.args.get("next")
            return redirect(nxt or url_for("dashboard"))
        if user:
            user.failed_logins = (user.failed_logins or 0) + 1
            db.session.commit()
        flash("Invalid credentials or account inactive.", "error")
        selected_role = role_choice
    return render_template("login.html", selected_role=selected_role)


@app.route("/register", methods=["GET", "POST"])
def register():
    """Only CSC operators can self-register. Aadhaar operators are admin-created."""
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        try:
            u = request.form.get("username", "").strip()
            email = request.form.get("email", "").strip() or None
            mobile = request.form.get("mobile", "").strip() or None
            pw = request.form.get("password", "")
            full_name = request.form.get("full_name", "").strip()
            if not u or not pw or len(pw) < 6:
                flash("Username and password (6+ chars) required.", "error")
                return render_template("register.html")
            if User.query.filter_by(username=u).first():
                flash("That username is already taken.", "error")
                return render_template("register.html")
            if email and User.query.filter_by(email=email).first():
                flash("That email is already registered.", "error")
                return render_template("register.html")
            user = User(username=u, email=email, mobile=mobile,
                        full_name=full_name or u, role="csc_operator")
            user.set_password(pw)
            db.session.add(user); db.session.commit()
            login_user(user, remember=True)
            session.permanent = True
            notify(user.id, "Welcome!", "Your CSC operator account is ready. Start by creating a new enrolment.", url_for("csc_dashboard"))
            log("register", u)
            flash("Account created — welcome!", "success")
            return redirect(url_for("csc_dashboard"))
        except Exception as ex:
            db.session.rollback()
            flash(f"Could not register: {ex}", "error")
    return render_template("register.html")


@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if current_user.is_authenticated and current_user.role == "admin":
        return redirect(url_for("admin_dashboard"))
    if request.method == "POST":
        ident = request.form.get("identifier", "").strip()
        pw = request.form.get("password", "")
        user = User.query.filter(or_(User.username == ident, User.email == ident)).first()
        if user and user.role == "admin" and user.is_active and user.check_password(pw):
            user.last_login = datetime.utcnow()
            db.session.commit()
            login_user(user, remember=True)
            session.permanent = True
            log("admin_login", user.username)
            return redirect(url_for("admin_dashboard"))
        flash("Invalid admin credentials.", "error")
    return render_template("admin_login.html")


@app.route("/logout")
@login_required
def logout():
    log("logout")
    logout_user()
    flash("You have been signed out.", "success")
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    r = current_user.role
    if r == "admin": return redirect(url_for("admin_dashboard"))
    if r == "csc_operator": return redirect(url_for("csc_dashboard"))
    if r == "aadhaar_operator": return redirect(url_for("aadhaar_dashboard"))
    logout_user()
    flash("Unknown role.", "error")
    return redirect(url_for("login"))


# ============================================================
# NOTIFICATIONS
# ============================================================
@app.route("/notifications")
@login_required
def notifications():
    items = Notification.query.filter_by(user_id=current_user.id).order_by(Notification.created_at.desc()).limit(100).all()
    # mark all read on view
    Notification.query.filter_by(user_id=current_user.id, is_read=False).update({"is_read": True})
    db.session.commit()
    return render_template("notifications.html", items=items)


@app.route("/api/notifications/unread")
@login_required
def api_unread():
    n = Notification.query.filter_by(user_id=current_user.id, is_read=False).count()
    return jsonify(unread=n)


# ============================================================
# CSC OPERATOR
# ============================================================
@app.route("/csc")
@roles_required("csc_operator", "admin")
def csc_dashboard():
    q = Enrolment.query
    if current_user.role == "csc_operator":
        q = q.filter_by(csc_operator_id=current_user.id)
    items = q.order_by(Enrolment.created_at.desc()).limit(200).all()
    stats = {
        "total": q.count(),
        "awaiting_payment": q.filter(Enrolment.status == "awaiting_payment").count(),
        "pending": q.filter(Enrolment.status == "pending_aadhaar").count(),
        "in_progress": q.filter(Enrolment.status == "in_progress").count(),
        "submitted": q.filter(Enrolment.status == "submitted").count(),
        "approved": q.filter(Enrolment.status == "approved").count(),
        "rejected": q.filter(Enrolment.status.in_(["rejected", "refunded"])).count(),
    }
    wallet = current_user.wallet_balance or 0.0
    return render_template("csc/dashboard.html", items=items, stats=stats, wallet=wallet)


@app.route("/csc/new", methods=["GET", "POST"])
@roles_required("csc_operator", "admin")
def csc_new():
    branches = Branch.query.filter_by(is_active=True).all()
    if request.method == "POST":
        try:
            st = request.form.get("service_type", "new")
            e = Enrolment(
                ref_no=gen_ref(),
                token_number=gen_token(),
                csc_operator_id=current_user.id,
                branch_id=int(request.form.get("branch_id") or 0) or None,
                service_type=st,
                full_name=request.form.get("full_name", "").strip(),
                father_name=request.form.get("father_name", "").strip(),
                dob=datetime.strptime(request.form["dob"], "%Y-%m-%d").date() if request.form.get("dob") else None,
                gender=request.form.get("gender"),
                address_line=request.form.get("address_line"),
                city=request.form.get("city"),
                state=request.form.get("state"),
                pincode=request.form.get("pincode"),
                mobile=request.form.get("mobile"),
                email=request.form.get("email"),
                existing_aadhaar=request.form.get("existing_aadhaar"),
                fee=FEE_MAP.get(st, DEFAULT_FEE),
                payment_method="online",
                payment_status="pending",
                status="awaiting_payment",
            )
            db.session.add(e); db.session.flush()
            for field, dtype in [("photo", "photo"), ("id_proof", "id_proof"),
                                 ("address_proof", "address_proof"), ("dob_proof", "dob_proof")]:
                f = request.files.get(field)
                if f and f.filename and allowed_file(f.filename):
                    ext = f.filename.rsplit(".", 1)[1].lower()
                    stored = f"{uuid.uuid4().hex}.{ext}"
                    f.save(os.path.join(app.config["UPLOAD_FOLDER"], stored))
                    db.session.add(Document(enrolment_id=e.id, doc_type=dtype,
                                            file_name=secure_filename(f.filename), stored_name=stored))
            db.session.commit()
            log("csc_create", e.ref_no)
            flash(f"Form saved (Token {e.token_number}). Please complete payment to forward to Aadhaar operator.", "success")
            return redirect(url_for("csc_pay", eid=e.id))
        except Exception as ex:
            db.session.rollback()
            flash(f"Could not save: {type(ex).__name__}: {ex}", "error")
    return render_template("csc/new.html", branches=branches, fees=FEE_MAP)


@app.route("/csc/pay/<int:eid>", methods=["GET", "POST"])
@roles_required("csc_operator", "admin")
def csc_pay(eid):
    e = Enrolment.query.get_or_404(eid)
    if current_user.role == "csc_operator" and e.csc_operator_id != current_user.id:
        flash("⚠️ This enrolment doesn't belong to you.", "error")
        return redirect(url_for("csc_dashboard"))
    if request.method == "POST":
        if e.payment_status == "paid":
            flash("Already paid.", "success")
            return redirect(url_for("csc_view", eid=e.id))
        # Mock payment success
        e.payment_status = "paid"
        e.payment_token = "MOCK" + secrets.token_hex(8).upper()
        e.paid_at = datetime.utcnow()
        e.status = "pending_aadhaar"
        # debit CSC wallet only conceptually; we record txn
        db.session.add(WalletTxn(user_id=e.csc_operator_id, enrolment_id=e.id,
                                 amount=-e.fee, kind="payment",
                                 note=f"Paid for {e.ref_no}"))
        db.session.commit()
        notify(e.csc_operator_id, "Payment successful",
               f"Token {e.token_number} • ₹{e.fee} • {e.paid_at.strftime('%d %b %Y %H:%M')}",
               url_for("csc_view", eid=e.id))
        # notify all aadhaar operators
        for op in User.query.filter_by(role="aadhaar_operator", is_active=True).all():
            notify(op.id, "New task in queue",
                   f"Token {e.token_number} — {SERVICE_LABEL.get(e.service_type, e.service_type)}",
                   url_for("aadhaar_dashboard"))
        log("csc_pay", e.ref_no)
        return redirect(url_for("csc_pay_success", eid=e.id))
    return render_template("csc/pay.html", e=e)


@app.route("/csc/pay/<int:eid>/success")
@roles_required("csc_operator", "admin")
def csc_pay_success(eid):
    e = Enrolment.query.get_or_404(eid)
    return render_template("csc/pay_success.html", e=e)


@app.route("/csc/view/<int:eid>")
@login_required
def csc_view(eid):
    e = Enrolment.query.get_or_404(eid)
    if current_user.role == "csc_operator" and e.csc_operator_id != current_user.id:
        flash("⚠️ Not your enrolment.", "error")
        return redirect(url_for("csc_dashboard"))
    docs = Document.query.filter_by(enrolment_id=eid).all()
    return render_template("csc/view.html", e=e, docs=docs)


@app.route("/csc/receipt/<int:eid>")
@login_required
def csc_receipt(eid):
    e = Enrolment.query.get_or_404(eid)
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4)
    c.setFont("Helvetica-Bold", 16); c.drawString(50, 800, "Aadhaar Pre-Enrolment Receipt")
    c.setFont("Helvetica", 11); y = 760
    for label, val in [("Token", e.token_number or ""), ("Ref No", e.ref_no),
                       ("Name", e.full_name or ""),
                       ("Service", SERVICE_LABEL.get(e.service_type, e.service_type or "")),
                       ("Mobile", e.mobile or ""), ("Status", e.status),
                       ("URN", e.urn or "—"), ("EID", e.eid or "—"),
                       ("Fee", f"Rs. {e.fee}"), ("Payment", e.payment_status),
                       ("Payment Token", e.payment_token or "—"),
                       ("Date", (e.paid_at or e.created_at).strftime("%Y-%m-%d %H:%M"))]:
        c.drawString(50, y, f"{label}: {val}"); y -= 22
    c.showPage(); c.save(); buf.seek(0)
    return send_file(buf, as_attachment=True, download_name=f"receipt_{e.ref_no}.pdf", mimetype="application/pdf")


# ============================================================
# AADHAAR OPERATOR
# ============================================================
@app.route("/aadhaar")
@roles_required("aadhaar_operator", "admin")
def aadhaar_dashboard():
    pending = Enrolment.query.filter(Enrolment.status.in_(["pending_aadhaar", "in_progress"])).order_by(Enrolment.created_at.asc()).all()
    my_submitted = Enrolment.query.filter_by(aadhaar_operator_id=current_user.id, status="submitted").all() if current_user.role == "aadhaar_operator" else []
    completed_today = Enrolment.query.filter(Enrolment.status == "approved",
                                             Enrolment.approved_at >= datetime.utcnow().replace(hour=0, minute=0, second=0, microsecond=0)).count()
    stats = {
        "queue": len(pending),
        "submitted": len(my_submitted),
        "completed_today": completed_today,
        "my_total": Enrolment.query.filter_by(aadhaar_operator_id=current_user.id).count() if current_user.role == "aadhaar_operator" else Enrolment.query.count(),
    }
    wallet = current_user.wallet_balance or 0.0
    return render_template("aadhaar/dashboard.html", pending=pending,
                           my_submitted=my_submitted, stats=stats, wallet=wallet)


@app.route("/aadhaar/process/<int:eid>", methods=["GET", "POST"])
@roles_required("aadhaar_operator", "admin")
def aadhaar_process(eid):
    e = Enrolment.query.get_or_404(eid)
    docs = Document.query.filter_by(enrolment_id=eid).all()
    if request.method == "POST":
        action = request.form.get("action")
        e.aadhaar_operator_id = current_user.id
        e.operator_notes = request.form.get("notes", e.operator_notes)
        if action == "start":
            e.status = "in_progress"
        elif action == "submit":
            # require proof
            f = request.files.get("proof")
            if not (f and f.filename and allowed_file(f.filename)):
                flash("Please upload proof of completion (PDF/JPG/PNG).", "error")
                return redirect(url_for("aadhaar_process", eid=eid))
            ext = f.filename.rsplit(".", 1)[1].lower()
            stored = f"proof_{uuid.uuid4().hex}.{ext}"
            f.save(os.path.join(app.config["PROOF_FOLDER"], stored))
            e.proof_file = stored
            e.urn = request.form.get("urn", "").strip() or e.urn
            e.eid = request.form.get("eid", "").strip() or ("EID" + secrets.token_hex(6).upper())
            e.aadhaar_number = request.form.get("aadhaar_number", "").strip() or e.aadhaar_number
            e.status = "submitted"
            e.processed_at = datetime.utcnow()
            notify(e.csc_operator_id, "Work submitted",
                   f"Token {e.token_number} submitted by operator — awaiting admin approval.",
                   url_for("csc_view", eid=e.id))
            for adm in User.query.filter_by(role="admin").all():
                notify(adm.id, "Approval needed",
                       f"Token {e.token_number} submitted — review proof and approve commission.",
                       url_for("admin_approvals"))
        elif action == "reject":
            e.status = "rejected"
            e.rejection_reason = request.form.get("rejection_reason", "Rejected by operator")
            notify(e.csc_operator_id, "Enrolment rejected",
                   f"Token {e.token_number} rejected: {e.rejection_reason}",
                   url_for("csc_view", eid=e.id))
        db.session.commit()
        log("aadhaar_update", f"{e.ref_no}:{e.status}")
        flash(f"Enrolment {e.ref_no} marked {e.status}.", "success")
        return redirect(url_for("aadhaar_dashboard"))
    return render_template("aadhaar/process.html", e=e, docs=docs)


# ============================================================
# ADMIN
# ============================================================
@app.route("/admin")
def admin_root():
    if current_user.is_authenticated and current_user.role == "admin":
        return redirect(url_for("admin_dashboard"))
    return redirect(url_for("admin_login"))


@app.route("/admin/dashboard")
@roles_required("admin")
def admin_dashboard():
    today = datetime.utcnow().replace(hour=0, minute=0, second=0, microsecond=0)
    stats = {
        "operators_csc": User.query.filter_by(role="csc_operator").count(),
        "operators_aad": User.query.filter_by(role="aadhaar_operator").count(),
        "branches": Branch.query.count(),
        "enr_total": Enrolment.query.count(),
        "enr_pending": Enrolment.query.filter(Enrolment.status.in_(["pending_aadhaar", "in_progress"])).count(),
        "enr_submitted": Enrolment.query.filter_by(status="submitted").count(),
        "enr_approved": Enrolment.query.filter_by(status="approved").count(),
        "enr_today": Enrolment.query.filter(Enrolment.created_at >= today).count(),
        "revenue": db.session.query(func.coalesce(func.sum(Enrolment.fee), 0)).filter_by(payment_status="paid").scalar() or 0,
        "admin_earnings": db.session.query(func.coalesce(func.sum(Enrolment.admin_commission), 0)).filter_by(approved_by_admin=True).scalar() or 0,
    }
    recent = Enrolment.query.order_by(Enrolment.created_at.desc()).limit(15).all()
    return render_template("admin/dashboard.html", stats=stats, recent=recent)


@app.route("/admin/approvals", methods=["GET", "POST"])
@roles_required("admin")
def admin_approvals():
    if request.method == "POST":
        eid = int(request.form.get("eid"))
        action = request.form.get("action")
        e = Enrolment.query.get_or_404(eid)
        if action == "approve":
            try:
                op_comm = float(request.form.get("operator_commission") or 0)
                ad_comm = float(request.form.get("admin_commission") or 0)
            except ValueError:
                flash("Enter valid commission amounts.", "error")
                return redirect(url_for("admin_approvals"))
            if op_comm + ad_comm > (e.fee or 0):
                flash(f"Total commission (₹{op_comm+ad_comm}) cannot exceed fee paid (₹{e.fee}).", "error")
                return redirect(url_for("admin_approvals"))
            e.operator_commission = op_comm
            e.admin_commission = ad_comm
            e.approved_by_admin = True
            e.approved_at = datetime.utcnow()
            e.status = "approved"
            # credit wallets
            if e.aadhaar_operator_id and op_comm > 0:
                op = db.session.get(User, e.aadhaar_operator_id)
                op.wallet_balance = (op.wallet_balance or 0) + op_comm
                db.session.add(WalletTxn(user_id=op.id, enrolment_id=e.id,
                                         amount=op_comm, kind="commission",
                                         note=f"Commission for {e.token_number}"))
                notify(op.id, "Commission credited",
                       f"₹{op_comm} credited for token {e.token_number}.", url_for("aadhaar_dashboard"))
            # csc share = fee - op_comm - ad_comm  (kept as their margin to client)
            csc_share = (e.fee or 0) - op_comm - ad_comm
            if csc_share > 0 and e.csc_operator_id:
                cu = db.session.get(User, e.csc_operator_id)
                cu.wallet_balance = (cu.wallet_balance or 0) + csc_share
                db.session.add(WalletTxn(user_id=cu.id, enrolment_id=e.id,
                                         amount=csc_share, kind="payout",
                                         note=f"Net margin for {e.token_number}"))
            notify(e.csc_operator_id, "Work approved",
                   f"Token {e.token_number} approved by admin.", url_for("csc_view", eid=e.id))
            db.session.commit()
            flash(f"Approved {e.token_number}. Commissions credited.", "success")
        elif action == "refund":
            reason = request.form.get("reason", "Work not completed")
            if e.payment_status == "paid":
                e.payment_status = "refunded"
                db.session.add(WalletTxn(user_id=e.csc_operator_id, enrolment_id=e.id,
                                         amount=e.fee or 0, kind="refund",
                                         note=f"Refund for {e.token_number}: {reason}"))
                cu = db.session.get(User, e.csc_operator_id)
                cu.wallet_balance = (cu.wallet_balance or 0) + (e.fee or 0)
            e.status = "refunded"
            e.rejection_reason = reason
            notify(e.csc_operator_id, "Refund issued",
                   f"₹{e.fee} refunded for token {e.token_number}: {reason}",
                   url_for("csc_view", eid=e.id))
            db.session.commit()
            flash(f"Refunded {e.token_number}.", "success")
        return redirect(url_for("admin_approvals"))
    items = Enrolment.query.filter_by(status="submitted").order_by(Enrolment.processed_at.asc()).all()
    return render_template("admin/approvals.html", items=items)


@app.route("/admin/operators", methods=["GET", "POST"])
@roles_required("admin")
def admin_operators():
    branches = Branch.query.all()
    if request.method == "POST":
        try:
            u = request.form["username"].strip()
            role = request.form.get("role", "aadhaar_operator")
            if role not in ("csc_operator", "aadhaar_operator", "admin"):
                role = "aadhaar_operator"
            if User.query.filter_by(username=u).first():
                flash("Username already exists.", "error")
            else:
                op = User(username=u, email=request.form.get("email") or None,
                          mobile=request.form.get("mobile") or None,
                          full_name=request.form.get("full_name"), role=role,
                          branch_id=int(request.form.get("branch_id") or 0) or None)
                op.set_password(request.form["password"])
                db.session.add(op); db.session.commit()
                log("operator_create", f"{u}:{role}")
                flash(f"{ROLE_LABEL[role]} '{u}' created. Share login details with them.", "success")
        except Exception as ex:
            db.session.rollback()
            flash(f"Could not create: {ex}", "error")
        return redirect(url_for("admin_operators"))
    ops = User.query.filter(User.role.in_(["csc_operator", "aadhaar_operator", "admin"])).order_by(User.created_at.desc()).all()
    return render_template("admin/operators.html", ops=ops, branches=branches)


@app.route("/admin/operator/<int:uid>/reset", methods=["POST"])
@roles_required("admin")
def admin_reset_pw(uid):
    op = User.query.get_or_404(uid)
    new_pw = request.form.get("new_password") or secrets.token_urlsafe(8)
    op.set_password(new_pw); db.session.commit()
    log("password_reset", op.username)
    flash(f"Password for {op.username} reset to: {new_pw}", "success")
    return redirect(url_for("admin_operators"))


@app.route("/admin/operator/<int:uid>/toggle", methods=["POST"])
@roles_required("admin")
def admin_toggle_op(uid):
    op = User.query.get_or_404(uid)
    if op.id == current_user.id:
        flash("You cannot suspend yourself.", "error")
        return redirect(url_for("admin_operators"))
    op.is_active = not op.is_active; db.session.commit()
    flash(f"{op.username} {'activated' if op.is_active else 'suspended'}.", "success")
    return redirect(url_for("admin_operators"))


@app.route("/admin/operator/<int:uid>/delete", methods=["POST"])
@roles_required("admin")
def admin_delete_op(uid):
    op = User.query.get_or_404(uid)
    if op.id == current_user.id:
        flash("You cannot delete yourself.", "error")
    else:
        db.session.delete(op); db.session.commit()
        flash(f"Deleted {op.username}.", "success")
    return redirect(url_for("admin_operators"))


@app.route("/admin/branches", methods=["GET", "POST"])
@roles_required("admin")
def admin_branches():
    if request.method == "POST":
        b = Branch(name=request.form["name"], address=request.form.get("address"),
                   city=request.form.get("city"), phone=request.form.get("phone"),
                   manager_name=request.form.get("manager_name"))
        db.session.add(b); db.session.commit()
        flash("Branch created.", "success")
        return redirect(url_for("admin_branches"))
    return render_template("admin/branches.html", branches=Branch.query.all())


@app.route("/admin/enrolments")
@roles_required("admin")
def admin_enrolments():
    qstr = request.args.get("q", "").strip()
    status = request.args.get("status", "").strip()
    q = Enrolment.query
    if qstr:
        like = f"%{qstr}%"
        q = q.filter(or_(Enrolment.ref_no.ilike(like), Enrolment.token_number.ilike(like),
                         Enrolment.full_name.ilike(like), Enrolment.mobile.ilike(like),
                         Enrolment.urn.ilike(like), Enrolment.aadhaar_number.ilike(like)))
    if status:
        q = q.filter(Enrolment.status == status)
    items = q.order_by(Enrolment.created_at.desc()).limit(500).all()
    return render_template("admin/enrolments.html", items=items, qstr=qstr, status=status)


@app.route("/admin/revenue", methods=["GET", "POST"])
@roles_required("admin")
def admin_revenue():
    if request.method == "POST":
        e = Expense(branch_id=int(request.form.get("branch_id") or 0) or None,
                    category=request.form["category"], amount=float(request.form["amount"]),
                    note=request.form.get("note"))
        db.session.add(e); db.session.commit()
        flash("Expense recorded.", "success")
        return redirect(url_for("admin_revenue"))
    paid = Enrolment.query.filter_by(payment_status="paid").order_by(Enrolment.created_at.desc()).limit(200).all()
    expenses = Expense.query.order_by(Expense.spent_on.desc()).limit(200).all()
    total_rev = db.session.query(func.coalesce(func.sum(Enrolment.fee), 0)).filter_by(payment_status="paid").scalar() or 0
    total_exp = db.session.query(func.coalesce(func.sum(Expense.amount), 0)).scalar() or 0
    admin_earn = db.session.query(func.coalesce(func.sum(Enrolment.admin_commission), 0)).filter_by(approved_by_admin=True).scalar() or 0
    op_paid = db.session.query(func.coalesce(func.sum(Enrolment.operator_commission), 0)).filter_by(approved_by_admin=True).scalar() or 0
    refunded = db.session.query(func.coalesce(func.sum(Enrolment.fee), 0)).filter_by(payment_status="refunded").scalar() or 0
    return render_template("admin/revenue.html", paid=paid, expenses=expenses,
                           total_rev=total_rev, total_exp=total_exp,
                           admin_earn=admin_earn, op_paid=op_paid, refunded=refunded,
                           branches=Branch.query.all())


@app.route("/admin/analytics")
@roles_required("admin")
def admin_analytics():
    rows = db.session.query(func.date(Enrolment.created_at), func.count()).group_by(func.date(Enrolment.created_at)).order_by(func.date(Enrolment.created_at).desc()).limit(30).all()
    labels = [str(r[0]) for r in rows][::-1]
    data = [int(r[1]) for r in rows][::-1]
    by_service = db.session.query(Enrolment.service_type, func.count()).group_by(Enrolment.service_type).all()
    by_status = db.session.query(Enrolment.status, func.count()).group_by(Enrolment.status).all()
    return render_template("admin/analytics.html", labels=labels, data=data,
                           by_service=by_service, by_status=by_status)


@app.route("/admin/logs")
@roles_required("admin")
def admin_logs():
    logs = ActivityLog.query.order_by(ActivityLog.created_at.desc()).limit(500).all()
    users = {u.id: u.username for u in User.query.all()}
    return render_template("admin/logs.html", logs=logs, users=users)


# ----------------- PWA -----------------
@app.route("/manifest.json")
def manifest():
    return jsonify({
        "name": "Aadhaar Pre-Enrolment",
        "short_name": "Aadhaar PE",
        "start_url": "/",
        "display": "standalone",
        "orientation": "portrait",
        "background_color": "#0f172a",
        "theme_color": "#0ea5e9",
        "description": "CSC + Aadhaar Operator portal",
        "icons": [
            {"src": "/static/icon.png", "sizes": "192x192", "type": "image/png", "purpose": "any maskable"},
            {"src": "/static/icon.png", "sizes": "512x512", "type": "image/png", "purpose": "any maskable"},
        ],
    })


@app.route("/sw.js")
def sw():
    js = """
const CACHE = 'aadhaar-pe-v5';
const ASSETS = ['/', '/login', '/static/icon.png'];
self.addEventListener('install', e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(ASSETS)).catch(()=>{}));
  self.skipWaiting();
});
self.addEventListener('activate', e => {
  e.waitUntil(caches.keys().then(keys => Promise.all(keys.filter(k => k!==CACHE).map(k => caches.delete(k)))));
  self.clients.claim();
});
self.addEventListener('fetch', e => {
  const req = e.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== location.origin) return;
  e.respondWith(
    fetch(req).then(res => {
      const copy = res.clone();
      caches.open(CACHE).then(c => c.put(req, copy)).catch(()=>{});
      return res;
    }).catch(() => caches.match(req).then(r => r || caches.match('/')))
  );
});
"""
    return js, 200, {"Content-Type": "application/javascript"}


# ----------------- Schema patch & bootstrap -----------------
def patch_schema():
    from sqlalchemy import inspect, text
    insp = inspect(db.engine)
    for mapper in db.Model.registry.mappers:
        table = mapper.local_table
        if table is None or not insp.has_table(table.name):
            continue
        existing = {c["name"] for c in insp.get_columns(table.name)}
        for col in table.columns:
            if col.name in existing:
                continue
            try:
                t = col.type.__class__.__name__.upper()
                if t in ("STRING", "VARCHAR"):
                    L = getattr(col.type, "length", None)
                    sql_type = f"VARCHAR({L})" if L else "VARCHAR(255)"
                else:
                    sql_type = {"INTEGER": "INTEGER", "TEXT": "TEXT", "BOOLEAN": "BOOLEAN",
                                "DATETIME": "TIMESTAMP", "DATE": "DATE",
                                "FLOAT": "DOUBLE PRECISION"}.get(t, "TEXT")
                # SQLite doesn't support IF NOT EXISTS on ADD COLUMN
                stmt = f'ALTER TABLE "{table.name}" ADD COLUMN "{col.name}" {sql_type}'
                with db.engine.begin() as conn:
                    conn.execute(text(stmt))
                print(f"[schema] +{table.name}.{col.name}")
            except Exception as ex:
                msg = str(ex).lower()
                if "duplicate" in msg or "already exists" in msg:
                    continue
                print(f"[schema] skip {table.name}.{col.name}: {ex}")


def bootstrap():
    with app.app_context():
        db.create_all()
        try: patch_schema()
        except Exception as ex: print("patch warn:", ex)
        if not User.query.filter_by(role="admin").first():
            a = User(username=ADMIN_DEFAULT_USER, email=f"{ADMIN_DEFAULT_USER}@local",
                     full_name="System Admin", role="admin")
            a.set_password(ADMIN_DEFAULT_PASS); db.session.add(a)
        if not Branch.query.first():
            db.session.add(Branch(name="Main Branch", city="HQ", address="Head Office",
                                  phone="0000000000", manager_name="Manager"))
        db.session.commit()
        print(f"[bootstrap] ready. admin login at /admin/login  user={ADMIN_DEFAULT_USER}")


with app.app_context():
    try: bootstrap()
    except Exception as ex: print("Bootstrap warning:", ex)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=False)
