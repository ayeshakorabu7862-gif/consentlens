import os, re, json, hashlib, secrets
from datetime import datetime
from functools import wraps
from flask import Flask, request, session, jsonify
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import func
from werkzeug.security import generate_password_hash, check_password_hash
import engine
from samples import SAMPLES

BASE = os.path.dirname(os.path.abspath(__file__))
app = Flask(__name__, static_folder="static", static_url_path="")
app.config.update(SECRET_KEY=os.environ.get("SECRET_KEY", "dev-only-change-me"), SQLALCHEMY_DATABASE_URI=os.environ.get("DB_URI", "sqlite:///" + os.path.join(BASE, "consentlens.db")),
                  SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax", MAX_CONTENT_LENGTH=1 << 20)
db = SQLAlchemy(app)
CATS = ["Essential service processing", "Marketing", "Personalized advertising", "Third-party sharing", "Location collection", "Analytics"]
WST = ["Requested", "Submitted externally", "Confirmed by organization", "Rejected", "Cancelled"]
NEXT = {"Requested": ["Submitted externally", "Cancelled"], "Submitted externally": ["Confirmed by organization", "Rejected", "Cancelled"]}
iso = lambda d: d.isoformat() + "Z"

class User(db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True); name = db.Column(db.String(80), nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False); password_hash = db.Column(db.String(255), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow); role = db.Column(db.String(10), default="user")

class Analysis(db.Model):
    __tablename__ = "analyses"
    id = db.Column(db.Integer, primary_key=True); user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    policy_name = db.Column(db.String(120)); policy_text_hash = db.Column(db.String(64)); risk_score = db.Column(db.Integer)
    risk_level = db.Column(db.String(12)); evidence_coverage = db.Column(db.Integer); findings_json = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    user = db.relationship("User", backref="analyses")
    def meta(self): return dict(id=self.id, policy_name=self.policy_name, risk_score=self.risk_score, risk_level=self.risk_level, evidence_coverage=self.evidence_coverage, created_at=iso(self.created_at))
    def full(self): return {**self.meta(), "policy_hash": self.policy_text_hash, **json.loads(self.findings_json)}

class Consent(db.Model):
    __tablename__ = "consent_records"
    id = db.Column(db.Integer, primary_key=True); user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    analysis_id = db.Column(db.Integer, db.ForeignKey("analyses.id"), nullable=False); policy_version = db.Column(db.String(64))
    accepted_categories = db.Column(db.Text); declined_categories = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=datetime.utcnow); status = db.Column(db.String(30), default="active")
    analysis = db.relationship("Analysis")
    def d(self):
        w = Withdrawal.query.filter_by(consent_id=self.id).order_by(Withdrawal.id.desc()).first()
        return dict(id=self.id, receipt_id=f"CL-{self.created_at:%Y%m%d}-{self.id:05d}", user_id=self.user_id, analysis_id=self.analysis_id,
                    policy_name=self.analysis.policy_name, policy_version=self.policy_version, created_at=iso(self.created_at),
                    accepted=json.loads(self.accepted_categories), declined=json.loads(self.declined_categories), status=self.status,
                    withdrawal_status=w.status if w else None,
                    note="Recorded inside ConsentLens only. It has not been sent to the organization.")

class Withdrawal(db.Model):
    __tablename__ = "withdrawal_requests"
    id = db.Column(db.Integer, primary_key=True); user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    consent_id = db.Column(db.Integer, db.ForeignKey("consent_records.id"), nullable=False); selected_categories = db.Column(db.Text)
    reason = db.Column(db.String(500)); status = db.Column(db.String(30), default="Requested")
    created_at = db.Column(db.DateTime, default=datetime.utcnow); updated_at = db.Column(db.DateTime, default=datetime.utcnow)
    consent = db.relationship("Consent")
    def d(self):
        f = json.loads(self.consent.analysis.findings_json)
        return dict(id=self.id, consent_id=self.consent_id, receipt_id=self.consent.d()["receipt_id"], policy_name=self.consent.analysis.policy_name,
                    categories=json.loads(self.selected_categories), reason=self.reason, status=self.status, next=NEXT.get(self.status, []),
                    contact_emails=f.get("emails", []), created_at=iso(self.created_at), updated_at=iso(self.updated_at))

class Sample(db.Model):
    id = db.Column(db.Integer, primary_key=True); name = db.Column(db.String(120)); purpose = db.Column(db.String(200)); text = db.Column(db.Text)

def err(msg, code=400): return jsonify(error=msg), code
def me(): return db.session.get(User, session["uid"]) if session.get("uid") else None
def login_required(f):
    @wraps(f)
    def w(*a, **k):
        u = me()
        if not u: return err("Please log in.", 401)
        return f(u, *a, **k)
    return w
def admin_required(f):
    @wraps(f)
    @login_required
    def w(u, *a, **k):
        if u.role != "admin": return err("Administrator access required.", 403)
        return f(u, *a, **k)
    return w

@app.before_request
def csrf():
    if request.method in ("POST", "PUT", "PATCH", "DELETE") and request.path.startswith("/api/"):
        if not secrets.compare_digest(session.get("csrf", ""), request.headers.get("X-CSRF-Token", "")): return err("Invalid CSRF token.", 403)
@app.errorhandler(404)
def nf(e): return err("Not found.", 404) if request.path.startswith("/api/") else app.send_static_file("index.html")
@app.errorhandler(413)
def big(e): return err("Request too large.", 413)
@app.errorhandler(500)
def boom(e): return err("Something went wrong on the server.", 500)

@app.route("/")
def index(): return app.send_static_file("index.html")
@app.get("/api/health")
def health(): return jsonify(status="ok", time=iso(datetime.utcnow()))
@app.get("/api/csrf")
def get_csrf():
    session.setdefault("csrf", secrets.token_hex(16)); u = me()
    return jsonify(csrf=session["csrf"], user=u and dict(id=u.id, name=u.name, email=u.email, role=u.role))

@app.post("/api/register")
def register():
    j = request.get_json(silent=True) or {}
    name, email, pw = (j.get("name") or "").strip(), (j.get("email") or "").strip().lower(), j.get("password") or ""
    if not 2 <= len(name) <= 80: return err("Enter your full name.")
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email) or len(email) > 120: return err("Enter a valid email address.")
    if len(pw) < 8 or not re.search(r"[A-Za-z]", pw) or not re.search(r"\d", pw): return err("Password needs 8+ characters with letters and numbers.")
    if pw != j.get("confirm_password"): return err("Passwords do not match.")
    if User.query.filter_by(email=email).first(): return err("An account with this email already exists.", 409)
    u = User(name=name, email=email, password_hash=generate_password_hash(pw)); db.session.add(u); db.session.commit()
    session.clear(); session["uid"] = u.id; session["csrf"] = secrets.token_hex(16)
    return jsonify(user=dict(id=u.id, name=u.name, email=u.email, role=u.role), csrf=session["csrf"]), 201

@app.post("/api/login")
def login():
    j = request.get_json(silent=True) or {}
    u = User.query.filter_by(email=(j.get("email") or "").strip().lower()).first()
    if not u or not check_password_hash(u.password_hash, j.get("password") or ""): return err("Email or password is incorrect.", 401)
    session.clear(); session["uid"] = u.id; session["csrf"] = secrets.token_hex(16)
    return jsonify(user=dict(id=u.id, name=u.name, email=u.email, role=u.role), csrf=session["csrf"])

@app.post("/api/logout")
def logout():
    session.clear(); session["csrf"] = secrets.token_hex(16); return jsonify(ok=True, csrf=session["csrf"])

@app.get("/api/dashboard")
@login_required
def dashboard(u):
    q = Analysis.query.filter_by(user_id=u.id)
    return jsonify(name=u.name, total_analyses=q.count(), high_risk=q.filter(Analysis.risk_score >= 50).count(),
                   saved_consents=Consent.query.filter_by(user_id=u.id).count(),
                   pending_withdrawals=Withdrawal.query.filter(Withdrawal.user_id == u.id, Withdrawal.status.in_(list(NEXT))).count(),
                   recent=[a.meta() for a in q.order_by(Analysis.id.desc()).limit(5)])

@app.post("/api/analyze")
def analyze():
    j = request.get_json(silent=True) or {}
    text, name, purpose = (j.get("text") or "").strip(), (j.get("policy_name") or "Untitled policy").strip()[:120], (j.get("purpose") or "").strip()[:200]
    if len(text) < 40: return err("Paste at least 40 characters of policy text.")
    if len(text) > 50000: return err("Text is longer than 50,000 characters.")
    r = engine.analyze(text, purpose); r["purpose_given"] = purpose
    h = hashlib.sha256(text.encode()).hexdigest(); u = me()
    out = dict(id=None, policy_name=name, saved=False, policy_hash=h, **r)
    if u:
        a = Analysis(user_id=u.id, policy_name=name, policy_text_hash=h, risk_score=r["score"], risk_level=r["level"], evidence_coverage=r["coverage"], findings_json=json.dumps(r))
        db.session.add(a); db.session.commit(); out.update(id=a.id, saved=True, created_at=iso(a.created_at))
    return jsonify(out), 201

@app.get("/api/analyses")
@login_required
def analyses(u): return jsonify(analyses=[a.meta() for a in Analysis.query.filter_by(user_id=u.id).order_by(Analysis.id.desc())])

@app.get("/api/analyses/<int:i>")
@login_required
def analysis(u, i):
    a = Analysis.query.filter_by(id=i, user_id=u.id).first()
    return jsonify(a.full()) if a else err("Analysis not found.", 404)

@app.post("/api/consent")
@login_required
def consent(u):
    j = request.get_json(silent=True) or {}
    a = Analysis.query.filter_by(id=j.get("analysis_id"), user_id=u.id).first()
    if not a: return err("Analysis not found.", 404)
    acc = j.get("accepted")
    if not isinstance(acc, list) or any(c not in CATS for c in acc): return err("Invalid categories.")
    if CATS[0] not in acc: return err("Essential service processing is required to use a service, so it must stay accepted.")
    acc = [c for c in CATS if c in acc]; dec = [c for c in CATS if c not in acc]
    c = Consent(user_id=u.id, analysis_id=a.id, policy_version=a.policy_text_hash[:12], accepted_categories=json.dumps(acc), declined_categories=json.dumps(dec))
    db.session.add(c); db.session.commit(); return jsonify(c.d()), 201

@app.get("/api/consent/history")
@login_required
def history(u): return jsonify(records=[c.d() for c in Consent.query.filter_by(user_id=u.id).order_by(Consent.id.desc())])

@app.get("/api/consent/<int:i>")
@login_required
def one_consent(u, i):
    c = Consent.query.filter_by(id=i, user_id=u.id).first()
    return jsonify(c.d()) if c else err("Consent record not found.", 404)

@app.post("/api/withdraw")
@login_required
def withdraw(u):
    j = request.get_json(silent=True) or {}
    c = Consent.query.filter_by(id=j.get("consent_id"), user_id=u.id).first()
    if not c: return err("Consent record not found.", 404)
    cats = j.get("categories"); acc = json.loads(c.accepted_categories)
    if not cats or not isinstance(cats, list) or any(x not in acc or x == CATS[0] for x in cats): return err("Choose one or more optional categories you accepted.")
    w = Withdrawal(user_id=u.id, consent_id=c.id, selected_categories=json.dumps(cats), reason=(j.get("reason") or "")[:500])
    c.status = "withdrawal requested"; db.session.add(w); db.session.commit(); return jsonify(w.d()), 201

@app.get("/api/withdrawals")
@login_required
def withdrawals(u): return jsonify(withdrawals=[w.d() for w in Withdrawal.query.filter_by(user_id=u.id).order_by(Withdrawal.id.desc())])

@app.patch("/api/withdrawals/<int:i>")
@login_required
def update_w(u, i):
    w = Withdrawal.query.filter_by(id=i, user_id=u.id).first()
    if not w: return err("Request not found.", 404)
    s = (request.get_json(silent=True) or {}).get("status")
    if s not in NEXT.get(w.status, []): return err(f"A request that is '{w.status}' cannot move to '{s}'.")
    w.status, w.updated_at, c = s, datetime.utcnow(), w.consent
    if s == "Confirmed by organization":
        left = [x for x in json.loads(c.accepted_categories) if x not in json.loads(w.selected_categories)]
        c.accepted_categories = json.dumps(left); c.declined_categories = json.dumps([x for x in CATS if x not in left])
        c.status = "partially withdrawn" if len(left) > 1 else "withdrawn"
    elif s in ("Rejected", "Cancelled"): c.status = "active"
    db.session.commit(); return jsonify(w.d())

@app.get("/api/samples")
def samples(): return jsonify(samples=[dict(id=s.id, name=s.name, purpose=s.purpose, text=s.text) for s in Sample.query.order_by(Sample.id)])
@app.post("/api/admin/samples")
@admin_required
def add_sample(u):
    j = request.get_json(silent=True) or {}
    if not (j.get("name") and len(j.get("text", "")) >= 40): return err("Name and at least 40 characters of text are required.")
    db.session.add(Sample(name=j["name"][:120], purpose=(j.get("purpose") or "")[:200], text=j["text"])); db.session.commit(); return jsonify(ok=True), 201
@app.delete("/api/admin/samples/<int:i>")
@admin_required
def del_sample(u, i):
    s = db.session.get(Sample, i)
    if not s: return err("Not found.", 404)
    db.session.delete(s); db.session.commit(); return jsonify(ok=True)
@app.get("/api/admin/stats")
@admin_required
def stats(u):
    lv = dict(db.session.query(Analysis.risk_level, func.count()).group_by(Analysis.risk_level).all())
    ws = dict(db.session.query(Withdrawal.status, func.count()).group_by(Withdrawal.status).all())
    avg = db.session.query(func.avg(Analysis.risk_score)).scalar()
    recs = [dict(**a.meta(), user=a.user.email) for a in Analysis.query.order_by(Analysis.id.desc()).limit(15)]
    return jsonify(users=User.query.count(), analyses=Analysis.query.count(), consents=Consent.query.count(), avg_score=round(avg or 0, 1), levels=lv, withdrawals=ws, records=recs)

def init_db():
    db.create_all()
    if Sample.query.count() == 0:
        for s in SAMPLES: db.session.add(Sample(name=s["name"], purpose=s["purpose"], text=s["text"]))
    if User.query.count() == 0:
        db.session.add(User(name="Admin Demo", email="admin@consentlens.test", password_hash=generate_password_hash("myprivate@2026"), role="admin"))
        d = User(name="Demo User", email="demo@consentlens.test", password_hash=generate_password_hash("Demo@1234")); db.session.add(d); db.session.commit()
        for s in (SAMPLES[0], SAMPLES[3], SAMPLES[8]):
            r = engine.analyze(s["text"], s["purpose"]); a = Analysis(user_id=d.id, policy_name=s["name"], policy_text_hash=hashlib.sha256(s["text"].encode()).hexdigest(),
                risk_score=r["score"], risk_level=r["level"], evidence_coverage=r["coverage"], findings_json=json.dumps(r)); db.session.add(a)
        db.session.commit()
    db.session.commit()

with app.app_context(): init_db()
if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
