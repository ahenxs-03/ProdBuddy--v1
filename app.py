import os
import secrets
from datetime import datetime, timedelta

from flask import (Flask, abort, flash, redirect, render_template, request,
                   session, url_for)
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-change-me")
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(days=30)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

db_url = os.environ.get("DATABASE_URL", "sqlite:///tracker.db")
# Render gives postgres:// or postgresql://; use the psycopg (v3) driver explicitly
for prefix in ("postgres://", "postgresql://"):
    if db_url.startswith(prefix):
        db_url = "postgresql+psycopg://" + db_url[len(prefix):]
        break
app.config["SQLALCHEMY_DATABASE_URI"] = db_url
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

db = SQLAlchemy(app)

TODO, DOING, DONE = "todo", "in_progress", "done"


class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(40), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    tasks = db.relationship("Task", backref="user", lazy=True,
                            cascade="all, delete-orphan")


class Task(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    title = db.Column(db.String(300), nullable=False)
    status = db.Column(db.String(20), nullable=False, default=TODO)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


with app.app_context():
    db.create_all()


# ---------- helpers ----------
def current_user():
    uid = session.get("uid")
    return db.session.get(User, uid) if uid else None


def login_required(view):
    from functools import wraps

    @wraps(view)
    def wrapped(*a, **kw):
        if not current_user():
            return redirect(url_for("login"))
        return view(*a, **kw)
    return wrapped


def get_task_or_404(task_id):
    task = db.session.get(Task, task_id)
    if not task or task.user_id != session.get("uid"):
        abort(404)
    return task


@app.context_processor
def inject_csrf():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return {"csrf_token": session["csrf"], "user": current_user()}


@app.before_request
def csrf_protect():
    if request.method == "POST":
        sent = request.form.get("csrf", "")
        if not sent or not secrets.compare_digest(sent, session.get("csrf", "")):
            abort(400, "Bad form token, go back and refresh the page.")


# ---------- auth ----------
@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "POST":
        name = request.form.get("username", "").strip().lower()
        pw = request.form.get("password", "")
        if len(name) < 3 or len(name) > 40:
            flash("Name must be 3-40 characters.")
        elif len(pw) < 4:
            flash("Password must be at least 4 characters.")
        elif User.query.filter_by(username=name).first():
            flash("That name is taken, try another.")
        else:
            u = User(username=name, password_hash=generate_password_hash(pw))
            db.session.add(u)
            db.session.commit()
            session.clear()
            session.permanent = True
            session["uid"] = u.id
            return redirect(url_for("index"))
    return render_template("auth.html", mode="signup")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        name = request.form.get("username", "").strip().lower()
        pw = request.form.get("password", "")
        u = User.query.filter_by(username=name).first()
        if u and check_password_hash(u.password_hash, pw):
            session.clear()
            session.permanent = True
            session["uid"] = u.id
            return redirect(url_for("index"))
        flash("Wrong name or password.")
    return render_template("auth.html", mode="login")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


# ---------- tasks ----------
@app.route("/")
@login_required
def index():
    order = {DOING: 0, TODO: 1, DONE: 2}
    tasks = Task.query.filter_by(user_id=session["uid"]).all()
    tasks.sort(key=lambda t: (order.get(t.status, 1), -t.id))
    counts = {s: sum(1 for t in tasks if t.status == s) for s in (TODO, DOING, DONE)}
    return render_template("index.html", tasks=tasks, counts=counts)


@app.route("/add", methods=["POST"])
@login_required
def add():
    title = request.form.get("title", "").strip()
    if title:
        db.session.add(Task(user_id=session["uid"], title=title[:300]))
        db.session.commit()
    return redirect(url_for("index"))


@app.route("/task/<int:task_id>/start", methods=["POST"])
@login_required
def start(task_id):
    t = get_task_or_404(task_id)
    t.status = TODO if t.status == DOING else DOING   # toggle start / pause
    db.session.commit()
    return redirect(url_for("index"))


@app.route("/task/<int:task_id>/done", methods=["POST"])
@login_required
def done(task_id):
    t = get_task_or_404(task_id)
    t.status = TODO if t.status == DONE else DONE     # toggle done / reopen
    db.session.commit()
    return redirect(url_for("index"))


@app.route("/task/<int:task_id>/edit", methods=["POST"])
@login_required
def edit(task_id):
    t = get_task_or_404(task_id)
    title = request.form.get("title", "").strip()
    if title:
        t.title = title[:300]
        db.session.commit()
    return redirect(url_for("index"))


@app.route("/task/<int:task_id>/delete", methods=["POST"])
@login_required
def delete(task_id):
    t = get_task_or_404(task_id)
    db.session.delete(t)
    db.session.commit()
    return redirect(url_for("index"))


if __name__ == "__main__":
    app.run(debug=True)
