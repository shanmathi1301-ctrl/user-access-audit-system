import os
import sqlite3
from datetime import datetime, timedelta
from functools import wraps

from flask import Flask, render_template, request, redirect, url_for, session, flash, g
from werkzeug.security import generate_password_hash, check_password_hash
from flask_wtf.csrf import CSRFProtect

APP_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE = os.path.join(APP_DIR, "audit_system.db")

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "change-this-development-secret-key")
app.config["WTF_CSRF_TIME_LIMIT"] = None
csrf = CSRFProtect(app)

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db

@app.teardown_appcontext
def close_db(exception=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()

def init_db():
    db = sqlite3.connect(DATABASE)
    db.execute("PRAGMA foreign_keys = ON")
    db.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('admin','user')),
        is_active INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS login_activity (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL,
        success INTEGER NOT NULL,
        ip_address TEXT,
        user_agent TEXT,
        attempted_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS audit_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        actor TEXT NOT NULL,
        action TEXT NOT NULL,
        details TEXT,
        ip_address TEXT,
        created_at TEXT NOT NULL
    );
    """)
    existing = db.execute("SELECT id FROM users WHERE username = ?", ("admin",)).fetchone()
    if not existing:
        db.execute(
            "INSERT INTO users(username,password_hash,role,is_active,created_at) VALUES(?,?,?,?,?)",
            ("admin", generate_password_hash("Admin@123"), "admin", 1, datetime.now().isoformat(timespec="seconds"))
        )
    db.commit()
    db.close()

def client_ip():
    # For deployment behind a trusted proxy, configure proxy handling at the server.
    return request.remote_addr or "unknown"

def audit(actor, action, details=""):
    db = get_db()
    db.execute(
        "INSERT INTO audit_logs(actor,action,details,ip_address,created_at) VALUES(?,?,?,?,?)",
        (actor, action, details, client_ip(), datetime.now().isoformat(timespec="seconds"))
    )
    db.commit()

def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login"))
        user = get_db().execute("SELECT * FROM users WHERE id=?", (session["user_id"],)).fetchone()
        if not user or not user["is_active"]:
            session.clear()
            flash("Your account is inactive. Contact an administrator.", "danger")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped

def admin_required(view):
    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if session.get("role") != "admin":
            flash("Administrator access is required.", "danger")
            return redirect(url_for("dashboard"))
        return view(*args, **kwargs)
    return wrapped

@app.context_processor
def inject_user():
    return {"current_username": session.get("username"), "current_role": session.get("role")}

@app.route("/")
def index():
    return redirect(url_for("dashboard") if "user_id" in session else url_for("login"))

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")
        if len(username) < 3 or len(username) > 40:
            flash("Username must be between 3 and 40 characters.", "danger")
        elif len(password) < 8:
            flash("Password must contain at least 8 characters.", "danger")
        elif password != confirm:
            flash("Passwords do not match.", "danger")
        else:
            db = get_db()
            try:
                db.execute(
                    "INSERT INTO users(username,password_hash,role,is_active,created_at) VALUES(?,?,?,?,?)",
                    (username, generate_password_hash(password), "user", 1, datetime.now().isoformat(timespec="seconds"))
                )
                db.commit()
                audit(username, "ACCOUNT_REGISTERED", "New user account created")
                flash("Registration successful. You can now log in.", "success")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("That username is already taken.", "danger")
    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        success = bool(user and user["is_active"] and check_password_hash(user["password_hash"], password))
        db.execute(
            "INSERT INTO login_activity(username,success,ip_address,user_agent,attempted_at) VALUES(?,?,?,?,?)",
            (username or "(empty)", int(success), client_ip(), request.user_agent.string[:250],
             datetime.now().isoformat(timespec="seconds"))
        )
        db.commit()
        if success:
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            audit(username, "LOGIN_SUCCESS", "User logged in successfully")
            flash("Welcome back!", "success")
            return redirect(url_for("dashboard"))
        audit(username or "unknown", "LOGIN_FAILED", "Invalid credentials or inactive account")
        flash("Invalid username or password, or the account is inactive.", "danger")
    return render_template("login.html")

@app.route("/logout", methods=["POST"])
@login_required
def logout():
    username = session.get("username", "unknown")
    audit(username, "LOGOUT", "User logged out")
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("login"))

@app.route("/dashboard")
@login_required
def dashboard():
    db = get_db()
    if session.get("role") == "admin":
        stats = {
            "users": db.execute("SELECT COUNT(*) FROM users").fetchone()[0],
            "active": db.execute("SELECT COUNT(*) FROM users WHERE is_active=1").fetchone()[0],
            "logins": db.execute("SELECT COUNT(*) FROM login_activity WHERE success=1").fetchone()[0],
            "failed": db.execute("SELECT COUNT(*) FROM login_activity WHERE success=0").fetchone()[0],
        }
        recent = db.execute("SELECT * FROM login_activity ORDER BY id DESC LIMIT 8").fetchall()
    else:
        stats = {
            "users": 1,
            "active": 1,
            "logins": db.execute("SELECT COUNT(*) FROM login_activity WHERE success=1 AND username=?",
                                 (session["username"],)).fetchone()[0],
            "failed": db.execute("SELECT COUNT(*) FROM login_activity WHERE success=0 AND username=?",
                                 (session["username"],)).fetchone()[0],
        }
        recent = db.execute("SELECT * FROM login_activity WHERE username=? ORDER BY id DESC LIMIT 8",
                            (session["username"],)).fetchall()
    return render_template("dashboard.html", stats=stats, recent=recent)

@app.route("/my-activity")
@login_required
def my_activity():
    rows = get_db().execute(
        "SELECT * FROM login_activity WHERE username=? ORDER BY id DESC LIMIT 100",
        (session["username"],)
    ).fetchall()
    return render_template("activity.html", rows=rows, heading="My Login Activity")

@app.route("/admin/users")
@admin_required
def users():
    rows = get_db().execute("SELECT id,username,role,is_active,created_at FROM users ORDER BY id").fetchall()
    return render_template("users.html", users=rows)

@app.route("/admin/users/<int:user_id>/update", methods=["POST"])
@admin_required
def update_user(user_id):
    role = request.form.get("role")
    active = request.form.get("is_active")
    if role not in ("admin", "user") or active not in ("0", "1"):
        flash("Invalid user settings.", "danger")
        return redirect(url_for("users"))
    target = get_db().execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    if not target:
        flash("User not found.", "danger")
    elif target["id"] == session["user_id"] and (role != "admin" or active != "1"):
        flash("You cannot remove your own administrator access or deactivate yourself.", "danger")
    else:
        get_db().execute("UPDATE users SET role=?,is_active=? WHERE id=?", (role, int(active), user_id))
        get_db().commit()
        audit(session["username"], "USER_UPDATED", f"Updated account {target['username']}: role={role}, active={active}")
        flash("User account updated.", "success")
    return redirect(url_for("users"))

@app.route("/admin/logins")
@admin_required
def all_activity():
    rows = get_db().execute("SELECT * FROM login_activity ORDER BY id DESC LIMIT 250").fetchall()
    return render_template("activity.html", rows=rows, heading="All Login Activity")

@app.route("/admin/audit")
@admin_required
def audit_logs():
    rows = get_db().execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 250").fetchall()
    return render_template("audit.html", rows=rows)

@app.errorhandler(404)
def not_found(error):
    return render_template("error.html", code=404, message="Page not found"), 404

@app.errorhandler(403)
def forbidden(error):
    return render_template("error.html", code=403, message="Access denied"), 403

if __name__ == "__main__":
    init_db()
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")
