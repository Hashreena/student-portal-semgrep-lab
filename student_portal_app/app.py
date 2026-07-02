import os
import sqlite3
import secrets
import time
from functools import wraps
from datetime import datetime, timedelta
from pathlib import Path

from flask import Flask, render_template, request, redirect, url_for, session, flash, send_from_directory, abort, g
from markupsafe import escape
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "instance" / "student_portal.db"
UPLOAD_DIR = BASE_DIR / "uploads"
ALLOWED_EXTENSIONS = {"pdf", "doc", "docx", "txt"}
MAX_FILE_SIZE = 5 * 1024 * 1024
LOGIN_WINDOW_SECONDS = 60
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_SECONDS = 120

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", secrets.token_hex(32))
app.config["UPLOAD_FOLDER"] = UPLOAD_DIR
app.config["MAX_CONTENT_LENGTH"] = MAX_FILE_SIZE
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
)

# Enable this only when you run behind HTTPS.
# app.config["SESSION_COOKIE_SECURE"] = True

UPLOAD_DIR.mkdir(exist_ok=True)
(DB_PATH.parent).mkdir(exist_ok=True)


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def query_one(sql, params=()):
    return get_db().execute(sql, params).fetchone()


def query_all(sql, params=()):
    return get_db().execute(sql, params).fetchall()


def execute(sql, params=()):
    db = get_db()
    cur = db.execute(sql, params)
    db.commit()
    return cur


def audit(event_type, message, severity="INFO", user_id=None):
    execute(
        "INSERT INTO audit_logs(event_type, severity, message, user_id, ip, user_agent, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (event_type, severity, message, user_id or session.get("user_id"), request.remote_addr, request.headers.get("User-Agent", ""), datetime.utcnow().isoformat()),
    )


def current_user():
    if "user_id" not in session:
        return None
    return query_one("SELECT id, username, role, full_name, email, phone FROM users WHERE id = ?", (session["user_id"],))


@app.context_processor
def inject_user():
    return {"user": current_user(), "csrf_token": get_csrf_token}


def get_csrf_token():
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def validate_csrf():
    token = request.form.get("csrf_token", "")
    if not token or token != session.get("csrf_token"):
        audit("CSRF_BLOCK", "Invalid CSRF token", "WARNING")
        abort(403)


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not current_user():
            flash("Please log in first.", "error")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def role_required(*roles):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            user = current_user()
            if not user or user["role"] not in roles:
                audit("ACCESS_DENIED", f"Role access denied for {request.path}", "WARNING")
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def get_file_signature(path):
    with open(path, "rb") as f:
        return f.read(8)


def simple_file_check(path, filename):
    ext = filename.rsplit(".", 1)[1].lower()
    signature = get_file_signature(path)
    if ext == "pdf" and not signature.startswith(b"%PDF"):
        return False
    if ext == "docx" and not signature.startswith(b"PK"):
        return False
    if ext == "txt":
        try:
            path.read_text(errors="strict")
        except UnicodeDecodeError:
            return False
    return True


def is_login_locked(username, ip):
    since = datetime.utcnow() - timedelta(seconds=LOGIN_WINDOW_SECONDS)
    attempts = query_one(
        "SELECT COUNT(*) AS c FROM login_attempts WHERE username = ? AND ip = ? AND success = 0 AND created_at >= ?",
        (username, ip, since.isoformat()),
    )["c"]
    latest = query_one(
        "SELECT created_at FROM login_attempts WHERE username = ? AND ip = ? AND success = 0 ORDER BY id DESC LIMIT 1",
        (username, ip),
    )
    if attempts >= MAX_FAILED_ATTEMPTS and latest:
        latest_time = datetime.fromisoformat(latest["created_at"])
        if datetime.utcnow() - latest_time < timedelta(seconds=LOCKOUT_SECONDS):
            return True
    return False


def init_db():
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('student','lecturer','admin')),
            full_name TEXT NOT NULL,
            email TEXT NOT NULL,
            phone TEXT DEFAULT '',
            course_id INTEGER
        );
        CREATE TABLE IF NOT EXISTS courses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            code TEXT UNIQUE NOT NULL,
            name TEXT NOT NULL,
            lecturer_id INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS enrollments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            course_id INTEGER NOT NULL,
            UNIQUE(user_id, course_id)
        );
        CREATE TABLE IF NOT EXISTS submissions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id INTEGER NOT NULL,
            course_id INTEGER NOT NULL,
            original_filename TEXT NOT NULL,
            stored_filename TEXT NOT NULL,
            uploaded_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sender_id INTEGER NOT NULL,
            recipient_id INTEGER NOT NULL,
            subject TEXT NOT NULL,
            body TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS login_attempts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            ip TEXT NOT NULL,
            success INTEGER NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_type TEXT NOT NULL,
            severity TEXT NOT NULL,
            message TEXT NOT NULL,
            user_id INTEGER,
            ip TEXT,
            user_agent TEXT,
            created_at TEXT NOT NULL
        );
        """
    )
    existing = db.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"]
    if existing == 0:
        users = [
            ("student1", generate_password_hash("Student@123"), "student", "Alice Student", "student1@university.edu", "0123456789"),
            ("student2", generate_password_hash("Student@456"), "student", "Ben Student", "student2@university.edu", "0123333444"),
            ("lecturer1", generate_password_hash("Lecturer@123"), "lecturer", "Dr. Lim Lecturer", "lecturer1@university.edu", "0131111222"),
            ("admin1", generate_password_hash("Admin@12345"), "admin", "Portal Admin", "admin@university.edu", "0109999888"),
        ]
        db.executemany("INSERT INTO users(username,password_hash,role,full_name,email,phone) VALUES (?,?,?,?,?,?)", users)
        lecturer_id = db.execute("SELECT id FROM users WHERE username='lecturer1'").fetchone()["id"]
        db.execute("INSERT INTO courses(code,name,lecturer_id) VALUES (?,?,?)", ("SEC301", "Secure Software Development", lecturer_id))
        course_id = db.execute("SELECT id FROM courses WHERE code='SEC301'").fetchone()["id"]
        for uname in ("student1", "student2"):
            sid = db.execute("SELECT id FROM users WHERE username=?", (uname,)).fetchone()["id"]
            db.execute("INSERT INTO enrollments(user_id, course_id) VALUES (?,?)", (sid, course_id))
        db.commit()
    db.close()


@app.before_request
def refresh_session():
    session.permanent = True


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        validate_csrf()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        ip = request.remote_addr or "unknown"
        if is_login_locked(username, ip):
            audit("LOGIN_THROTTLED", f"Login throttled for username={username}", "WARNING")
            flash("Too many failed attempts. Try again later.", "error")
            return render_template("login.html")
        user = query_one("SELECT * FROM users WHERE username = ?", (username,))
        success = bool(user and check_password_hash(user["password_hash"], password))
        execute("INSERT INTO login_attempts(username, ip, success, created_at) VALUES (?, ?, ?, ?)", (username, ip, 1 if success else 0, datetime.utcnow().isoformat()))
        if not success:
            audit("LOGIN_FAILED", f"Failed login attempt for username={username}", "WARNING")
            flash("Invalid username or password.", "error")
            return render_template("login.html")
        session.clear()
        session["user_id"] = user["id"]
        session["role"] = user["role"]
        session["csrf_token"] = secrets.token_urlsafe(32)
        audit("LOGIN_SUCCESS", f"Successful login for username={username}", "INFO", user["id"])
        return redirect(url_for("dashboard"))
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    validate_csrf()
    audit("LOGOUT", "User logged out")
    session.clear()
    flash("Logged out successfully.", "success")
    return redirect(url_for("index"))


@app.route("/dashboard")
@login_required
def dashboard():
    user = current_user()
    if user["role"] == "student":
        courses = query_all("SELECT c.* FROM courses c JOIN enrollments e ON e.course_id=c.id WHERE e.user_id=?", (user["id"],))
    elif user["role"] == "lecturer":
        courses = query_all("SELECT * FROM courses WHERE lecturer_id=?", (user["id"],))
    else:
        courses = query_all("SELECT * FROM courses")
    return render_template("dashboard.html", courses=courses)


@app.route("/assignments", methods=["GET", "POST"])
@login_required
@role_required("student")
def assignments():
    user = current_user()
    courses = query_all("SELECT c.* FROM courses c JOIN enrollments e ON e.course_id=c.id WHERE e.user_id=?", (user["id"],))
    if request.method == "POST":
        validate_csrf()
        course_id = int(request.form.get("course_id", "0"))
        enrolled = query_one("SELECT id FROM enrollments WHERE user_id=? AND course_id=?", (user["id"], course_id))
        if not enrolled:
            audit("UPLOAD_DENIED", "Student tried to upload to non-enrolled course", "WARNING")
            abort(403)
        file = request.files.get("assignment")
        if not file or file.filename == "":
            flash("Please choose a file.", "error")
            return redirect(url_for("assignments"))
        if not allowed_file(file.filename):
            audit("UPLOAD_BLOCKED", f"Blocked dangerous file type: {file.filename}", "WARNING")
            flash("Only PDF, DOC, DOCX, and TXT files are allowed.", "error")
            return redirect(url_for("assignments"))
        original = secure_filename(file.filename)
        stored = f"{user['id']}_{course_id}_{secrets.token_hex(12)}_{original}"
        path = UPLOAD_DIR / stored
        file.save(path)
        if not simple_file_check(path, original):
            path.unlink(missing_ok=True)
            audit("UPLOAD_BLOCKED", f"Blocked file signature mismatch: {original}", "WARNING")
            flash("File content does not match the allowed file type.", "error")
            return redirect(url_for("assignments"))
        execute(
            "INSERT INTO submissions(student_id, course_id, original_filename, stored_filename, uploaded_at) VALUES (?, ?, ?, ?, ?)",
            (user["id"], course_id, original, stored, datetime.utcnow().isoformat()),
        )
        audit("ASSIGNMENT_UPLOAD", f"Uploaded assignment {original}")
        flash("Assignment uploaded securely.", "success")
        return redirect(url_for("assignments"))
    submissions = query_all("SELECT s.*, c.code FROM submissions s JOIN courses c ON c.id=s.course_id WHERE s.student_id=? ORDER BY s.id DESC", (user["id"],))
    return render_template("assignments.html", courses=courses, submissions=submissions)


@app.route("/review")
@login_required
@role_required("lecturer")
def review():
    user = current_user()
    rows = query_all(
        """
        SELECT s.*, u.full_name, u.username, c.code
        FROM submissions s
        JOIN users u ON u.id=s.student_id
        JOIN courses c ON c.id=s.course_id
        WHERE c.lecturer_id=?
        ORDER BY s.uploaded_at DESC
        """,
        (user["id"],),
    )
    return render_template("review.html", submissions=rows)


@app.route("/download/<int:submission_id>")
@login_required
def download(submission_id):
    user = current_user()
    submission = query_one("SELECT s.*, c.lecturer_id FROM submissions s JOIN courses c ON c.id=s.course_id WHERE s.id=?", (submission_id,))
    if not submission:
        abort(404)
    allowed = user["role"] == "admin" or submission["student_id"] == user["id"] or submission["lecturer_id"] == user["id"]
    if not allowed:
        audit("DOWNLOAD_DENIED", f"Unauthorized download attempt for submission {submission_id}", "WARNING")
        abort(403)
    audit("ASSIGNMENT_DOWNLOAD", f"Downloaded submission {submission_id}")
    return send_from_directory(UPLOAD_DIR, submission["stored_filename"], as_attachment=True, download_name=submission["original_filename"])


@app.route("/messages", methods=["GET", "POST"])
@login_required
def messages():
    user = current_user()
    if request.method == "POST":
        validate_csrf()
        if user["role"] != "lecturer":
            abort(403)
        recipient_id = int(request.form.get("recipient_id", "0"))
        student = query_one(
            """
            SELECT u.* FROM users u
            JOIN enrollments e ON e.user_id=u.id
            JOIN courses c ON c.id=e.course_id
            WHERE u.id=? AND u.role='student' AND c.lecturer_id=?
            """,
            (recipient_id, user["id"]),
        )
        if not student:
            audit("MESSAGE_DENIED", "Lecturer tried messaging unauthorized student", "WARNING")
            abort(403)
        subject = escape(request.form.get("subject", "").strip())
        body = escape(request.form.get("body", "").strip())
        execute("INSERT INTO messages(sender_id, recipient_id, subject, body, created_at) VALUES (?, ?, ?, ?, ?)", (user["id"], recipient_id, subject, body, datetime.utcnow().isoformat()))
        audit("MESSAGE_SENT", f"Message sent to user_id={recipient_id}")
        flash("Message sent securely.", "success")
        return redirect(url_for("messages"))
    if user["role"] == "lecturer":
        students = query_all(
            """
            SELECT DISTINCT u.id, u.full_name, u.username FROM users u
            JOIN enrollments e ON e.user_id=u.id
            JOIN courses c ON c.id=e.course_id
            WHERE c.lecturer_id=?
            """,
            (user["id"],),
        )
        inbox = query_all("SELECT m.*, u.full_name AS sender_name FROM messages m JOIN users u ON u.id=m.sender_id WHERE m.sender_id=? OR m.recipient_id=? ORDER BY m.created_at DESC", (user["id"], user["id"]))
    else:
        students = []
        inbox = query_all("SELECT m.*, u.full_name AS sender_name FROM messages m JOIN users u ON u.id=m.sender_id WHERE m.recipient_id=? ORDER BY m.created_at DESC", (user["id"],))
    return render_template("messages.html", students=students, inbox=inbox)


@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    user = current_user()
    if request.method == "POST":
        validate_csrf()
        password = request.form.get("current_password", "")
        fresh = query_one("SELECT password_hash FROM users WHERE id=?", (user["id"],))
        if not check_password_hash(fresh["password_hash"], password):
            audit("PROFILE_REAUTH_FAILED", "Profile update blocked due to failed re-authentication", "WARNING")
            flash("Current password is required before profile update.", "error")
            return redirect(url_for("profile"))
        full_name = request.form.get("full_name", "").strip()[:80]
        email = request.form.get("email", "").strip()[:120]
        phone = request.form.get("phone", "").strip()[:30]
        if "@" not in email or not full_name:
            flash("Please provide a valid name and email.", "error")
            return redirect(url_for("profile"))
        execute("UPDATE users SET full_name=?, email=?, phone=? WHERE id=?", (full_name, email, phone, user["id"]))
        audit("PROFILE_UPDATE", "Profile information updated")
        flash("Profile updated securely.", "success")
        return redirect(url_for("profile"))
    return render_template("profile.html")


@app.route("/logs")
@login_required
@role_required("admin")
def logs():
    rows = query_all("SELECT l.*, u.username FROM audit_logs l LEFT JOIN users u ON u.id=l.user_id ORDER BY l.id DESC LIMIT 100")
    return render_template("logs.html", logs=rows)


@app.errorhandler(403)
def forbidden(e):
    return render_template("error.html", code=403, message="Access denied."), 403


@app.errorhandler(404)
def not_found(e):
    return render_template("error.html", code=404, message="Page not found."), 404


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=False)
