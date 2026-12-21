import os
import secrets
import sqlite3
from contextlib import closing
from functools import wraps

from flask import Flask, abort, flash, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "db.sqlite")
TEACHER_CODE = "KLE-TEACHER"  # keep in capitals
SEMESTERS = range(1, 7)
PASS_MARK = 40

app = Flask(__name__)
app.secret_key = os.urandom(24)


# ---------- Database ----------
def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def query(sql, args=()):
    with closing(get_db()) as conn:
        return conn.execute(sql, args).fetchall()


def execute(sql, args=()):
    with closing(get_db()) as conn, conn:
        conn.execute(sql, args)


def init_db():
    """Delete db.sqlite if it exists, then create a fresh one."""
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)

    with closing(get_db()) as conn, conn:
        conn.executescript("""
            CREATE TABLE users (
                id       INTEGER PRIMARY KEY AUTOINCREMENT,
                role     TEXT NOT NULL CHECK (role IN ('student', 'teacher')),
                name     TEXT NOT NULL,
                email    TEXT NOT NULL UNIQUE,
                phone    TEXT,
                roll_no  TEXT UNIQUE,
                password TEXT NOT NULL
            );
            CREATE TABLE marks (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                student_id INTEGER NOT NULL REFERENCES users(id),
                semester   INTEGER NOT NULL,
                subject    TEXT NOT NULL COLLATE NOCASE,
                marks      INTEGER NOT NULL CHECK (marks BETWEEN 0 AND 100),
                UNIQUE (student_id, semester, subject)
            );
        """)


# ---------- Helpers ----------
def grade(average, lowest):
    """Fail if any subject is below the pass mark, else grade by average."""
    if lowest < PASS_MARK:
        return "F"
    for minimum, letter in ((90, "O"), (80, "A+"), (70, "A"), (60, "B+"), (50, "B")):
        if average >= minimum:
            return letter
    return "C"


def summaries(student_id=None):
    """Total, average and grade for each student in each semester."""
    where, args = ("WHERE u.id = ?", (student_id,)) if student_id else ("", ())
    rows = query(f"""
        SELECT u.roll_no, u.name, m.semester, SUM(m.marks) AS total,
               AVG(m.marks) AS average, MIN(m.marks) AS lowest, COUNT(*) AS subjects
        FROM marks m JOIN users u ON u.id = m.student_id
        {where}
        GROUP BY u.id, m.semester
        ORDER BY m.semester, u.roll_no
    """, args)
    return [dict(row, grade=grade(row["average"], row["lowest"])) for row in rows]


def login_required(role=None):
    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            if not g.user:
                flash("Please log in first.", "warning")
                page = "teacher_login" if role == "teacher" else "student_login"
                return redirect(url_for(page))
            if role and g.user["role"] != role:
                abort(403)
            return view(*args, **kwargs)
        return wrapper
    return decorator


@app.before_request
def load_user_and_check_csrf():
    g.user = None
    if "user_id" in session:
        rows = query("SELECT * FROM users WHERE id = ?", (session["user_id"],))
        g.user = rows[0] if rows else None

    if request.method == "POST":
        token = session.get("csrf_token")
        if not token or request.form.get("csrf_token") != token:
            abort(400, "Form expired. Reload the page and try again.")


@app.context_processor
def inject_globals():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(16)
    return {"csrf_token": session["csrf_token"], "user": g.user}


# ---------- Routes ----------
@app.route("/")
def index():
    return render_template("index.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        f = request.form
        role = f.get("role")
        name = f.get("name", "").strip()
        email = f.get("email", "").strip().lower()
        roll_no = f.get("roll_no", "").strip().upper() or None
        teacher_code = f.get("teacher_code", "").strip().upper()
        password = f.get("password", "")

        if role not in ("student", "teacher") or not name or "@" not in email:
            flash("Fill in role, name and a valid email.", "danger")
        elif role == "student" and not roll_no:
            flash("Students must enter a roll number.", "danger")
        elif role == "teacher" and teacher_code != TEACHER_CODE:
            flash("Invalid teacher code.", "danger")
        elif len(password) < 8:
            flash("Password must be at least 8 characters.", "danger")
        else:
            try:
                execute(
                    "INSERT INTO users (role, name, email, roll_no, password) VALUES (?, ?, ?, ?, ?)",
                    (role, name, email, roll_no if role == "student" else None,
                     generate_password_hash(password)),
                )
                flash("Registration successful. Please log in.", "success")
                return redirect(url_for(f"{role}_login"))
            except sqlite3.IntegrityError:
                flash("Email or roll number is already registered.", "danger")

    return render_template("student_teacher_register.html")


def handle_login(role):
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        rows = query("SELECT * FROM users WHERE email = ? AND role = ?", (email, role))
        if rows and check_password_hash(rows[0]["password"], request.form.get("password", "")):
            session.clear()
            session["user_id"] = rows[0]["id"]
            flash("Login successful.", "success")
            return redirect(url_for("dashboard"))
        flash("Invalid email or password.", "danger")
    return render_template(f"{role}_login.html")


@app.route("/student/login", methods=["GET", "POST"])
def student_login():
    return handle_login("student")


@app.route("/teacher/login", methods=["GET", "POST"])
def teacher_login():
    return handle_login("teacher")


@app.route("/marks/add", methods=["GET", "POST"])
@login_required("teacher")
def add_marks():
    students = query("SELECT id, name, roll_no FROM users WHERE role = 'student' ORDER BY roll_no")

    if request.method == "POST":
        try:
            student_id = int(request.form["student_id"])
            semester = int(request.form["semester"])
            score = int(request.form["marks"])
        except (KeyError, ValueError):
            abort(400)
        subject = request.form.get("subject", "").strip()

        if (student_id not in [s["id"] for s in students] or semester not in SEMESTERS
                or not subject or not 0 <= score <= 100):
            flash("Check the student, semester, subject and marks (0 to 100).", "danger")
        else:
            execute("""
                INSERT INTO marks (student_id, semester, subject, marks) VALUES (?, ?, ?, ?)
                ON CONFLICT (student_id, semester, subject) DO UPDATE SET marks = excluded.marks
            """, (student_id, semester, subject, score))
            flash("Marks saved.", "success")
            return redirect(url_for("add_marks"))

    return render_template("add_marks.html", students=students, semesters=SEMESTERS)


@app.route("/marks")
@login_required()
def view_marks():
    student_id = g.user["id"] if g.user["role"] == "student" else None
    where, args = ("WHERE u.id = ?", (student_id,)) if student_id else ("", ())
    rows = query(f"""
        SELECT u.roll_no, u.name, m.semester, m.subject, m.marks
        FROM marks m JOIN users u ON u.id = m.student_id
        {where}
        ORDER BY m.semester, u.roll_no, m.subject
    """, args)
    return render_template("view_marks.html", rows=rows, summaries=summaries(student_id))


@app.route("/dashboard")
@login_required()
def dashboard():
    subjects = query("""
        SELECT semester, subject, ROUND(AVG(marks), 2) AS average
        FROM marks GROUP BY semester, subject ORDER BY semester, subject
    """)
    grades = {letter: 0 for letter in ("O", "A+", "A", "B+", "B", "C", "F")}
    for item in summaries():
        grades[item["grade"]] += 1

    mine = []
    if g.user["role"] == "student":
        mine = query("""
            SELECT m.semester, m.subject, m.marks,
                   (SELECT ROUND(AVG(x.marks), 2) FROM marks x
                    WHERE x.semester = m.semester AND x.subject = m.subject) AS average
            FROM marks m WHERE m.student_id = ? ORDER BY m.semester, m.subject
        """, (g.user["id"],))

    return render_template(
        "dashboard.html",
        subject_labels=[f"Sem {r['semester']}: {r['subject']}" for r in subjects],
        subject_averages=[r["average"] for r in subjects],
        grades=grades,
        my_labels=[f"Sem {r['semester']}: {r['subject']}" for r in mine],
        my_marks=[r["marks"] for r in mine],
        my_class_averages=[r["average"] for r in mine],
    )


@app.route("/profile", methods=["GET", "POST"])
@login_required()
def profile():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        phone = request.form.get("phone", "").strip()
        password = request.form.get("password", "")

        if not name or "@" not in email:
            flash("Name and a valid email are required.", "danger")
        elif password and len(password) < 8:
            flash("New password must be at least 8 characters.", "danger")
        else:
            hashed = generate_password_hash(password) if password else g.user["password"]
            try:
                execute("UPDATE users SET name = ?, email = ?, phone = ?, password = ? WHERE id = ?",
                        (name, email, phone, hashed, g.user["id"]))
                flash("Profile updated.", "success")
                return redirect(url_for("profile"))
            except sqlite3.IntegrityError:
                flash("That email is already in use.", "danger")

    return render_template("profile.html")

@app.route("/about")
def about():
    return render_template("about.html")
    
init_db()

if __name__ == "__main__":
    app.run(debug=False)
