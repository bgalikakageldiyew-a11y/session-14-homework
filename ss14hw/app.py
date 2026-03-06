import os
import secrets
import sqlite3
from datetime import timedelta

from flask import (
    Flask,
    abort,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash


def create_app() -> Flask:
    app = Flask(__name__, instance_relative_config=True)

    # Set a real secret key in production via FLASK_SECRET_KEY.
    app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY", "dev-only-change-me")
    app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(days=7)
    app.config["DATABASE"] = os.path.join(app.instance_path, "app.db")

    os.makedirs(app.instance_path, exist_ok=True)
    try:
        _init_db(app.config["DATABASE"])
    except sqlite3.DatabaseError as e:
        # If the SQLite file is corrupted, keep a backup and recreate.
        # This avoids a hard crash on startup when a local dev DB gets mangled.
        if os.path.exists(app.config["DATABASE"]):
            suffix = secrets.token_urlsafe(8)
            backup_path = f"{app.config['DATABASE']}.corrupt-{suffix}"
            os.replace(app.config["DATABASE"], backup_path)
        _init_db(app.config["DATABASE"])

    @app.before_request
    def load_logged_in_user() -> None:
        user_id = session.get("user_id")
        if user_id is None:
            g.user = None
        else:
            g.user = _get_user_by_id(user_id, app.config["DATABASE"])

    @app.context_processor
    def inject_csrf_token():
        token = session.get("csrf_token")
        if not token:
            token = secrets.token_urlsafe(32)
            session["csrf_token"] = token
        return {"csrf_token": token}

    @app.route("/")
    def index():
        return render_template("index.html")

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            _require_csrf()

            username = (request.form.get("username") or "").strip()
            password = request.form.get("password") or ""
            password2 = request.form.get("password2") or ""

            error = _validate_registration(username, password, password2)
            if error:
                flash(error, "error")
                return render_template("register.html", username=username), 400

            try:
                user_id = _create_user(
                    username=username,
                    password_hash=generate_password_hash(password, method="scrypt"),
                    db_path=app.config["DATABASE"],
                )
            except sqlite3.IntegrityError:
                flash("That username is already taken.", "error")
                return render_template("register.html", username=username), 400

            session.clear()
            session["user_id"] = user_id
            session["csrf_token"] = secrets.token_urlsafe(32)
            session.permanent = True
            flash("Account created. You are now logged in.", "success")
            return redirect(url_for("index"))

        return render_template("register.html")

    # Alias "sign up" endpoint to the same logic.
    @app.route("/signup", methods=["GET", "POST"])
    def signup():
        return register()

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            _require_csrf()

            username = (request.form.get("username") or "").strip()
            password = request.form.get("password") or ""

            if not username or not password:
                flash("Username and password are required.", "error")
                return render_template("login.html", username=username), 400

            user = _get_user_by_username(username, app.config["DATABASE"])
            if user is None or not check_password_hash(user["password_hash"], password):
                flash("Invalid username or password.", "error")
                return render_template("login.html", username=username), 400

            session.clear()
            session["user_id"] = user["id"]
            session["csrf_token"] = secrets.token_urlsafe(32)
            session.permanent = True
            flash("Logged in.", "success")
            return redirect(url_for("index"))

        return render_template("login.html")

    @app.route("/logout", methods=["POST"])
    def logout():
        _require_csrf()
        session.clear()
        flash("Logged out.", "success")
        return redirect(url_for("index"))

    @app.get("/whoami")
    def whoami():
        if g.user is None:
            return {"authenticated": False}
        return {"authenticated": True, "user": {"id": g.user["id"], "username": g.user["username"]}}

    return app


def _require_csrf() -> None:
    sent = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
    expected = session.get("csrf_token")
    if not expected or not sent or not secrets.compare_digest(sent, expected):
        abort(400, description="Bad CSRF token")


def _validate_registration(username: str, password: str, password2: str) -> str | None:
    if not username:
        return "Username is required."
    if len(username) < 3 or len(username) > 32:
        return "Username must be 3–32 characters."
    if not password:
        return "Password is required."
    if len(password) < 8:
        return "Password must be at least 8 characters."
    if password != password2:
        return "Passwords do not match."
    return None


def _get_conn(db_path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


def _init_db(db_path: str) -> None:
    conn = _get_conn(db_path)
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              username TEXT NOT NULL UNIQUE,
              password_hash TEXT NOT NULL,
              created_at TEXT NOT NULL DEFAULT (datetime('now'))
            )
            """
        )
        conn.commit()
    finally:
        conn.close()


def _create_user(*, username: str, password_hash: str, db_path: str) -> int:
    conn = _get_conn(db_path)
    try:
        cur = conn.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
            (username, password_hash),
        )
        conn.commit()
        return int(cur.lastrowid)
    finally:
        conn.close()


def _get_user_by_username(username: str, db_path: str) -> sqlite3.Row | None:
    conn = _get_conn(db_path)
    try:
        return conn.execute("SELECT id, username, password_hash FROM users WHERE username = ?", (username,)).fetchone()
    finally:
        conn.close()


def _get_user_by_id(user_id: int, db_path: str) -> sqlite3.Row | None:
    conn = _get_conn(db_path)
    try:
        return conn.execute("SELECT id, username FROM users WHERE id = ?", (user_id,)).fetchone()
    finally:
        conn.close()


app = create_app()

if __name__ == "__main__":
    app.run(debug=True)
