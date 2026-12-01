"""Secure Login System: Flask routes and application factory."""
from datetime import datetime, timedelta, timezone
from functools import wraps
import secrets

import bcrypt
from flask import Flask, abort, flash, g, redirect, render_template, request, session, url_for
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

from config import Config
from database import DatabaseUnavailableError, get_db, init_app
from security import (decrypt_totp_secret, encrypt_totp_secret,
                      generate_totp_secret, provisioning_uri, verify_totp)


def create_app(config_class=Config):
    app = Flask(__name__)
    app.config.from_object(config_class)
    init_app(app)

    def csrf_token():
        token = session.get("csrf_token")
        if not token:
            token = secrets.token_urlsafe(32)
            session["csrf_token"] = token
        return token

    app.jinja_env.globals["csrf_token"] = csrf_token

    @app.before_request
    def protect_forms_and_load_user():
        if request.method == "POST":
            supplied = request.form.get("csrf_token", "")
            expected = session.get("csrf_token", "")
            if not supplied or not expected or not secrets.compare_digest(supplied, expected):
                abort(400, description="Invalid or expired form token. Refresh the page and try again.")
        uid = session.get("user_id")
        g.user = None
        if uid:
            with get_db() as db:
                with db.cursor() as cur:
                    cur.execute("SELECT id, full_name, username, email, created_at, two_factor_enabled FROM users WHERE id=%s", (uid,))
                    g.user = cur.fetchone()
            if not g.user:
                session.clear()

    @app.after_request
    def add_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        return response

    @app.errorhandler(DatabaseUnavailableError)
    def database_unavailable(_error):
        app.logger.warning("Database unavailable while handling %s", request.path)
        return render_template("error.html", title="Database unavailable",
                               message="The app cannot reach its configured database right now. Check that the database is available and that your .env settings are correct, then try again."), 503

    def login_required(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if not g.user:
                flash("Please sign in to view that page.", "info")
                return redirect(url_for("login", next=request.path))
            return view(*args, **kwargs)
        return wrapped

    def valid_password(password):
        return (12 <= len(password) <= 72 and len(password.encode("utf-8")) <= 72
                and any(c.islower() for c in password)
                and any(c.isupper() for c in password) and any(c.isdigit() for c in password)
                and any(not c.isalnum() for c in password))

    def establish_login(user_id):
        session.clear()
        session["user_id"] = user_id
        session["csrf_token"] = secrets.token_urlsafe(32)
        session.permanent = True

    @app.get("/")
    def index():
        if g.user:
            return redirect(url_for("dashboard"))
        return render_template("index.html")

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if g.user:
            return redirect(url_for("dashboard"))
        if request.method == "POST":
            full_name = request.form.get("full_name", "").strip()
            username = request.form.get("username", "").strip()
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            confirm = request.form.get("confirm_password", "")
            if not (2 <= len(full_name) <= 100 and all(c.isalpha() or c in " '-." for c in full_name)):
                flash("Enter a valid full name (2–100 characters).", "error")
            elif not (3 <= len(username) <= 32 and username.replace("_", "a").replace("-", "a").isalnum()):
                flash("Username must be 3–32 letters, numbers, underscores, or hyphens.", "error")
            elif len(email) > 254 or "@" not in email or "." not in email.rsplit("@", 1)[-1]:
                flash("Enter a valid email address.", "error")
            elif password != confirm:
                flash("Passwords do not match.", "error")
            elif not valid_password(password):
                flash("Use 12+ characters with uppercase, lowercase, a number, and a symbol.", "error")
            else:
                with get_db() as db:
                    with db.cursor() as cur:
                        cur.execute("SELECT email, username FROM users WHERE email=%s OR username=%s", (email, username))
                        duplicate = cur.fetchone()
                        if duplicate:
                            flash("That email or username is already registered.", "error")
                        else:
                            digest = bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12)).decode()
                            cur.execute("INSERT INTO users (full_name, username, email, password_hash) VALUES (%s,%s,%s,%s)", (full_name, username, email, digest))
                            db.commit()
                            flash("Your account is ready. Sign in to continue.", "success")
                            return redirect(url_for("login"))
        return render_template("register.html")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if g.user:
            return redirect(url_for("dashboard"))
        if request.method == "POST":
            identity = request.form.get("identity", "").strip()
            password = request.form.get("password", "")
            with get_db() as db:
                with db.cursor() as cur:
                    cur.execute("SELECT id, password_hash, failed_login_attempts, locked_until, two_factor_enabled FROM users WHERE email=%s OR username=%s", (identity.lower(), identity))
                    user = cur.fetchone()
                    now = datetime.now(timezone.utc).replace(tzinfo=None)
                    if user and user["locked_until"] and user["locked_until"] > now:
                        flash("Unable to sign in right now. Try again later.", "error")
                    elif user and len(password.encode("utf-8")) <= 72 and bcrypt.checkpw(password.encode(), user["password_hash"].encode()):
                        if user["two_factor_enabled"]:
                            session.clear()
                            session["pending_2fa_user_id"] = user["id"]
                            session["csrf_token"] = secrets.token_urlsafe(32)
                            session.permanent = True
                            return redirect(url_for("verify_two_factor"))
                        cur.execute("UPDATE users SET failed_login_attempts=0, locked_until=NULL WHERE id=%s", (user["id"],))
                        db.commit()
                        establish_login(user["id"])
                        return redirect(url_for("dashboard"))
                    else:
                        if user:
                            attempts = user["failed_login_attempts"] + 1
                            locked = now + timedelta(minutes=15) if attempts >= 5 else None
                            cur.execute("UPDATE users SET failed_login_attempts=%s, locked_until=%s WHERE id=%s", (0 if locked else attempts, locked, user["id"]))
                            db.commit()
                        flash("Invalid sign-in details. Check them and try again.", "error")
        return render_template("login.html")

    @app.route("/verify-two-factor", methods=["GET", "POST"])
    def verify_two_factor():
        pending_user_id = session.get("pending_2fa_user_id")
        if not pending_user_id:
            flash("Sign in with your password first.", "info")
            return redirect(url_for("login"))
        if request.method == "POST":
            now = datetime.now(timezone.utc).replace(tzinfo=None)
            with get_db() as db:
                with db.cursor() as cur:
                    cur.execute("SELECT two_factor_secret, failed_login_attempts, locked_until FROM users WHERE id=%s AND two_factor_enabled=1", (pending_user_id,))
                    user = cur.fetchone()
                    if (user and user["locked_until"] and user["locked_until"] > now):
                        session.pop("pending_2fa_user_id", None)
                        flash("Unable to sign in right now. Try again later.", "error")
                        return redirect(url_for("login"))
                    valid = False
                    if user and user["two_factor_secret"]:
                        try:
                            secret = decrypt_totp_secret(user["two_factor_secret"], app.config["SECRET_KEY"])
                            valid = verify_totp(secret, request.form.get("code", ""))
                        except Exception:
                            app.logger.exception("Unable to verify configured authenticator secret")
                    if valid:
                        cur.execute("UPDATE users SET failed_login_attempts=0, locked_until=NULL WHERE id=%s", (pending_user_id,))
                        db.commit()
                        establish_login(pending_user_id)
                        return redirect(url_for("dashboard"))
                    if user:
                        attempts = user["failed_login_attempts"] + 1
                        locked = now + timedelta(minutes=15) if attempts >= 5 else None
                        cur.execute("UPDATE users SET failed_login_attempts=%s, locked_until=%s WHERE id=%s", (0 if locked else attempts, locked, pending_user_id))
                        db.commit()
                    flash("That authentication code is invalid. Try again.", "error")
        return render_template("verify_two_factor.html")

    @app.get("/dashboard")
    @login_required
    def dashboard():
        return render_template("dashboard.html", user=g.user)

    @app.route("/security/two-factor", methods=["GET", "POST"])
    @login_required
    def manage_two_factor():
        if request.method == "POST":
            action = request.form.get("action", "")
            if action == "enable":
                with get_db() as db:
                    with db.cursor() as cur:
                        cur.execute("SELECT two_factor_pending_secret FROM users WHERE id=%s", (g.user["id"],))
                        user = cur.fetchone()
                        pending_secret = None
                        if user and user["two_factor_pending_secret"]:
                            try:
                                pending_secret = decrypt_totp_secret(user["two_factor_pending_secret"], app.config["SECRET_KEY"])
                            except Exception:
                                app.logger.exception("Unable to decrypt pending authenticator secret")
                        if pending_secret and verify_totp(pending_secret, request.form.get("code", "")):
                            encrypted = encrypt_totp_secret(pending_secret, app.config["SECRET_KEY"])
                            cur.execute("UPDATE users SET two_factor_enabled=1, two_factor_secret=%s, two_factor_pending_secret=NULL WHERE id=%s", (encrypted, g.user["id"]))
                            db.commit()
                            flash("Two-factor authentication is enabled.", "success")
                            return redirect(url_for("manage_two_factor"))
                flash("Enter the current six-digit code from your authenticator app.", "error")
            elif action == "disable":
                with get_db() as db:
                    with db.cursor() as cur:
                        cur.execute("SELECT password_hash, two_factor_secret FROM users WHERE id=%s AND two_factor_enabled=1", (g.user["id"],))
                        user = cur.fetchone()
                        password = request.form.get("password", "")
                        code = request.form.get("code", "")
                        valid_password_check = (user and len(password.encode("utf-8")) <= 72
                                                and bcrypt.checkpw(password.encode(), user["password_hash"].encode()))
                        valid_code = False
                        if user and valid_password_check:
                            try:
                                secret = decrypt_totp_secret(user["two_factor_secret"], app.config["SECRET_KEY"])
                                valid_code = verify_totp(secret, code)
                            except Exception:
                                app.logger.exception("Unable to verify configured authenticator secret")
                        if valid_password_check and valid_code:
                            cur.execute("UPDATE users SET two_factor_enabled=0, two_factor_secret=NULL, two_factor_pending_secret=NULL WHERE id=%s", (g.user["id"],))
                            db.commit()
                            flash("Two-factor authentication is disabled.", "success")
                            return redirect(url_for("manage_two_factor"))
                flash("Password or authentication code is incorrect.", "error")
            else:
                abort(400)

        pending_secret = None
        if not g.user["two_factor_enabled"]:
            with get_db() as db:
                with db.cursor() as cur:
                    cur.execute("SELECT two_factor_pending_secret FROM users WHERE id=%s", (g.user["id"],))
                    row = cur.fetchone()
                    if row and row["two_factor_pending_secret"]:
                        try:
                            pending_secret = decrypt_totp_secret(row["two_factor_pending_secret"], app.config["SECRET_KEY"])
                        except Exception:
                            app.logger.exception("Unable to decrypt pending authenticator secret")
                    if not pending_secret:
                        pending_secret = generate_totp_secret()
                        encrypted = encrypt_totp_secret(pending_secret, app.config["SECRET_KEY"])
                        cur.execute("UPDATE users SET two_factor_pending_secret=%s WHERE id=%s", (encrypted, g.user["id"]))
                        db.commit()
        return render_template("two_factor.html", user=g.user, pending_secret=pending_secret,
                               provisioning_uri=provisioning_uri(pending_secret, g.user["username"]) if pending_secret else None)

    @app.post("/logout")
    @login_required
    def logout():
        session.clear()
        flash("You have been signed out.", "success")
        return redirect(url_for("login"))

    @app.route("/forgot-password", methods=["GET", "POST"])
    def forgot_password():
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            with get_db() as db:
                with db.cursor() as cur:
                    cur.execute("SELECT id FROM users WHERE email=%s", (email,))
                    user = cur.fetchone()
            flash("If an account matches that address, a reset link has been generated.", "info")
            if user and app.config["RESET_DELIVERY"] == "console":
                token = URLSafeTimedSerializer(app.config["SECRET_KEY"], salt="password-reset").dumps({"uid": user["id"], "nonce": secrets.token_urlsafe(24)})
                print("Password reset link (development only):", url_for("reset_password", token=token, _external=True))
            return redirect(url_for("login"))
        return render_template("forgot_password.html")

    @app.route("/reset-password/<token>", methods=["GET", "POST"])
    def reset_password(token):
        try:
            data = URLSafeTimedSerializer(app.config["SECRET_KEY"], salt="password-reset").loads(token, max_age=app.config["RESET_TOKEN_SECONDS"])
        except (BadSignature, SignatureExpired):
            flash("That reset link is invalid or expired. Request a new one.", "error")
            return redirect(url_for("forgot_password"))
        if request.method == "POST":
            password = request.form.get("password", "")
            if password != request.form.get("confirm_password", ""):
                flash("Passwords do not match.", "error")
            elif not valid_password(password):
                flash("Use 12+ characters with uppercase, lowercase, a number, and a symbol.", "error")
            else:
                digest = bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12)).decode()
                with get_db() as db:
                    with db.cursor() as cur:
                        cur.execute("UPDATE users SET password_hash=%s, failed_login_attempts=0, locked_until=NULL WHERE id=%s", (digest, data["uid"]))
                        db.commit()
                flash("Password updated. Sign in with your new password.", "success")
                return redirect(url_for("login"))
        return render_template("reset_password.html")

    return app


app = create_app()

if __name__ == "__main__":
    app.run(debug=app.config["DEBUG"])
