"""Route-level regression tests using an in-memory fake for MySQL."""
import os
import re
import unittest
from contextlib import contextmanager
from datetime import datetime, timezone
from unittest.mock import patch

# app.py creates its default app on import, so provide a test-only key first.
os.environ.setdefault("SECRET_KEY", "test-only-secret-key-that-is-long-enough-for-flask")

import bcrypt
import app as application
from config import Config
from database import DatabaseUnavailableError
from itsdangerous import URLSafeTimedSerializer
from security import totp_code, verify_totp


class TestConfig(Config):
    SECRET_KEY = "test-only-secret-key-that-is-long-enough-for-flask"
    TESTING = True
    SESSION_COOKIE_SECURE = False
    RESET_DELIVERY = "disabled"


class MemoryDatabase:
    def __init__(self):
        self.users = {}
        self.next_id = 1
        self.last_params = None

    @contextmanager
    def __call__(self):
        yield self

    def cursor(self):
        return MemoryCursor(self)

    def commit(self):
        pass

    def rollback(self):
        pass

    def close(self):
        pass


class MemoryCursor:
    def __init__(self, db):
        self.db = db
        self.row = None

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def execute(self, query, params=()):
        self.db.last_params = params
        if query.startswith("SELECT id, full_name"):
            self.row = next((u.copy() for u in self.db.users.values() if u["id"] == params[0]), None)
        elif query.startswith("SELECT email, username"):
            email, username = params
            self.row = next((u.copy() for u in self.db.users.values()
                             if u["email"] == email or u["username"] == username), None)
        elif query.startswith("INSERT INTO users"):
            full_name, username, email, password_hash = params
            uid = self.db.next_id
            self.db.next_id += 1
            self.db.users[uid] = {"id": uid, "full_name": full_name, "username": username,
                                  "email": email, "password_hash": password_hash,
                                  "failed_login_attempts": 0, "locked_until": None,
                                  "two_factor_enabled": 0, "two_factor_secret": None,
                                  "two_factor_pending_secret": None,
                                  "created_at": datetime.now(timezone.utc).replace(tzinfo=None)}
            self.row = None
        elif query.startswith("SELECT id, password_hash"):
            email, username = params
            self.row = next(({k: u[k] for k in ("id", "password_hash", "failed_login_attempts", "locked_until", "two_factor_enabled")}
                             for u in self.db.users.values()
                             if u["email"] == email or u["username"] == username), None)
        elif query.startswith("SELECT two_factor_secret, failed_login_attempts"):
            self.row = self.db.users.get(params[0])
        elif query.startswith("SELECT two_factor_pending_secret"):
            self.row = self.db.users.get(params[0])
        elif query.startswith("SELECT password_hash, two_factor_secret"):
            self.row = self.db.users.get(params[0])
        elif query.startswith("SELECT id FROM users WHERE email"):
            self.row = next(({"id": u["id"]} for u in self.db.users.values() if u["email"] == params[0]), None)
        elif query.startswith("UPDATE users SET failed_login_attempts=0"):
            user = self.db.users.get(params[0])
            if user:
                user.update(failed_login_attempts=0, locked_until=None)
            self.row = None
        elif query.startswith("UPDATE users SET failed_login_attempts=%s"):
            attempts, locked_until, uid = params
            self.db.users[uid].update(failed_login_attempts=attempts, locked_until=locked_until)
            self.row = None
        elif query.startswith("UPDATE users SET password_hash"):
            digest, uid = params
            self.db.users[uid].update(password_hash=digest, failed_login_attempts=0, locked_until=None)
            self.row = None
        elif query.startswith("UPDATE users SET two_factor_pending_secret"):
            encrypted, uid = params
            self.db.users[uid]["two_factor_pending_secret"] = encrypted
            self.row = None
        elif query.startswith("UPDATE users SET two_factor_enabled=1"):
            encrypted, uid = params
            self.db.users[uid].update(two_factor_enabled=1, two_factor_secret=encrypted,
                                      two_factor_pending_secret=None)
            self.row = None
        elif query.startswith("UPDATE users SET two_factor_enabled=0"):
            uid = params[0]
            self.db.users[uid].update(two_factor_enabled=0, two_factor_secret=None,
                                      two_factor_pending_secret=None)
            self.row = None
        else:
            raise AssertionError(f"Unexpected SQL in test: {query}")

    def fetchone(self):
        return self.row


class SecureLoginRoutesTest(unittest.TestCase):
    def setUp(self):
        self.db = MemoryDatabase()
        self.app = application.create_app(TestConfig)
        self.client = self.app.test_client()
        self.db_patch = patch.object(application, "get_db", self.db)
        self.db_patch.start()
        self.addCleanup(self.db_patch.stop)

    def csrf(self):
        self.client.get("/login")
        with self.client.session_transaction() as flask_session:
            return flask_session["csrf_token"]

    def register(self, **overrides):
        form = {"full_name": "Riley Example", "email": "riley@example.test", "username": "riley_1",
                "password": "StrongPass123!", "confirm_password": "StrongPass123!", "csrf_token": self.csrf()}
        form.update(overrides)
        return self.client.post("/register", data=form, follow_redirects=True)

    def login(self, identity="riley@example.test", password="StrongPass123!"):
        return self.client.post("/login", data={"identity": identity, "password": password,
                                                "csrf_token": self.csrf()}, follow_redirects=True)

    def test_successful_registration_stores_bcrypt_hash(self):
        response = self.register()
        self.assertEqual(response.status_code, 200)
        user = self.db.users[1]
        self.assertTrue(user["password_hash"].startswith("$2"))
        self.assertTrue(bcrypt.checkpw(b"StrongPass123!", user["password_hash"].encode()))
        self.assertNotEqual(user["password_hash"], "StrongPass123!")

    def test_duplicate_registration_is_rejected(self):
        self.register()
        response = self.register(username="another_name")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(self.db.users), 1)
        self.assertIn(b"already registered", response.data)

    def test_duplicate_username_is_rejected(self):
        self.register()
        response = self.register(email="another@example.test")
        self.assertEqual(len(self.db.users), 1)
        self.assertIn(b"already registered", response.data)

    def test_invalid_password_is_rejected_before_database_write(self):
        response = self.register(password="weak", confirm_password="weak")
        self.assertEqual(len(self.db.users), 0)
        self.assertIn(b"Use 12+ characters", response.data)

    def test_login_by_email_and_username(self):
        self.register()
        for identifier in ("riley@example.test", "riley_1"):
            self.client.get("/login")
            response = self.login(identity=identifier)
            self.assertEqual(response.status_code, 200)
            self.assertIn(b"Riley Example", response.data)
            self.client.post("/logout", data={"csrf_token": self.csrf()})

    def test_two_factor_enrollment_login_and_disable(self):
        self.register()
        self.client.get("/login")
        self.login()

        setup = self.client.get("/security/two-factor")
        match = re.search(rb'class="totp-secret">([^<]+)', setup.data)
        self.assertIsNotNone(match)
        secret = match.group(1).decode()
        csrf = re.search(rb'name="csrf_token" value="([^"]+)"', setup.data).group(1).decode()
        enabled = self.client.post("/security/two-factor", data={
            "csrf_token": csrf, "action": "enable", "code": totp_code(secret),
        })
        self.assertEqual(enabled.status_code, 302)
        self.assertEqual(self.db.users[1]["two_factor_enabled"], 1)
        self.assertNotEqual(self.db.users[1]["two_factor_secret"], secret)

        self.client.post("/logout", data={"csrf_token": self.csrf()})
        login_page = self.client.get("/login")
        csrf = re.search(rb'name="csrf_token" value="([^"]+)"', login_page.data).group(1).decode()
        password_step = self.client.post("/login", data={
            "csrf_token": csrf, "identity": "riley_1", "password": "StrongPass123!",
        })
        self.assertEqual(password_step.status_code, 302)
        self.assertIn("verify-two-factor", password_step.location)
        self.assertEqual(self.client.get("/dashboard").status_code, 302)

        verify_page = self.client.get("/verify-two-factor")
        csrf = re.search(rb'name="csrf_token" value="([^"]+)"', verify_page.data).group(1).decode()
        rejected = self.client.post("/verify-two-factor", data={
            "csrf_token": csrf, "code": "not-a-code",
        })
        self.assertEqual(rejected.status_code, 200)
        self.assertEqual(self.client.get("/dashboard").status_code, 302)
        verified = self.client.post("/verify-two-factor", data={
            "csrf_token": csrf, "code": totp_code(secret),
        })
        self.assertEqual(verified.status_code, 302)
        self.assertIn("dashboard", verified.location)
        self.assertEqual(self.client.get("/dashboard").status_code, 200)

        manage_page = self.client.get("/security/two-factor")
        csrf = re.search(rb'name="csrf_token" value="([^"]+)"', manage_page.data).group(1).decode()
        disabled = self.client.post("/security/two-factor", data={
            "csrf_token": csrf, "action": "disable", "password": "StrongPass123!",
            "code": totp_code(secret),
        })
        self.assertEqual(disabled.status_code, 302)
        self.assertEqual(self.db.users[1]["two_factor_enabled"], 0)

    def test_totp_matches_rfc_6238_six_digit_vector(self):
        secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        self.assertEqual(totp_code(secret, timestamp=59), "287082")
        self.assertTrue(verify_totp(secret, "287 082", timestamp=59))
        self.assertFalse(verify_totp(secret, "000000", timestamp=59))

    def test_authenticated_session_cookie_flags_and_expiry(self):
        self.register()
        self.client.get("/login")
        response = self.login()
        cookie = response.headers.get("Set-Cookie", "")
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Lax", cookie)
        self.assertIn("Expires=", cookie)
        with self.client.session_transaction() as flask_session:
            self.assertTrue(flask_session.permanent)

    def test_bad_password_counts_toward_temporary_lockout(self):
        self.register()
        for _ in range(5):
            self.client.get("/login")
            self.client.post("/login", data={"identity": "riley_1", "password": "wrong",
                                             "csrf_token": self.csrf()})
        self.assertIsNotNone(self.db.users[1]["locked_until"])
        self.assertEqual(self.db.users[1]["failed_login_attempts"], 0)

    def test_dashboard_requires_authentication(self):
        response = self.client.get("/dashboard")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/login", response.location)

    def test_logout_clears_authenticated_session(self):
        self.register()
        self.client.get("/login")
        self.login()
        self.client.post("/logout", data={"csrf_token": self.csrf()})
        response = self.client.get("/dashboard")
        self.assertEqual(response.status_code, 302)

    def test_post_without_csrf_is_rejected(self):
        response = self.client.post("/register", data={"username": "bad"})
        self.assertEqual(response.status_code, 400)

    def test_database_unavailable_returns_clear_503_page(self):
        with patch.object(application, "get_db", side_effect=DatabaseUnavailableError):
            response = self.client.post("/register", data={"full_name": "Riley Example",
                "email": "riley@example.test", "username": "riley_1", "password": "StrongPass123!",
                "confirm_password": "StrongPass123!", "csrf_token": self.csrf()})
        self.assertEqual(response.status_code, 503)
        self.assertIn(b"cannot reach its configured database", response.data)

    def test_sql_injection_input_is_bound_as_a_parameter(self):
        injection = "' OR 1=1 --"
        self.client.post("/login", data={"identity": injection, "password": "anything",
                                         "csrf_token": self.csrf()})
        self.assertEqual(self.db.last_params, (injection.lower(), injection))
        self.assertEqual(len(self.db.users), 0)

    def test_password_reset_changes_hash_and_rejects_tampered_token(self):
        self.register()
        token = URLSafeTimedSerializer(TestConfig.SECRET_KEY, salt="password-reset").dumps({"uid": 1, "nonce": "one-time"})
        response = self.client.get(f"/reset-password/{token}")
        match = re.search(rb'name="csrf_token" value="([^"]+)"', response.data)
        self.assertIsNotNone(match)
        csrf = match.group(1).decode()
        response = self.client.post(f"/reset-password/{token}", data={"password": "NewStrongPass123!",
                                    "confirm_password": "NewStrongPass123!", "csrf_token": csrf}, follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertTrue(bcrypt.checkpw(b"NewStrongPass123!", self.db.users[1]["password_hash"].encode()))
        bad = self.client.get("/reset-password/not-a-valid-token")
        self.assertEqual(bad.status_code, 302)


if __name__ == "__main__":
    unittest.main()
