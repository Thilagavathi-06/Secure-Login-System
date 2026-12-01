"""Short-lived SQLite and MySQL connections for the route layer."""
from contextlib import contextmanager
from pathlib import Path
import sqlite3

import pymysql
from flask import current_app


class DatabaseUnavailableError(Exception):
    """Raised when the configured database cannot be opened."""


def init_app(app):
    if len(app.config.get("SECRET_KEY", "")) < 32:
        raise RuntimeError("Set SECRET_KEY in .env to a random value of at least 32 characters.")
    driver = app.config.get("DB_DRIVER", "mysql").lower()
    if driver == "sqlite":
        path = Path(app.config["DB_PATH"])
        if not path.is_absolute():
            path = Path(app.root_path) / path
        app.config["DB_PATH"] = str(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(path)
        try:
            connection.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    full_name VARCHAR(100) NOT NULL,
                    username VARCHAR(32) NOT NULL UNIQUE,
                    email VARCHAR(254) NOT NULL UNIQUE,
                    password_hash VARCHAR(60) NOT NULL,
                    failed_login_attempts INTEGER NOT NULL DEFAULT 0,
                    locked_until TIMESTAMP NULL,
                    two_factor_enabled INTEGER NOT NULL DEFAULT 0,
                    two_factor_secret TEXT NULL,
                    two_factor_pending_secret TEXT NULL,
                    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
            """)
            columns = {row[1] for row in connection.execute("PRAGMA table_info(users)")}
            for name, sql_type in (
                ("two_factor_enabled", "INTEGER NOT NULL DEFAULT 0"),
                ("two_factor_secret", "TEXT NULL"),
                ("two_factor_pending_secret", "TEXT NULL"),
            ):
                if name not in columns:
                    connection.execute(f"ALTER TABLE users ADD COLUMN {name} {sql_type}")
            connection.commit()
        finally:
            connection.close()
    elif driver != "mysql":
        raise RuntimeError("DB_DRIVER must be either 'sqlite' or 'mysql'.")


@contextmanager
def get_db():
    cfg = current_app.config
    if cfg.get("DB_DRIVER", "mysql").lower() == "sqlite":
        try:
            connection = sqlite3.connect(cfg["DB_PATH"], detect_types=sqlite3.PARSE_DECLTYPES)
            connection.row_factory = sqlite3.Row
        except sqlite3.Error as exc:
            raise DatabaseUnavailableError from exc
        try:
            yield SQLiteConnection(connection)
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()
        return
    try:
        connection = pymysql.connect(host=cfg["DB_HOST"], port=cfg["DB_PORT"], user=cfg["DB_USER"],
                                     password=cfg["DB_PASSWORD"], database=cfg["DB_NAME"],
                                     charset="utf8mb4", cursorclass=pymysql.cursors.DictCursor,
                                     autocommit=False, connect_timeout=5)
    except pymysql.err.OperationalError as exc:
        raise DatabaseUnavailableError from exc
    try:
        yield connection
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


class SQLiteConnection:
    """Expose the small PyMySQL-compatible surface used by the route layer."""

    def __init__(self, connection):
        self.connection = connection

    @contextmanager
    def cursor(self):
        cursor = self.connection.cursor()
        try:
            yield SQLiteCursor(cursor)
        finally:
            cursor.close()

    def commit(self):
        self.connection.commit()

    def rollback(self):
        self.connection.rollback()


class SQLiteCursor:
    def __init__(self, cursor):
        self.cursor = cursor

    def execute(self, query, params=()):
        self.cursor.execute(query.replace("%s", "?"), params)

    def fetchone(self):
        return self.cursor.fetchone()

    def fetchall(self):
        return self.cursor.fetchall()
