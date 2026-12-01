"""Environment based configuration."""
import os
from datetime import timedelta
from pathlib import Path
from dotenv import load_dotenv

load_dotenv()
BASE_DIR = Path(__file__).resolve().parent


class Config:
    SECRET_KEY = os.getenv("SECRET_KEY", "")
    DB_DRIVER = os.getenv("DB_DRIVER", "sqlite").lower()
    DB_PATH = os.getenv("DB_PATH", str(BASE_DIR / "instance" / "secure_login.sqlite3"))
    DB_HOST = os.getenv("DB_HOST", "127.0.0.1")
    DB_PORT = int(os.getenv("DB_PORT", "3306"))
    DB_NAME = os.getenv("DB_NAME", "secure_login_db")
    DB_USER = os.getenv("DB_USER", "root")
    DB_PASSWORD = os.getenv("DB_PASSWORD", "")
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.getenv("COOKIE_SECURE", "false").lower() == "true"
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=int(os.getenv("SESSION_MINUTES", "30")))
    SESSION_REFRESH_EACH_REQUEST = True
    MAX_CONTENT_LENGTH = 1 * 1024 * 1024
    DEBUG = os.getenv("FLASK_DEBUG", "false").lower() == "true"
    RESET_DELIVERY = os.getenv("RESET_DELIVERY", "console")
    RESET_TOKEN_SECONDS = int(os.getenv("RESET_TOKEN_SECONDS", "1800"))

    @classmethod
    def validate(cls):
        if len(cls.SECRET_KEY) < 32:
            raise RuntimeError("Set SECRET_KEY in .env to a random value of at least 32 characters.")
