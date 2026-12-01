"""Small, dependency-light TOTP and encrypted-secret helpers."""
import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

from cryptography.fernet import Fernet


def generate_totp_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _totp_at(secret, timestamp):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    counter = int(timestamp // 30)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


def totp_code(secret, timestamp=None):
    return _totp_at(secret, time.time() if timestamp is None else timestamp)


def verify_totp(secret, token, timestamp=None):
    token = "".join(token.split())
    if len(token) != 6 or not token.isascii() or not token.isdigit():
        return False
    timestamp = time.time() if timestamp is None else timestamp
    return any(hmac.compare_digest(totp_code(secret, timestamp + offset * 30), token)
               for offset in (-1, 0, 1))


def encrypt_totp_secret(secret, app_secret):
    key = base64.urlsafe_b64encode(hashlib.sha256(
        b"Bluehaven TOTP encryption v1\0" + app_secret.encode("utf-8")).digest())
    return Fernet(key).encrypt(secret.encode("ascii")).decode("ascii")


def decrypt_totp_secret(encrypted, app_secret):
    key = base64.urlsafe_b64encode(hashlib.sha256(
        b"Bluehaven TOTP encryption v1\0" + app_secret.encode("utf-8")).digest())
    return Fernet(key).decrypt(encrypted.encode("ascii")).decode("ascii")


def provisioning_uri(secret, username, issuer="Bluehaven"):
    label = quote(f"{issuer}:{username}")
    return (f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}"
            "&algorithm=SHA1&digits=6&period=30")
