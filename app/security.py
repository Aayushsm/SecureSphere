import random
from datetime import datetime, timedelta, timezone
from flask import current_app
from cryptography.fernet import Fernet, InvalidToken


MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 5


def utc_now_naive():
    return datetime.utcnow()


def _to_naive_utc(dt):
    if dt is None:
        return None
    if dt.tzinfo is not None:
        return dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def generate_otp():
    return f"{random.randint(100000, 999999)}"


def is_account_locked(user):
    if user.lockout_until is None:
        return False
    lockout_until = _to_naive_utc(user.lockout_until)
    return lockout_until > utc_now_naive()


def register_failed_attempt(user):
    user.failed_login_attempts += 1
    if user.failed_login_attempts >= MAX_FAILED_ATTEMPTS:
        user.lockout_until = utc_now_naive() + timedelta(minutes=LOCKOUT_MINUTES)


def reset_failed_attempts(user):
    user.failed_login_attempts = 0
    user.lockout_until = None


# -------- Encryption helpers for messaging --------
def _get_fernet():
    key = current_app.config.get("FERNET_KEY", "").strip()
    if not key:
        raise ValueError("FERNET_KEY not configured in .env")
    return Fernet(key.encode())


def encrypt_message(plain_text: str) -> str:
    f = _get_fernet()
    token = f.encrypt(plain_text.encode("utf-8"))
    return token.decode("utf-8")


def decrypt_message(cipher_text: str) -> str:
    f = _get_fernet()
    try:
        plain = f.decrypt(cipher_text.encode("utf-8"))
        return plain.decode("utf-8")
    except InvalidToken:
        return "[Unable to decrypt message]"