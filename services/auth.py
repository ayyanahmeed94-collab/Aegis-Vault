import hmac
import secrets
import threading
import time

from flask import abort, request, session
from werkzeug.security import check_password_hash, generate_password_hash

from models import User

MAX_FAILURES, LOCK_SECONDS = 5, 300
MAX_SIGNUPS_PER_HOUR = 10
_failures = {}
_signup_attempts = {}
_failure_lock = threading.Lock()
_DUMMY_PASSWORD_HASH = generate_password_hash("this-is-not-a-user-password")


def csrf_token():
    return session.setdefault("csrf", secrets.token_hex(16))


def check_csrf():
    sent = request.form.get("csrf", "")
    if request.method == "POST" and not hmac.compare_digest(sent, session.get("csrf", "-")):
        abort(400)


def login(username, password):
    username = username.strip()
    key = (username.casefold(), request.remote_addr or "unknown")
    now = time.monotonic()
    with _failure_lock:
        count, since = _failures.get(key, (0, 0))
        if count >= MAX_FAILURES and now - since < LOCK_SECONDS:
            return False

    user = User.query.filter_by(username=username).first()
    valid_password = check_password_hash(
        user.password_hash if user else _DUMMY_PASSWORD_HASH,
        password,
    )
    if user and user.is_active and valid_password:
        with _failure_lock:
            _failures.pop(key, None)
        session.clear()
        session.permanent = True
        session["user_id"] = user.id
        session["auth_version"] = user.session_version
        return True

    with _failure_lock:
        current_count, _ = _failures.get(key, (0, now))
        _failures[key] = (current_count + 1, now)
        if len(_failures) > 10_000:
            expired = [
                failure_key for failure_key, (_, failed_at) in _failures.items()
                if now - failed_at >= LOCK_SECONDS
            ]
            for failure_key in expired:
                _failures.pop(failure_key, None)
    return False


def signup_allowed():
    now = time.monotonic()
    remote_addr = request.remote_addr or "unknown"
    with _failure_lock:
        recent = [
            timestamp for timestamp in _signup_attempts.get(remote_addr, [])
            if now - timestamp < 3600
        ]
        if len(recent) >= MAX_SIGNUPS_PER_HOUR:
            _signup_attempts[remote_addr] = recent
            return False
        recent.append(now)
        _signup_attempts[remote_addr] = recent
        if len(_signup_attempts) > 10_000:
            expired = [
                address for address, timestamps in _signup_attempts.items()
                if not any(now - timestamp < 3600 for timestamp in timestamps)
            ]
            for address in expired:
                _signup_attempts.pop(address, None)
    return True
