"""The password that lets another device change AI settings.

Only a salted hash is stored, so neither the console nor `.env` can reveal it. Unlocking
gives the browser a temporary pass, kept in memory and gone when the server restarts.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time

ENV_NAME = "SETTINGS_PASSWORD_HASH"
MIN_LENGTH = 12
PASS_SECONDS = 30 * 60
MAX_FAILURES = 5
WAIT_SECONDS = 60


def _derive(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)


def hash_password(password: str) -> str:
    if len(password) < MIN_LENGTH:
        raise ValueError(f"Use at least {MIN_LENGTH} characters.")
    salt = secrets.token_bytes(16)
    return f"scrypt:{salt.hex()}:{_derive(password, salt).hex()}"


def password_matches(password: str, stored: str) -> bool:
    try:
        scheme, salt, expected = stored.split(":")
        if scheme != "scrypt":
            return False
        return hmac.compare_digest(_derive(password, bytes.fromhex(salt)), bytes.fromhex(expected))
    except ValueError:
        return False


class TooManyAttempts(Exception):
    """Guessing is paused for a while."""


class SettingsLock:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._passes: dict[str, tuple[float, str]] = {}
        self._failures = 0
        self._paused_until = 0.0

    def unlock(self, password: str, stored: str) -> str | None:
        """Return a pass, or None when the password is wrong."""
        # Held while checking, so parallel guesses cannot get past the limit.
        with self._lock:
            now = time.monotonic()
            if now < self._paused_until:
                raise TooManyAttempts
            if not password_matches(password, stored):
                self._failures += 1
                if self._failures >= MAX_FAILURES:
                    self._failures = 0
                    self._paused_until = now + WAIT_SECONDS
                return None
            self._failures = 0
            self._passes = {key: value for key, value in self._passes.items() if value[0] > now}
            token = secrets.token_urlsafe(32)
            self._passes[token] = (now + PASS_SECONDS, stored)
            return token

    def is_open(self, token: str | None, stored: str | None) -> bool:
        """A pass stops working when it expires or the password changes."""
        if not token or not stored:
            return False
        with self._lock:
            expires, issued_for = self._passes.get(token, (0.0, ""))
        return time.monotonic() < expires and issued_for == stored
