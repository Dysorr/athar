from __future__ import annotations

import hashlib
import hmac
import re
import secrets

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from app.config import Settings

PASSWORD_MIN_LENGTH = 12
USERNAME_PATTERN = re.compile(r"^[a-z0-9][a-z0-9._-]{2,63}$")

_PASSWORD_HASHER = PasswordHasher(type=Type.ID)
_DUMMY_HASH = _PASSWORD_HASHER.hash("athar-dummy-constant-time-verification-placeholder")


def normalize_username(username: str) -> str:
    """Normalize and validate a local account username."""
    normalized = username.strip().lower()
    if not USERNAME_PATTERN.match(normalized):
        raise ValueError(
            "Username must be 3 to 64 characters and contain only lowercase letters, "
            "digits, dots, hyphens, or underscores, starting with a letter or digit."
        )
    return normalized


def validate_password_policy(password: str) -> None:
    """Enforce baseline password strength without logging or returning the password."""
    if len(password) < PASSWORD_MIN_LENGTH:
        raise ValueError(f"Password must be at least {PASSWORD_MIN_LENGTH} characters long.")


def hash_password(password: str) -> str:
    """Hash a plaintext password with Argon2id."""
    return _PASSWORD_HASHER.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    """Verify a plaintext password against an Argon2id hash."""
    try:
        return _PASSWORD_HASHER.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def verify_dummy_password(password: str) -> None:
    """Run an Argon2id check against a dummy hash to reduce timing differences."""
    verify_password(_DUMMY_HASH, password)


def password_needs_rehash(password_hash: str) -> bool:
    """Return True if an Argon2id hash should be upgraded to current parameters."""
    return _PASSWORD_HASHER.check_needs_rehash(password_hash)


def generate_opaque_token() -> str:
    """Generate a cryptographically random 256-bit URL-safe opaque token."""
    return secrets.token_urlsafe(32)


def hash_token(raw_token: str) -> str:
    """Return the SHA-256 hex digest of an opaque token for database storage."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def derive_session_csrf_token(settings: Settings, session_id: str, token_hash: str) -> str:
    """Derive a per-session CSRF token via HMAC-SHA256 without storing it in plaintext."""
    key = settings.secret_key.get_secret_value().encode("utf-8")
    message = f"athar-csrf:{session_id}:{token_hash}".encode("utf-8")
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def verify_csrf_token(expected_token: str | None, submitted_token: str | None) -> bool:
    """Constant-time comparison for CSRF tokens."""
    if not expected_token or not submitted_token:
        return False
    return hmac.compare_digest(expected_token, submitted_token)
