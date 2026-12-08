"""Core cryptographic, password policy, TOTP MFA, CSRF, and sanitization utilities."""

from __future__ import annotations

import hashlib
import hmac
import io
import re
import secrets
import time
from urllib.parse import urlparse

import pyotp
import segno
from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.fernet import Fernet, InvalidToken

from app.config import get_settings

# Argon2id configuration aligned with OWASP Password Storage Cheat Sheet
_PASSWORD_HASHER = PasswordHasher(
    time_cost=3,
    memory_cost=65536,  # 64 MiB
    parallelism=2,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)

# Constant-time mitigation: dummy hash verified when an account is not found
DUMMY_PASSWORD_HASH: str = _PASSWORD_HASHER.hash("Dummy-Constant-Time-Mitigation-!9#2")

_COMMON_WEAK_PASSWORDS = {
    "password1234",
    "password123!",
    "admin123456!",
    "qwerty12345!",
    "welcome1234!",
    "letmein1234!",
    "changeme123!",
    "cybersecurity1!",
    "123456789012",
    "aegissoc123!",
}

_ALLOWED_INTERNAL_REDIRECT_PREFIXES = ("/dashboard", "/account")

_SUSPICIOUS_PATTERNS = (
    re.compile(
        r"(?i)(\bunion\b.*\bselect\b|['\"]?\s*\bor\b\s+['\"]?\w+['\"]?\s*=\s*['\"]?\w+|\bdrop\b\s+\btable\b|--\s*$|/\*|\*/|;\s*shutdown)"
    ),
    re.compile(r"(?i)(<\s*script\b|javascript:|onerror\s*=|onload\s*=|<\s*iframe\b|<\s*svg\b)"),
    re.compile(r"(\.\./|\.\.\\|%2e%2e%2f|%2e%2e\\)"),
)


def hash_password(password: str) -> str:
    return _PASSWORD_HASHER.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return _PASSWORD_HASHER.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def password_needs_rehash(password_hash: str) -> bool:
    try:
        return _PASSWORD_HASHER.check_needs_rehash(password_hash)
    except InvalidHashError:
        return False


def validate_password_strength(
    password: str,
    username: str | None = None,
    email: str | None = None,
) -> list[str]:
    """Validate password complexity against strict security policy."""
    errors: list[str] = []
    if len(password) < 12:
        errors.append("Password must be at least 12 characters long.")
    if len(password) > 128:
        errors.append("Password must not exceed 128 characters.")
    if not re.search(r"[A-Z]", password):
        errors.append("Password must contain at least one uppercase letter.")
    if not re.search(r"[a-z]", password):
        errors.append("Password must contain at least one lowercase letter.")
    if not re.search(r"[0-9]", password):
        errors.append("Password must contain at least one digit.")
    if not re.search(r"[!@#$%^&*()_\-+=\[\]{};:,.?/~`|\\]", password):
        errors.append("Password must contain at least one special character.")

    lowered = password.lower()
    if lowered in _COMMON_WEAK_PASSWORDS:
        errors.append("Password is too common and easily guessed.")
    if username and len(username) >= 3 and username.lower() in lowered:
        errors.append("Password must not contain your username.")
    if email and "@" in email:
        local_part = email.split("@", 1)[0].lower()
        if len(local_part) >= 3 and local_part in lowered:
            errors.append("Password must not contain your email address.")

    return errors


def generate_token(num_bytes: int = 32) -> str:
    return secrets.token_urlsafe(num_bytes)


def hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _fernet() -> Fernet:
    return Fernet(get_settings().totp_encryption_key.encode("ascii"))


def encrypt_totp_secret(secret: str) -> str:
    return _fernet().encrypt(secret.encode("ascii")).decode("ascii")


def decrypt_totp_secret(token: str) -> str:
    try:
        return _fernet().decrypt(token.encode("ascii")).decode("ascii")
    except InvalidToken as exc:
        raise ValueError("Invalid TOTP secret ciphertext.") from exc


def generate_totp_secret() -> str:
    return pyotp.random_base32()


def build_totp_provisioning_uri(secret: str, username: str) -> str:
    issuer = get_settings().app_name
    return pyotp.totp.TOTP(secret).provisioning_uri(name=username, issuer_name=issuer)


def generate_qr_data_uri(provisioning_uri: str) -> str:
    """Render QR code locally as an inline SVG data URI without external requests."""
    qr = segno.make(provisioning_uri, error="M")
    buf = io.BytesIO()
    qr.save(buf, kind="svg", scale=4, border=2, dark="#06b6d4", light="#0f172a")
    svg_bytes = buf.getvalue()
    import base64

    encoded = base64.b64encode(svg_bytes).decode("ascii")
    return f"data:image/svg+xml;base64,{encoded}"


def verify_totp_code(
    secret: str,
    code: str,
    last_totp_step: int | None = None,
) -> tuple[bool, int | None]:
    """Verify 6-digit TOTP code with replay protection against reused time steps."""
    cleaned = code.strip()
    if not re.fullmatch(r"\d{6}", cleaned):
        return False, None

    totp = pyotp.TOTP(secret)
    now = int(time.time())
    interval = totp.interval
    current_step = now // interval

    # Allow +/- 1 time window (30s drift) while blocking any step <= last_totp_step
    for offset in (-1, 0, 1):
        candidate_step = current_step + offset
        if last_totp_step is not None and candidate_step <= last_totp_step:
            continue
        expected = totp.at(candidate_step * interval)
        if hmac.compare_digest(expected, cleaned):
            return True, candidate_step
    return False, None


def compute_session_csrf_token(session_hash: str, csrf_nonce: str) -> str:
    key = get_settings().app_secret_key.encode("utf-8")
    msg = f"session-csrf:{session_hash}:{csrf_nonce}".encode("utf-8")
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def sign_pre_csrf_cookie(nonce: str, issued_at: int | None = None) -> str:
    ts = issued_at if issued_at is not None else int(time.time())
    payload = f"{nonce}.{ts}"
    key = get_settings().app_secret_key.encode("utf-8")
    sig = hmac.new(key, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"


def verify_pre_csrf_cookie(cookie_value: str, max_age_seconds: int = 7200) -> str | None:
    parts = cookie_value.split(".")
    if len(parts) != 3:
        return None
    nonce, ts_str, sig = parts
    if not re.fullmatch(r"[A-Za-z0-9_\-]{16,64}", nonce):
        return None
    try:
        ts = int(ts_str)
    except ValueError:
        return None

    now = int(time.time())
    if ts > now + 60 or (now - ts) > max_age_seconds:
        return None

    payload = f"{nonce}.{ts_str}"
    key = get_settings().app_secret_key.encode("utf-8")
    expected_sig = hmac.new(key, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected_sig, sig):
        return None
    return nonce


def compute_pre_csrf_token(nonce: str) -> str:
    key = get_settings().app_secret_key.encode("utf-8")
    return hmac.new(key, f"pre-csrf:{nonce}".encode("utf-8"), hashlib.sha256).hexdigest()


def sanitize_safe_redirect(next_url: str | None, default: str = "/dashboard") -> str:
    """Strictly validate internal redirects to prevent Open Redirect vulnerabilities."""
    if not next_url:
        return default
    candidate = next_url.strip()
    if not candidate or len(candidate) > 200:
        return default
    # Reject protocol-relative URLs, backslashes, or control chars
    if candidate.startswith("//") or "\\" in candidate or any(ord(c) < 32 for c in candidate):
        return default
    parsed = urlparse(candidate)
    if parsed.scheme or parsed.netloc:
        return default
    if not parsed.path.startswith(_ALLOWED_INTERNAL_REDIRECT_PREFIXES):
        return default
    return parsed.path


def sanitize_user_agent(ua: str | None) -> str:
    if not ua:
        return "unknown"
    cleaned = re.sub(r"[\r\n\t\x00-\x1f\x7f]", " ", ua).strip()
    return cleaned[:250] or "unknown"


def detect_suspicious_input(value: str | None) -> bool:
    """Detect common SQLi, XSS, or path traversal probes for security telemetry."""
    if not value:
        return False
    return any(pattern.search(value) for pattern in _SUSPICIOUS_PATTERNS)
