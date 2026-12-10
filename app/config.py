"""Application configuration loaded strictly from environment variables."""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from cryptography.fernet import Fernet
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env", override=False)


def _parse_bool(value: str | None, default: bool) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _parse_csv(value: str | None, default: list[str]) -> list[str]:
    if not value:
        return default
    return [item.strip() for item in value.split(",") if item.strip()]


@dataclass(frozen=True)
class Settings:
    app_name: str
    app_env: str
    debug: bool
    host: str
    port: int
    allowed_hosts: list[str]
    allowed_origins: list[str]
    database_url: str
    app_secret_key: str
    totp_encryption_key: str
    cookie_secure: bool
    cookie_samesite: str
    https_redirect: bool
    enable_api_docs: bool
    session_ttl_minutes: int
    session_idle_minutes: int
    remember_me_days: int
    remember_me_idle_minutes: int
    mfa_challenge_ttl_minutes: int
    login_rate_limit_max: int
    login_rate_limit_window_seconds: int
    mfa_rate_limit_max: int
    mfa_rate_limit_window_seconds: int
    account_lockout_threshold: int
    account_lockout_minutes: int

    @property
    def is_production(self) -> bool:
        return self.app_env.lower() == "production"


def _strip_quotes(value: str) -> str:
    cleaned = value.strip()
    if len(cleaned) >= 2 and cleaned[0] == cleaned[-1] and cleaned[0] in {'"', "'"}:
        return cleaned[1:-1].strip()
    return cleaned


def _validate_or_ephemeral_secrets(app_env: str) -> tuple[str, str]:
    secret_key = _strip_quotes(os.getenv("APP_SECRET_KEY", ""))
    totp_key = _strip_quotes(os.getenv("TOTP_ENCRYPTION_KEY", ""))

    is_prod = app_env.lower() == "production"
    placeholder_markers = ("REPLACE_WITH", "CHANGE_ME", "changeme")

    if not secret_key or len(secret_key) < 32 or any(m in secret_key for m in placeholder_markers):
        if is_prod:
            raise RuntimeError(
                "APP_SECRET_KEY must be set to a strong random value (>= 32 chars) in production."
            )
        # Ephemeral dev/test secret so no secret is ever hardcoded in source.
        secret_key = secrets.token_urlsafe(48)

    if not totp_key or any(m in totp_key for m in placeholder_markers):
        if is_prod:
            raise RuntimeError(
                "TOTP_ENCRYPTION_KEY must be set to a valid Fernet key in production."
            )
        totp_key = Fernet.generate_key().decode("ascii")
    else:
        # Validate Fernet key format early (fail closed)
        try:
            Fernet(totp_key.encode("ascii"))
        except Exception as exc:
            raise RuntimeError(
                "TOTP_ENCRYPTION_KEY is not a valid 44-character URL-safe base64 Fernet key."
            ) from exc

    return secret_key, totp_key


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    app_env = os.getenv("APP_ENV", "development").strip().lower()
    is_prod = app_env == "production"
    secret_key, totp_key = _validate_or_ephemeral_secrets(app_env)

    samesite = os.getenv("COOKIE_SAMESITE", "strict").strip().lower()
    if samesite not in {"strict", "lax", "none"}:
        samesite = "strict"

    # Never enable debug or wildcard hosts in production
    debug = False if is_prod else _parse_bool(os.getenv("DEBUG"), False)
    cookie_secure = _parse_bool(os.getenv("COOKIE_SECURE"), is_prod)
    render_host = os.getenv("RENDER_EXTERNAL_HOSTNAME", "").strip()
    is_render = bool(render_host or os.getenv("RENDER"))
    # Behind Render's TLS-terminating proxy, internal traffic is HTTP so HTTPSRedirectMiddleware loops if enabled
    https_redirect = _parse_bool(os.getenv("HTTPS_REDIRECT"), is_prod and not is_render)
    enable_api_docs = False if is_prod else _parse_bool(os.getenv("ENABLE_API_DOCS"), False)

    allowed_hosts = _parse_csv(
        os.getenv("ALLOWED_HOSTS"),
        ["127.0.0.1", "localhost", "testserver"],
    )
    if render_host:
        for h in (render_host, "127.0.0.1", "localhost"):
            if h not in allowed_hosts:
                allowed_hosts.append(h)

    allowed_origins = _parse_csv(
        os.getenv("ALLOWED_ORIGINS"),
        [
            "http://127.0.0.1:8000",
            "http://localhost:8000",
            "https://127.0.0.1:8443",
            "https://localhost:8443",
        ],
    )
    if render_host:
        render_origin = f"https://{render_host}"
        if render_origin not in allowed_origins:
            allowed_origins.append(render_origin)

    return Settings(
        app_name=os.getenv("APP_NAME", "Secure Login & Admin Dashboard").strip()
        or "Secure Login & Admin Dashboard",
        app_env=app_env,
        debug=debug,
        host=os.getenv("HOST", "127.0.0.1").strip(),
        port=int(os.getenv("PORT", "8000")),
        allowed_hosts=allowed_hosts,
        allowed_origins=allowed_origins,
        database_url=os.getenv("DATABASE_URL", "sqlite:///./aegissoc.db").strip(),
        app_secret_key=secret_key,
        totp_encryption_key=totp_key,
        cookie_secure=cookie_secure,
        cookie_samesite=samesite,
        https_redirect=https_redirect,
        enable_api_docs=enable_api_docs,
        session_ttl_minutes=max(5, int(os.getenv("SESSION_TTL_MINUTES", "480"))),
        session_idle_minutes=max(1, int(os.getenv("SESSION_IDLE_MINUTES", "30"))),
        remember_me_days=max(1, int(os.getenv("REMEMBER_ME_DAYS", "7"))),
        remember_me_idle_minutes=max(15, int(os.getenv("REMEMBER_ME_IDLE_MINUTES", "1440"))),
        mfa_challenge_ttl_minutes=max(1, int(os.getenv("MFA_CHALLENGE_TTL_MINUTES", "5"))),
        login_rate_limit_max=max(3, int(os.getenv("LOGIN_RATE_LIMIT_MAX", "10"))),
        login_rate_limit_window_seconds=max(10, int(os.getenv("LOGIN_RATE_LIMIT_WINDOW_SECONDS", "60"))),
        mfa_rate_limit_max=max(3, int(os.getenv("MFA_RATE_LIMIT_MAX", "6"))),
        mfa_rate_limit_window_seconds=max(10, int(os.getenv("MFA_RATE_LIMIT_WINDOW_SECONDS", "60"))),
        account_lockout_threshold=max(3, int(os.getenv("ACCOUNT_LOCKOUT_THRESHOLD", "5"))),
        account_lockout_minutes=max(1, int(os.getenv("ACCOUNT_LOCKOUT_MINUTES", "15"))),
    )
