"""Pytest fixtures providing isolated temporary SQLite databases and test clients."""

from __future__ import annotations

import importlib
import secrets

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import select


@pytest.fixture()
def test_env(tmp_path, monkeypatch):
    db_file = tmp_path / "test_aegis.db"
    monkeypatch.setenv("APP_ENV", "testing")
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("APP_SECRET_KEY", secrets.token_urlsafe(48))
    monkeypatch.setenv("TOTP_ENCRYPTION_KEY", Fernet.generate_key().decode("ascii"))
    monkeypatch.setenv("COOKIE_SECURE", "true")
    monkeypatch.setenv("COOKIE_SAMESITE", "strict")
    monkeypatch.setenv("HTTPS_REDIRECT", "false")
    monkeypatch.setenv("ENABLE_API_DOCS", "false")
    monkeypatch.setenv("LOGIN_RATE_LIMIT_MAX", "15")
    monkeypatch.setenv("LOGIN_RATE_LIMIT_WINDOW_SECONDS", "60")
    monkeypatch.setenv("MFA_RATE_LIMIT_MAX", "10")
    monkeypatch.setenv("ACCOUNT_LOCKOUT_THRESHOLD", "5")
    monkeypatch.setenv("ACCOUNT_LOCKOUT_MINUTES", "15")

    import app.config as cfg
    import app.database as db_mod
    import app.main as main_mod
    import app.rate_limit as rl_mod

    cfg.get_settings.cache_clear()
    db_mod.reconfigure_engine(f"sqlite:///{db_file.as_posix()}")
    rl_mod.rate_limiter.reset()

    db_mod.init_db()
    yield db_mod, main_mod, rl_mod
    db_mod.engine.dispose()


@pytest.fixture()
def client(test_env):
    _db_mod, main_mod, _rl_mod = test_env
    with TestClient(main_mod.app, base_url="https://testserver") as c:
        yield c


@pytest.fixture()
def seeded_users(test_env):
    db_mod, _main_mod, _rl_mod = test_env
    from app.models import Role, User
    from app.security import hash_password

    creds = {
        "admin": ("secadmin", "admin@aegissoc.local", f"Adm!n-{secrets.token_hex(6)}"),
        "analyst": ("socanalyst", "analyst@aegissoc.local", f"An@lyst-{secrets.token_hex(6)}"),
        "user": ("stduser", "user@aegissoc.local", f"Us3r!-{secrets.token_hex(6)}"),
        "user2": ("otheruser", "other@aegissoc.local", f"Oth3r!-{secrets.token_hex(6)}"),
    }

    ids = {}
    with db_mod.SessionLocal() as db:
        roles = {r.name: r.id for r in db.scalars(select(Role)).all()}
        for key, (uname, email, pwd) in creds.items():
            role_key = "user" if key == "user2" else key
            u = User(
                username=uname,
                email=email,
                display_name=f"{key.title()} User",
                password_hash=hash_password(pwd),
                role_id=roles[role_key],
                is_active=True,
            )
            db.add(u)
            db.flush()
            ids[key] = u.id
        db.commit()

    return {"creds": creds, "ids": ids, "db_mod": db_mod}
