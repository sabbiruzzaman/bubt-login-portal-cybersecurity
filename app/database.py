"""SQLAlchemy database engine, session management, and schema initialization."""

from __future__ import annotations

from collections.abc import Generator
from datetime import datetime, timezone
import logging
import os

from sqlalchemy import create_engine, event, func, select
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import get_settings


class Base(DeclarativeBase):
    """Base declarative class for all ORM models."""


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def ensure_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _create_engine(database_url: str | None = None) -> Engine:
    settings = get_settings()
    url = database_url or settings.database_url
    connect_args: dict = {}
    if url.startswith("sqlite"):
        connect_args = {"check_same_thread": False, "timeout": 15}

    eng = create_engine(
        url,
        connect_args=connect_args,
        pool_pre_ping=True,
        future=True,
    )

    if url.startswith("sqlite"):
        @event.listens_for(eng, "connect")
        def _set_sqlite_pragmas(dbapi_connection, _connection_record) -> None:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON;")
            cursor.execute("PRAGMA journal_mode=WAL;")
            cursor.execute("PRAGMA synchronous=NORMAL;")
            cursor.close()

    return eng


engine: Engine = _create_engine()
SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False,
    expire_on_commit=False,
    class_=Session,
)


def reconfigure_engine(database_url: str | None = None) -> Engine:
    """Dispose current engine and bind SessionLocal to a new database URL."""
    global engine
    engine.dispose()
    engine = _create_engine(database_url)
    SessionLocal.configure(bind=engine)
    return engine


def get_db() -> Generator[Session, None, None]:
    """Yield a transactional database session per request."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


DEFAULT_ROLES = [
    {
        "name": "admin",
        "description": "Security Administrator with full RBAC, user management, session revocation, and SOC monitoring access.",
        "permissions_json": '["dashboard:read","monitoring:read","users:read","users:write","sessions:manage","alerts:read"]',
    },
    {
        "name": "analyst",
        "description": "Security Analyst with read-only access to SOC monitoring, alerts, and audit logs.",
        "permissions_json": '["dashboard:read","monitoring:read","alerts:read"]',
    },
    {
        "name": "user",
        "description": "Standard authenticated user with access restricted to own account, MFA, and personal sessions.",
        "permissions_json": '["account:self"]',
    },
]


def init_db(target_engine: Engine | None = None) -> None:
    """Create tables and seed immutable system roles."""
    from app import models  # noqa: F401 - register models on Base.metadata

    eng = target_engine or engine
    Base.metadata.create_all(bind=eng)

    with Session(eng) as db:
        for role_def in DEFAULT_ROLES:
            existing = db.scalar(select(models.Role).where(models.Role.name == role_def["name"]))
            if not existing:
                db.add(models.Role(**role_def))
        db.commit()


def bootstrap_admin_from_env(target_engine: Engine | None = None) -> bool:
    """Create initial admin from env vars ONLY when the users table is empty."""
    logger = logging.getLogger("aegissoc")
    username = os.getenv("INITIAL_ADMIN_USERNAME", "").strip().lower()
    email = os.getenv("INITIAL_ADMIN_EMAIL", "").strip().lower()
    password = os.getenv("INITIAL_ADMIN_PASSWORD", "")
    display_name = os.getenv("INITIAL_ADMIN_DISPLAY_NAME", "").strip() or "System Administrator"

    if not (username and email and password) or "REPLACE_WITH" in password:
        return False

    from app import models
    from app.security import hash_password, validate_password_strength

    eng = target_engine or engine
    try:
        with Session(eng) as db:
            user_count = db.scalar(select(func.count(models.User.id))) or 0
            if user_count > 0:
                return False

            errors = validate_password_strength(password, username=username, email=email)
            if errors:
                logger.warning("INITIAL_ADMIN_PASSWORD rejected by policy: %s", " ".join(errors))
                return False

            admin_role = db.scalar(select(models.Role).where(models.Role.name == "admin"))
            if not admin_role:
                return False

            db.add(
                models.User(
                    username=username,
                    email=email,
                    display_name=display_name,
                    password_hash=hash_password(password),
                    role_id=admin_role.id,
                    is_active=True,
                )
            )
            db.commit()
            return True
    except IntegrityError:
        return False
