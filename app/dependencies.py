"""Authentication, session validation, CSRF verification, and RBAC dependencies."""

from __future__ import annotations

import hmac
from dataclasses import dataclass
from datetime import timedelta

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.config import get_settings
from app.database import ensure_utc, get_db, utc_now
from app.middleware import get_client_ip
from app.models import User, UserSession
from app.monitoring import log_security_event
from app.security import (
    compute_pre_csrf_token,
    compute_session_csrf_token,
    hash_token,
    sanitize_user_agent,
    verify_pre_csrf_cookie,
)

SESSION_COOKIE_NAME = "aegis_session"
MFA_COOKIE_NAME = "aegis_mfa_challenge"
PRE_CSRF_COOKIE_NAME = "aegis_pre_csrf"


@dataclass
class AuthContext:
    user: User
    session: UserSession
    csrf_token: str


def _invalidate_session(db: Session, session_obj: UserSession) -> None:
    session_obj.is_revoked = True
    db.commit()


def get_optional_auth(
    request: Request,
    db: Session = Depends(get_db),
) -> AuthContext | None:
    """Validate session cookie against DB, idle/absolute timeouts, and account state."""
    raw_session = request.cookies.get(SESSION_COOKIE_NAME)
    if not raw_session:
        return None

    session_hash = hash_token(raw_session)
    session_obj = db.scalar(
        select(UserSession)
        .options(joinedload(UserSession.user).joinedload(User.role))
        .where(UserSession.session_hash == session_hash)
    )
    if not session_obj or session_obj.is_revoked:
        return None

    now = utc_now()
    expires_at = ensure_utc(session_obj.expires_at)
    idle_expires_at = ensure_utc(session_obj.idle_expires_at)
    if not expires_at or not idle_expires_at or now >= expires_at or now >= idle_expires_at:
        _invalidate_session(db, session_obj)
        return None

    user = session_obj.user
    if not user or not user.is_active:
        _invalidate_session(db, session_obj)
        return None

    locked_until = ensure_utc(user.locked_until)
    if locked_until and locked_until > now:
        _invalidate_session(db, session_obj)
        return None

    if user.mfa_enabled and not session_obj.mfa_verified:
        _invalidate_session(db, session_obj)
        return None

    # Anomaly detection: abrupt IP or User-Agent shift on active session
    current_ip = get_client_ip(request)
    current_ua = sanitize_user_agent(request.headers.get("user-agent"))
    if session_obj.ip_address != current_ip:
        log_security_event(
            db,
            event_type="SESSION_IP_CHANGE",
            severity="WARNING",
            user_id=user.id,
            actor_username=user.username,
            ip_address=current_ip,
            user_agent=current_ua,
            resource=request.url.path,
            message=f"Session IP changed from {session_obj.ip_address} to {current_ip}.",
        )

    # Slide idle timeout within absolute expiry cap
    settings = get_settings()
    idle_minutes = (
        settings.remember_me_idle_minutes if session_obj.remember_me else settings.session_idle_minutes
    )
    new_idle = min(expires_at, now + timedelta(minutes=idle_minutes))
    session_obj.last_seen_at = now
    session_obj.idle_expires_at = new_idle
    db.commit()

    csrf_token = compute_session_csrf_token(session_obj.session_hash, session_obj.csrf_nonce)
    return AuthContext(user=user, session=session_obj, csrf_token=csrf_token)


def get_current_auth(
    request: Request,
    auth: AuthContext | None = Depends(get_optional_auth),
) -> AuthContext:
    """Require an authenticated, non-expired, non-revoked session."""
    if auth is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )
    return auth


def verify_session_csrf(
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> AuthContext:
    """Require matching session-bound CSRF token on state-changing API requests."""
    header_token = request.headers.get("X-CSRF-Token", "").strip()
    if not header_token or not hmac.compare_digest(header_token, auth.csrf_token):
        log_security_event(
            db,
            event_type="CSRF_FAILURE",
            severity="HIGH",
            user_id=auth.user.id,
            actor_username=auth.user.username,
            ip_address=get_client_ip(request),
            user_agent=request.headers.get("user-agent", "unknown"),
            resource=request.url.path,
            message="Authenticated state-changing request failed CSRF verification.",
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or missing CSRF token.",
        )
    return auth


def verify_pre_auth_csrf(
    request: Request,
    db: Session = Depends(get_db),
) -> None:
    """Verify signed pre-session CSRF cookie + header on login/MFA endpoints."""
    cookie_val = request.cookies.get(PRE_CSRF_COOKIE_NAME, "")
    header_token = request.headers.get("X-CSRF-Token", "").strip()
    nonce = verify_pre_csrf_cookie(cookie_val) if cookie_val else None
    if not nonce or not header_token:
        log_security_event(
            db,
            event_type="CSRF_FAILURE",
            severity="HIGH",
            ip_address=get_client_ip(request),
            user_agent=request.headers.get("user-agent", "unknown"),
            resource=request.url.path,
            message="Pre-authentication request failed CSRF verification.",
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or missing security token. Please refresh the page.",
        )

    expected = compute_pre_csrf_token(nonce)
    if not hmac.compare_digest(expected, header_token):
        log_security_event(
            db,
            event_type="CSRF_FAILURE",
            severity="HIGH",
            ip_address=get_client_ip(request),
            user_agent=request.headers.get("user-agent", "unknown"),
            resource=request.url.path,
            message="Pre-authentication CSRF token mismatch.",
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or missing security token. Please refresh the page.",
        )


def require_roles(*allowed_roles: str):
    """Factory returning a dependency enforcing server-side RBAC."""

    def _dependency(
        request: Request,
        auth: AuthContext = Depends(get_current_auth),
        db: Session = Depends(get_db),
    ) -> AuthContext:
        role_name = auth.user.role.name if auth.user.role else ""
        if role_name not in allowed_roles:
            log_security_event(
                db,
                event_type="UNAUTHORIZED_ACCESS",
                severity="HIGH",
                user_id=auth.user.id,
                actor_username=auth.user.username,
                ip_address=get_client_ip(request),
                user_agent=request.headers.get("user-agent", "unknown"),
                resource=request.url.path,
                message=f"Role '{role_name}' attempted unauthorized access to protected resource.",
                metadata={"required_roles": list(allowed_roles)},
            )
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions to access this resource.",
            )
        return auth

    return _dependency


def require_roles_csrf(*allowed_roles: str):
    """Enforce both RBAC and session CSRF verification on unsafe admin endpoints."""

    def _dependency(
        request: Request,
        auth: AuthContext = Depends(verify_session_csrf),
        db: Session = Depends(get_db),
    ) -> AuthContext:
        role_name = auth.user.role.name if auth.user.role else ""
        if role_name not in allowed_roles:
            log_security_event(
                db,
                event_type="UNAUTHORIZED_ACCESS",
                severity="HIGH",
                user_id=auth.user.id,
                actor_username=auth.user.username,
                ip_address=get_client_ip(request),
                user_agent=request.headers.get("user-agent", "unknown"),
                resource=request.url.path,
                message=f"Role '{role_name}' attempted unauthorized mutation on protected resource.",
                metadata={"required_roles": list(allowed_roles)},
            )
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions to perform this action.",
            )
        return auth

    return _dependency
