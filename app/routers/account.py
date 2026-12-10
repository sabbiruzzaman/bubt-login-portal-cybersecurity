"""Self-service user account endpoints with strict IDOR & mass-assignment guards."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session, joinedload

from app.database import ensure_utc, get_db, utc_now
from app.dependencies import AuthContext, get_current_auth, verify_session_csrf
from app.middleware import get_client_ip
from app.models import LoginActivity, RoleRequest, SecurityNotification, User, UserSession
from app.monitoring import compute_account_security_status, log_security_event
from app.schemas import ProfileUpdateRequest, RoleUpgradeRequest

router = APIRouter(prefix="/api", tags=["account"])


@router.get("/account/profile")
def get_own_profile(
    auth: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> dict:
    return {
        "user": {
            "id": auth.user.id,
            "username": auth.user.username,
            "email": auth.user.email,
            "display_name": auth.user.display_name,
            "role": auth.user.role.name if auth.user.role else "user",
            "mfa_enabled": auth.user.mfa_enabled,
            "created_at": ensure_utc(auth.user.created_at).isoformat(),
        },
        "security_status": compute_account_security_status(db, auth.user),
    }


@router.patch("/account/profile")
def update_own_profile(
    payload: ProfileUpdateRequest,
    request: Request,
    auth: AuthContext = Depends(verify_session_csrf),
    db: Session = Depends(get_db),
) -> dict:
    normalized_email = payload.email.lower()
    existing_email = db.scalar(
        select(User).where(func.lower(User.email) == normalized_email, User.id != auth.user.id)
    )
    if existing_email:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email is already in use.")

    auth.user.display_name = payload.display_name
    auth.user.email = normalized_email
    log_security_event(
        db,
        event_type="PROFILE_UPDATED",
        severity="INFO",
        user_id=auth.user.id,
        actor_username=auth.user.username,
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("user-agent", "unknown"),
        resource="/api/account/profile",
        message="User updated own profile metadata.",
    )
    db.commit()
    return {
        "status": "updated",
        "display_name": auth.user.display_name,
        "email": auth.user.email,
    }


@router.get("/account/sessions")
def list_own_sessions(
    auth: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> dict:
    now = utc_now()
    rows = db.scalars(
        select(UserSession)
        .where(
            UserSession.user_id == auth.user.id,
            UserSession.is_revoked.is_(False),
            UserSession.expires_at > now,
            UserSession.idle_expires_at > now,
        )
        .order_by(UserSession.last_seen_at.desc())
    ).all()

    return {
        "sessions": [
            {
                "id": s.id,
                "ip_address": s.ip_address,
                "user_agent": s.user_agent,
                "remember_me": s.remember_me,
                "mfa_verified": s.mfa_verified,
                "created_at": ensure_utc(s.created_at).isoformat(),
                "last_seen_at": ensure_utc(s.last_seen_at).isoformat(),
                "expires_at": ensure_utc(s.expires_at).isoformat(),
                "is_current": s.id == auth.session.id,
            }
            for s in rows
        ]
    }


@router.delete("/account/sessions/{session_id}")
def revoke_own_session(
    session_id: int,
    request: Request,
    auth: AuthContext = Depends(verify_session_csrf),
    db: Session = Depends(get_db),
) -> dict:
    target = db.scalar(select(UserSession).where(UserSession.id == session_id))
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Session not found.")

    if target.user_id != auth.user.id:
        log_security_event(
            db,
            event_type="IDOR_ATTEMPT",
            severity="HIGH",
            user_id=auth.user.id,
            actor_username=auth.user.username,
            ip_address=get_client_ip(request),
            user_agent=request.headers.get("user-agent", "unknown"),
            resource=f"/api/account/sessions/{session_id}",
            message=f"User attempted IDOR revocation on session {session_id} owned by another user.",
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied.")

    target.is_revoked = True
    log_security_event(
        db,
        event_type="SESSION_REVOKED",
        severity="INFO",
        user_id=auth.user.id,
        actor_username=auth.user.username,
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("user-agent", "unknown"),
        resource=f"/api/account/sessions/{session_id}",
        message=f"User revoked own session ID {session_id}.",
    )
    db.commit()
    return {"status": "revoked", "session_id": session_id}


@router.get("/account/activity")
def list_own_activity(
    auth: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> dict:
    rows = db.scalars(
        select(LoginActivity)
        .where(LoginActivity.user_id == auth.user.id)
        .order_by(LoginActivity.created_at.desc())
        .limit(50)
    ).all()

    return {
        "activities": [
            {
                "id": a.id,
                "success": a.success,
                "failure_reason": a.failure_reason,
                "ip_address": a.ip_address,
                "user_agent": a.user_agent,
                "mfa_used": a.mfa_used,
                "is_unusual": a.is_unusual,
                "created_at": ensure_utc(a.created_at).isoformat(),
            }
            for a in rows
        ]
    }


@router.get("/users/{user_id}")
def get_user_by_id_idor_guarded(
    user_id: int,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> dict:
    """Direct object lookup protected against IDOR: only owner or admin allowed."""
    role_name = auth.user.role.name if auth.user.role else "user"
    if user_id != auth.user.id and role_name != "admin":
        log_security_event(
            db,
            event_type="IDOR_ATTEMPT",
            severity="HIGH",
            user_id=auth.user.id,
            actor_username=auth.user.username,
            ip_address=get_client_ip(request),
            user_agent=request.headers.get("user-agent", "unknown"),
            resource=f"/api/users/{user_id}",
            message=f"User attempted IDOR access to user record {user_id}.",
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied.")

    target = db.scalar(select(User).options(joinedload(User.role)).where(User.id == user_id))
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")

    return {
        "id": target.id,
        "username": target.username,
        "email": target.email,
        "display_name": target.display_name,
        "role": target.role.name if target.role else "user",
        "is_active": target.is_active,
        "mfa_enabled": target.mfa_enabled,
    }


_ROLE_RANK = {"user": 1, "analyst": 2, "admin": 3}


@router.get("/account/role-requests")
def list_own_role_requests(
    auth: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> dict:
    rows = db.scalars(
        select(RoleRequest)
        .where(RoleRequest.user_id == auth.user.id)
        .order_by(RoleRequest.created_at.desc())
        .limit(20)
    ).all()
    return {
        "requests": [
            {
                "id": r.id,
                "current_role": r.current_role,
                "requested_role": r.requested_role,
                "reason": r.reason,
                "status": r.status,
                "review_note": r.review_note,
                "created_at": ensure_utc(r.created_at).isoformat(),
                "reviewed_at": ensure_utc(r.reviewed_at).isoformat() if r.reviewed_at else None,
            }
            for r in rows
        ]
    }


@router.post("/account/role-requests", status_code=status.HTTP_201_CREATED)
def submit_role_upgrade_request(
    payload: RoleUpgradeRequest,
    request: Request,
    auth: AuthContext = Depends(verify_session_csrf),
    db: Session = Depends(get_db),
) -> dict:
    current_role = auth.user.role.name if auth.user.role else "user"
    if _ROLE_RANK.get(payload.requested_role, 0) <= _ROLE_RANK.get(current_role, 1):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"You already hold '{current_role}' access or higher.",
        )

    existing_pending = db.scalar(
        select(RoleRequest).where(
            RoleRequest.user_id == auth.user.id,
            RoleRequest.status == "pending",
        )
    )
    if existing_pending:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="You already have a pending access request awaiting admin approval.",
        )

    req_row = RoleRequest(
        user_id=auth.user.id,
        current_role=current_role,
        requested_role=payload.requested_role,
        reason=payload.reason,
        status="pending",
    )
    db.add(req_row)
    db.flush()

    log_security_event(
        db,
        event_type="ROLE_REQUEST_SUBMITTED",
        severity="INFO",
        user_id=auth.user.id,
        actor_username=auth.user.username,
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("user-agent", "unknown"),
        resource="/api/account/role-requests",
        message=f"User '{auth.user.username}' requested role upgrade from '{current_role}' to '{payload.requested_role}'.",
    )
    db.commit()
    return {"status": "pending", "request_id": req_row.id}


@router.get("/account/notifications")
def list_own_notifications(
    auth: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> dict:
    rows = db.scalars(
        select(SecurityNotification)
        .where(SecurityNotification.user_id == auth.user.id)
        .order_by(SecurityNotification.created_at.desc())
        .limit(20)
    ).all()
    return {
        "notifications": [
            {
                "id": n.id,
                "channel": n.channel,
                "subject": n.subject,
                "message": n.message,
                "ip_address": n.ip_address,
                "device_info": n.device_info,
                "dispatched_via": n.dispatched_via,
                "created_at": ensure_utc(n.created_at).isoformat(),
            }
            for n in rows
        ]
    }
