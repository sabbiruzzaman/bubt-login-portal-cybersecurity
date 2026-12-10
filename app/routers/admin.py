"""RBAC-protected Admin Dashboard, User Management, and Security Monitoring APIs."""

from __future__ import annotations

from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import delete, func, or_, select, update
from sqlalchemy.orm import Session, joinedload

from app.database import ensure_utc, get_db, utc_now
from app.dependencies import AuthContext, require_roles, require_roles_csrf
from app.middleware import get_client_ip
from app.models import (
    LoginActivity,
    PendingMfaChallenge,
    Role,
    RoleRequest,
    SecurityLog,
    SecurityNotification,
    User,
    UserSession,
)
from app.monitoring import (
    compute_account_security_status,
    get_suspicious_ips,
    log_security_event,
)
from app.schemas import AdminCreateUserRequest, AdminUpdateUserRequest, RoleDecisionRequest
from app.security import detect_suspicious_input, hash_password, validate_password_strength

router = APIRouter(prefix="/api/admin", tags=["admin"])


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


@router.get("/overview")
def get_dashboard_overview(
    auth: AuthContext = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
) -> dict:
    now = utc_now()
    cutoff_24h = now - timedelta(hours=24)

    total_users = db.scalar(select(func.count(User.id))) or 0
    active_users = db.scalar(select(func.count(User.id)).where(User.is_active.is_(True))) or 0
    mfa_enabled_users = db.scalar(select(func.count(User.id)).where(User.mfa_enabled.is_(True))) or 0
    locked_accounts = (
        db.scalar(select(func.count(User.id)).where(User.locked_until.is_not(None), User.locked_until > now))
        or 0
    )

    active_sessions = (
        db.scalar(
            select(func.count(UserSession.id)).where(
                UserSession.is_revoked.is_(False),
                UserSession.expires_at > now,
                UserSession.idle_expires_at > now,
            )
        )
        or 0
    )

    failed_24h = (
        db.scalar(
            select(func.count(LoginActivity.id)).where(
                LoginActivity.success.is_(False),
                LoginActivity.created_at >= cutoff_24h,
            )
        )
        or 0
    )
    success_24h = (
        db.scalar(
            select(func.count(LoginActivity.id)).where(
                LoginActivity.success.is_(True),
                LoginActivity.created_at >= cutoff_24h,
            )
        )
        or 0
    )
    total_failed = db.scalar(select(func.count(LoginActivity.id)).where(LoginActivity.success.is_(False))) or 0
    total_success = db.scalar(select(func.count(LoginActivity.id)).where(LoginActivity.success.is_(True))) or 0

    alerts_24h = (
        db.scalar(
            select(func.count(SecurityLog.id)).where(
                SecurityLog.severity.in_(["WARNING", "HIGH", "CRITICAL"]),
                SecurityLog.created_at >= cutoff_24h,
            )
        )
        or 0
    )
    unusual_logins_24h = (
        db.scalar(
            select(func.count(LoginActivity.id)).where(
                LoginActivity.is_unusual.is_(True),
                LoginActivity.created_at >= cutoff_24h,
            )
        )
        or 0
    )
    suspicious_ips = get_suspicious_ips(db, hours=24)

    return {
        "metrics": {
            "total_users": int(total_users),
            "active_users": int(active_users),
            "mfa_enabled_users": int(mfa_enabled_users),
            "mfa_adoption_percent": round((mfa_enabled_users / total_users) * 100, 1) if total_users else 0.0,
            "locked_accounts": int(locked_accounts),
            "active_sessions": int(active_sessions),
            "failed_logins_24h": int(failed_24h),
            "successful_logins_24h": int(success_24h),
            "total_failed_logins": int(total_failed),
            "total_successful_logins": int(total_success),
            "security_alerts_24h": int(alerts_24h),
            "unusual_logins_24h": int(unusual_logins_24h),
            "suspicious_ips_count": len(suspicious_ips),
        },
        "account_security_status": compute_account_security_status(db, auth.user),
    }


@router.get("/monitoring/activity")
def get_login_activity(
    request: Request,
    success: bool | None = Query(default=None),
    unusual_only: bool = Query(default=False),
    search: str | None = Query(default=None, max_length=100),
    page: int = Query(default=1, ge=1, le=10000),
    page_size: int = Query(default=10, ge=1, le=100),
    limit: int | None = Query(default=None, ge=1, le=200),
    auth: AuthContext = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
) -> dict:
    effective_size = limit if limit is not None else page_size
    filters = []
    if success is not None:
        filters.append(LoginActivity.success.is_(success))
    if unusual_only:
        filters.append(LoginActivity.is_unusual.is_(True))
    if search and search.strip():
        q = search.strip()
        if detect_suspicious_input(q):
            log_security_event(
                db,
                event_type="SUSPICIOUS_INPUT",
                severity="HIGH",
                user_id=auth.user.id,
                actor_username=auth.user.username,
                ip_address=get_client_ip(request),
                user_agent=request.headers.get("user-agent", "unknown"),
                resource="/api/admin/monitoring/activity",
                message="Suspicious payload detected in activity search query.",
            )
            db.commit()
        pattern = f"%{_escape_like(q)}%"
        filters.append(
            or_(
                LoginActivity.username_attempted.ilike(pattern, escape="\\"),
                LoginActivity.ip_address.ilike(pattern, escape="\\"),
                LoginActivity.failure_reason.ilike(pattern, escape="\\"),
            )
        )

    count_stmt = select(func.count(LoginActivity.id))
    stmt = select(LoginActivity)
    if filters:
        count_stmt = count_stmt.where(*filters)
        stmt = stmt.where(*filters)

    total_items = int(db.scalar(count_stmt) or 0)
    total_pages = max(1, (total_items + effective_size - 1) // effective_size)
    current_page = min(page, total_pages)
    offset = (current_page - 1) * effective_size

    rows = db.scalars(
        stmt.order_by(LoginActivity.created_at.desc()).offset(offset).limit(effective_size)
    ).all()
    return {
        "activities": [
            {
                "id": row.id,
                "user_id": row.user_id,
                "username_attempted": row.username_attempted,
                "success": row.success,
                "failure_reason": row.failure_reason,
                "ip_address": row.ip_address,
                "user_agent": row.user_agent,
                "mfa_used": row.mfa_used,
                "is_unusual": row.is_unusual,
                "created_at": ensure_utc(row.created_at).isoformat(),
            }
            for row in rows
        ],
        "pagination": {
            "page": current_page,
            "page_size": effective_size,
            "total_items": total_items,
            "total_pages": total_pages,
        },
    }


@router.get("/monitoring/logs")
def get_security_logs(
    request: Request,
    severity: str | None = Query(default=None, pattern="^(INFO|WARNING|HIGH|CRITICAL)$"),
    event_type: str | None = Query(default=None, max_length=64),
    search: str | None = Query(default=None, max_length=100),
    page: int = Query(default=1, ge=1, le=10000),
    page_size: int = Query(default=10, ge=1, le=100),
    limit: int | None = Query(default=None, ge=1, le=200),
    auth: AuthContext = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
) -> dict:
    effective_size = limit if limit is not None else page_size
    filters = []
    if severity:
        filters.append(SecurityLog.severity == severity)
    if event_type:
        filters.append(SecurityLog.event_type == event_type)
    if search and search.strip():
        q = search.strip()
        if detect_suspicious_input(q):
            log_security_event(
                db,
                event_type="SUSPICIOUS_INPUT",
                severity="HIGH",
                user_id=auth.user.id,
                actor_username=auth.user.username,
                ip_address=get_client_ip(request),
                user_agent=request.headers.get("user-agent", "unknown"),
                resource="/api/admin/monitoring/logs",
                message="Suspicious payload detected in security log search query.",
            )
            db.commit()
        pattern = f"%{_escape_like(q)}%"
        filters.append(
            or_(
                SecurityLog.event_type.ilike(pattern, escape="\\"),
                SecurityLog.actor_username.ilike(pattern, escape="\\"),
                SecurityLog.ip_address.ilike(pattern, escape="\\"),
                SecurityLog.resource.ilike(pattern, escape="\\"),
                SecurityLog.message.ilike(pattern, escape="\\"),
            )
        )

    count_stmt = select(func.count(SecurityLog.id))
    stmt = select(SecurityLog)
    if filters:
        count_stmt = count_stmt.where(*filters)
        stmt = stmt.where(*filters)

    total_items = int(db.scalar(count_stmt) or 0)
    total_pages = max(1, (total_items + effective_size - 1) // effective_size)
    current_page = min(page, total_pages)
    offset = (current_page - 1) * effective_size

    rows = db.scalars(
        stmt.order_by(SecurityLog.created_at.desc()).offset(offset).limit(effective_size)
    ).all()
    return {
        "logs": [
            {
                "id": row.id,
                "event_type": row.event_type,
                "severity": row.severity,
                "user_id": row.user_id,
                "actor_username": row.actor_username,
                "ip_address": row.ip_address,
                "user_agent": row.user_agent,
                "resource": row.resource,
                "message": row.message,
                "metadata_json": row.metadata_json,
                "created_at": ensure_utc(row.created_at).isoformat(),
            }
            for row in rows
        ],
        "pagination": {
            "page": current_page,
            "page_size": effective_size,
            "total_items": total_items,
            "total_pages": total_pages,
        },
    }


@router.delete("/monitoring/logs")
def clear_security_logs(
    request: Request,
    auth: AuthContext = Depends(require_roles_csrf("admin")),
    db: Session = Depends(get_db),
) -> dict:
    """Admin-only telemetry reset clearing logs and login activity while keeping an INFO audit entry."""
    cleared_logs = db.execute(delete(SecurityLog)).rowcount or 0
    cleared_activity = db.execute(delete(LoginActivity)).rowcount or 0
    log_security_event(
        db,
        event_type="LOGS_CLEARED",
        severity="INFO",
        user_id=auth.user.id,
        actor_username=auth.user.username,
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("user-agent", "unknown"),
        resource="/api/admin/monitoring/logs",
        message=(
            f"Administrator '{auth.user.username}' cleared {cleared_logs} security log(s) "
            f"and {cleared_activity} login activity record(s)."
        ),
        metadata={"cleared_logs": cleared_logs, "cleared_activity": cleared_activity},
    )
    db.commit()
    return {
        "status": "cleared",
        "cleared_count": int(cleared_logs + cleared_activity),
        "cleared_logs": int(cleared_logs),
        "cleared_activity": int(cleared_activity),
    }


@router.get("/monitoring/alerts")
def get_security_alerts(
    limit: int = Query(default=40, ge=1, le=100),
    _auth: AuthContext = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
) -> dict:
    rows = db.scalars(
        select(SecurityLog)
        .where(SecurityLog.severity.in_(["WARNING", "HIGH", "CRITICAL"]))
        .order_by(SecurityLog.created_at.desc())
        .limit(limit)
    ).all()

    return {
        "alerts": [
            {
                "id": row.id,
                "event_type": row.event_type,
                "severity": row.severity,
                "actor_username": row.actor_username,
                "ip_address": row.ip_address,
                "resource": row.resource,
                "message": row.message,
                "created_at": ensure_utc(row.created_at).isoformat(),
            }
            for row in rows
        ]
    }


@router.get("/monitoring/suspicious-ips")
def get_suspicious_ip_summary(
    _auth: AuthContext = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
) -> dict:
    return {"suspicious_ips": get_suspicious_ips(db, hours=24)}


@router.get("/sessions")
def list_all_active_sessions(
    auth: AuthContext = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
) -> dict:
    now = utc_now()
    rows = db.scalars(
        select(UserSession)
        .options(joinedload(UserSession.user).joinedload(User.role))
        .where(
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
                "user_id": s.user_id,
                "username": s.user.username if s.user else "unknown",
                "role": s.user.role.name if s.user and s.user.role else "unknown",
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


@router.delete("/sessions/{session_id}")
def admin_revoke_session(
    session_id: int,
    request: Request,
    auth: AuthContext = Depends(require_roles_csrf("admin")),
    db: Session = Depends(get_db),
) -> dict:
    target = db.scalar(select(UserSession).options(joinedload(UserSession.user)).where(UserSession.id == session_id))
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Session not found.")

    target.is_revoked = True
    log_security_event(
        db,
        event_type="SESSION_REVOKED",
        severity="WARNING",
        user_id=auth.user.id,
        actor_username=auth.user.username,
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("user-agent", "unknown"),
        resource=f"/api/admin/sessions/{session_id}",
        message=f"Administrator revoked session {session_id} for user '{target.user.username if target.user else target.user_id}'.",
    )
    db.commit()
    return {"status": "revoked", "session_id": session_id}


@router.get("/users")
def list_users(
    request: Request,
    search: str | None = Query(default=None, max_length=100),
    auth: AuthContext = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> dict:
    now = utc_now()
    stmt = select(User).options(joinedload(User.role)).order_by(User.id.asc())
    if search and search.strip():
        q = search.strip()
        if detect_suspicious_input(q):
            log_security_event(
                db,
                event_type="SUSPICIOUS_INPUT",
                severity="HIGH",
                user_id=auth.user.id,
                actor_username=auth.user.username,
                ip_address=get_client_ip(request),
                user_agent=request.headers.get("user-agent", "unknown"),
                resource="/api/admin/users",
                message="Suspicious payload detected in user search query.",
            )
            db.commit()
        pattern = f"%{_escape_like(q)}%"
        stmt = stmt.where(
            or_(
                User.username.ilike(pattern, escape="\\"),
                User.email.ilike(pattern, escape="\\"),
                User.display_name.ilike(pattern, escape="\\"),
            )
        )
    users = db.scalars(stmt).all()

    session_counts_rows = db.execute(
        select(UserSession.user_id, func.count(UserSession.id))
        .where(
            UserSession.is_revoked.is_(False),
            UserSession.expires_at > now,
            UserSession.idle_expires_at > now,
        )
        .group_by(UserSession.user_id)
    ).all()
    session_counts = {uid: int(cnt) for uid, cnt in session_counts_rows}

    result = []
    for u in users:
        locked_until = ensure_utc(u.locked_until)
        is_locked = bool(locked_until and locked_until > now)
        result.append(
            {
                "id": u.id,
                "username": u.username,
                "email": u.email,
                "display_name": u.display_name,
                "role": u.role.name if u.role else "user",
                "is_active": u.is_active,
                "mfa_enabled": u.mfa_enabled,
                "failed_login_attempts": u.failed_login_attempts,
                "is_locked": is_locked,
                "locked_until": locked_until.isoformat() if is_locked and locked_until else None,
                "active_sessions": session_counts.get(u.id, 0),
                "last_login_at": ensure_utc(u.last_login_at).isoformat() if u.last_login_at else None,
                "last_login_ip": u.last_login_ip,
                "created_at": ensure_utc(u.created_at).isoformat(),
                "is_self": u.id == auth.user.id,
            }
        )
    return {"users": result}


@router.post("/users", status_code=status.HTTP_201_CREATED)
def create_user(
    payload: AdminCreateUserRequest,
    request: Request,
    auth: AuthContext = Depends(require_roles_csrf("admin")),
    db: Session = Depends(get_db),
) -> dict:
    normalized_email = payload.email.lower()
    existing = db.scalar(
        select(User).where(
            or_(
                func.lower(User.username) == payload.username,
                func.lower(User.email) == normalized_email,
            )
        )
    )
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A user with that username or email already exists.",
        )

    strength_errors = validate_password_strength(
        payload.password,
        username=payload.username,
        email=normalized_email,
    )
    if strength_errors:
        raise HTTPException(status_code=422, detail=" ".join(strength_errors))

    role = db.scalar(select(Role).where(Role.name == payload.role))
    if not role:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Requested role does not exist.")

    user = User(
        username=payload.username,
        email=normalized_email,
        display_name=payload.display_name,
        password_hash=hash_password(payload.password),
        role_id=role.id,
        is_active=payload.is_active,
    )
    db.add(user)
    db.flush()

    log_security_event(
        db,
        event_type="USER_CREATED",
        severity="INFO",
        user_id=auth.user.id,
        actor_username=auth.user.username,
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("user-agent", "unknown"),
        resource="/api/admin/users",
        message=f"Administrator created user '{user.username}' with role '{role.name}'.",
        metadata={"target_user_id": user.id, "role": role.name},
    )
    db.commit()
    return {
        "status": "created",
        "user": {
            "id": user.id,
            "username": user.username,
            "email": user.email,
            "display_name": user.display_name,
            "role": role.name,
            "is_active": user.is_active,
        },
    }


@router.patch("/users/{user_id}")
def update_user(
    user_id: int,
    payload: AdminUpdateUserRequest,
    request: Request,
    auth: AuthContext = Depends(require_roles_csrf("admin")),
    db: Session = Depends(get_db),
) -> dict:
    target = db.scalar(select(User).options(joinedload(User.role)).where(User.id == user_id))
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")

    ip_address = get_client_ip(request)
    ua = request.headers.get("user-agent", "unknown")

    if target.id == auth.user.id:
        if payload.is_active is False:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Administrators cannot deactivate their own active account.",
            )
        if payload.role is not None and payload.role != "admin":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Administrators cannot demote their own role.",
            )

    # Prevent leaving zero active administrators
    if target.role.name == "admin" and (
        (payload.role is not None and payload.role != "admin") or payload.is_active is False
    ):
        other_active_admins = (
            db.scalar(
                select(func.count(User.id))
                .join(Role, User.role_id == Role.id)
                .where(Role.name == "admin", User.is_active.is_(True), User.id != target.id)
            )
            or 0
        )
        if other_active_admins == 0:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Cannot demote or deactivate the last active administrator.",
            )

    if payload.email is not None:
        normalized_email = payload.email.lower()
        conflict = db.scalar(
            select(User).where(func.lower(User.email) == normalized_email, User.id != target.id)
        )
        if conflict:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email is already in use.")
        target.email = normalized_email

    if payload.display_name is not None:
        target.display_name = payload.display_name

    revoke_target_sessions = False

    if payload.role is not None and payload.role != target.role.name:
        new_role = db.scalar(select(Role).where(Role.name == payload.role))
        if not new_role:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid role specified.")
        old_role_name = target.role.name
        target.role_id = new_role.id
        revoke_target_sessions = True
        log_security_event(
            db,
            event_type="ROLE_CHANGED",
            severity="WARNING",
            user_id=auth.user.id,
            actor_username=auth.user.username,
            ip_address=ip_address,
            user_agent=ua,
            resource=f"/api/admin/users/{user_id}",
            message=f"Administrator changed role of '{target.username}' from '{old_role_name}' to '{new_role.name}'.",
        )

    if payload.is_active is not None and payload.is_active != target.is_active:
        target.is_active = payload.is_active
        if not payload.is_active:
            revoke_target_sessions = True

    if payload.unlock_account:
        target.failed_login_attempts = 0
        target.locked_until = None
        log_security_event(
            db,
            event_type="ACCOUNT_UNLOCKED",
            severity="INFO",
            user_id=auth.user.id,
            actor_username=auth.user.username,
            ip_address=ip_address,
            user_agent=ua,
            resource=f"/api/admin/users/{user_id}",
            message=f"Administrator unlocked account '{target.username}'.",
        )

    if revoke_target_sessions:
        db.execute(
            update(UserSession)
            .where(UserSession.user_id == target.id, UserSession.is_revoked.is_(False))
            .values(is_revoked=True)
        )

    log_security_event(
        db,
        event_type="USER_UPDATED",
        severity="INFO",
        user_id=auth.user.id,
        actor_username=auth.user.username,
        ip_address=ip_address,
        user_agent=ua,
        resource=f"/api/admin/users/{user_id}",
        message=f"Administrator updated user '{target.username}'.",
    )
    db.commit()
    db.refresh(target)
    return {"status": "updated", "user_id": target.id}


@router.delete("/users/{user_id}")
def delete_user(
    user_id: int,
    request: Request,
    auth: AuthContext = Depends(require_roles_csrf("admin")),
    db: Session = Depends(get_db),
) -> dict:
    target = db.scalar(select(User).options(joinedload(User.role)).where(User.id == user_id))
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")

    if target.id == auth.user.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Administrators cannot delete their own active account.",
        )

    if target.role and target.role.name == "admin" and target.is_active:
        other_active_admins = (
            db.scalar(
                select(func.count(User.id))
                .join(Role, User.role_id == Role.id)
                .where(Role.name == "admin", User.is_active.is_(True), User.id != target.id)
            )
            or 0
        )
        if other_active_admins == 0:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Cannot delete the last active administrator.",
            )

    deleted_username = target.username
    deleted_role = target.role.name if target.role else "user"

    # Remove pending MFA challenges & sessions; preserve LoginActivity and SecurityLog audit trail
    db.execute(delete(PendingMfaChallenge).where(PendingMfaChallenge.user_id == target.id))
    db.execute(delete(UserSession).where(UserSession.user_id == target.id))
    db.delete(target)

    log_security_event(
        db,
        event_type="USER_DELETED",
        severity="WARNING",
        user_id=auth.user.id,
        actor_username=auth.user.username,
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("user-agent", "unknown"),
        resource=f"/api/admin/users/{user_id}",
        message=f"Administrator deleted user '{deleted_username}' (role: '{deleted_role}').",
        metadata={"deleted_user_id": user_id, "deleted_username": deleted_username, "role": deleted_role},
    )
    db.commit()
    return {"status": "deleted", "user_id": user_id}


@router.get("/role-requests")
def list_role_requests(
    status_filter: str | None = Query(default="pending", pattern="^(pending|approved|rejected|all)$"),
    _auth: AuthContext = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> dict:
    stmt = (
        select(RoleRequest)
        .options(joinedload(RoleRequest.user))
        .order_by(RoleRequest.created_at.desc())
        .limit(100)
    )
    if status_filter and status_filter != "all":
        stmt = stmt.where(RoleRequest.status == status_filter)

    rows = db.scalars(stmt).all()
    return {
        "requests": [
            {
                "id": r.id,
                "user_id": r.user_id,
                "username": r.user.username if r.user else "deleted",
                "email": r.user.email if r.user else "-",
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


@router.post("/role-requests/{request_id}/approve")
def approve_role_request(
    request_id: int,
    request: Request,
    payload: RoleDecisionRequest | None = None,
    auth: AuthContext = Depends(require_roles_csrf("admin")),
    db: Session = Depends(get_db),
) -> dict:
    req_row = db.scalar(
        select(RoleRequest)
        .options(joinedload(RoleRequest.user).joinedload(User.role))
        .where(RoleRequest.id == request_id)
    )
    if not req_row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Role request not found.")
    if req_row.status != "pending":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Role request is already processed.")

    target_user = req_row.user
    if not target_user or not target_user.is_active:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Target user is inactive or missing.")

    new_role = db.scalar(select(Role).where(Role.name == req_row.requested_role))
    if not new_role:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Requested role does not exist.")

    old_role = target_user.role.name if target_user.role else req_row.current_role
    target_user.role_id = new_role.id
    req_row.status = "approved"
    req_row.reviewed_by = auth.user.id
    req_row.review_note = payload.note if payload else ""
    req_row.reviewed_at = utc_now()

    # Revoke user's old sessions so elevated privileges take effect cleanly on next sign-in
    db.execute(
        update(UserSession)
        .where(UserSession.user_id == target_user.id, UserSession.is_revoked.is_(False))
        .values(is_revoked=True)
    )

    log_security_event(
        db,
        event_type="ROLE_REQUEST_APPROVED",
        severity="WARNING",
        user_id=auth.user.id,
        actor_username=auth.user.username,
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("user-agent", "unknown"),
        resource=f"/api/admin/role-requests/{request_id}/approve",
        message=f"Administrator approved role upgrade for '{target_user.username}' from '{old_role}' to '{new_role.name}'.",
        metadata={"target_user_id": target_user.id, "new_role": new_role.name},
    )
    db.commit()
    return {"status": "approved", "request_id": request_id, "new_role": new_role.name}


@router.post("/role-requests/{request_id}/reject")
def reject_role_request(
    request_id: int,
    request: Request,
    payload: RoleDecisionRequest | None = None,
    auth: AuthContext = Depends(require_roles_csrf("admin")),
    db: Session = Depends(get_db),
) -> dict:
    req_row = db.scalar(
        select(RoleRequest).options(joinedload(RoleRequest.user)).where(RoleRequest.id == request_id)
    )
    if not req_row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Role request not found.")
    if req_row.status != "pending":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Role request is already processed.")

    req_row.status = "rejected"
    req_row.reviewed_by = auth.user.id
    req_row.review_note = payload.note if payload else ""
    req_row.reviewed_at = utc_now()

    target_name = req_row.user.username if req_row.user else str(req_row.user_id)
    log_security_event(
        db,
        event_type="ROLE_REQUEST_REJECTED",
        severity="INFO",
        user_id=auth.user.id,
        actor_username=auth.user.username,
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("user-agent", "unknown"),
        resource=f"/api/admin/role-requests/{request_id}/reject",
        message=f"Administrator rejected role upgrade request ({req_row.requested_role}) for '{target_name}'.",
    )
    db.commit()
    return {"status": "rejected", "request_id": request_id}
