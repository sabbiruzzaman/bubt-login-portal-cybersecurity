"""Authentication, session lifecycle, TOTP MFA, and CSRF endpoints."""

from __future__ import annotations

from datetime import timedelta
import hmac

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import func, or_, select, update
from sqlalchemy.orm import Session, joinedload

from app.config import get_settings
from app.database import ensure_utc, get_db, utc_now
from app.dependencies import (
    MFA_COOKIE_NAME,
    PRE_CSRF_COOKIE_NAME,
    SESSION_COOKIE_NAME,
    AuthContext,
    get_current_auth,
    get_optional_auth,
    verify_pre_auth_csrf,
    verify_session_csrf,
)
from app.middleware import get_client_ip
from app.models import (
    LoginActivity,
    PasswordResetToken,
    PendingMfaChallenge,
    Role,
    RoleRequest,
    User,
    UserSession,
)
from app.monitoring import (
    compute_account_security_status,
    is_unusual_login,
    log_security_event,
)
from app.notifications import detect_and_notify_new_device, dispatch_email
from app.rate_limit import rate_limiter
from app.schemas import (
    ChangePasswordRequest,
    ForgotPasswordRequest,
    LoginRequest,
    MfaConfirmRequest,
    MfaDisableRequest,
    MfaVerifyRequest,
    RegisterRequest,
    ResetPasswordRequest,
)
from app.security import (
    DUMMY_PASSWORD_HASH,
    build_totp_provisioning_uri,
    compute_pre_csrf_token,
    compute_session_csrf_token,
    decrypt_totp_secret,
    detect_suspicious_input,
    encrypt_totp_secret,
    generate_qr_data_uri,
    generate_token,
    generate_totp_secret,
    hash_password,
    hash_token,
    password_needs_rehash,
    sanitize_safe_redirect,
    sanitize_user_agent,
    sign_pre_csrf_cookie,
    validate_password_strength,
    verify_password,
    verify_pre_csrf_cookie,
    verify_totp_code,
)

router = APIRouter(prefix="/api/auth", tags=["auth"])

GENERIC_AUTH_ERROR = "Invalid credentials or authentication failed."


def _cookie_kwargs(max_age: int | None = None) -> dict:
    settings = get_settings()
    kwargs = {
        "httponly": True,
        "secure": settings.cookie_secure,
        "samesite": settings.cookie_samesite,
        "path": "/",
    }
    if max_age is not None:
        kwargs["max_age"] = max_age
    return kwargs


def _delete_cookie_kwargs() -> dict:
    settings = get_settings()
    return {
        "path": "/",
        "httponly": True,
        "secure": settings.cookie_secure,
        "samesite": settings.cookie_samesite,
    }


def _revoke_presented_session(request: Request, db: Session) -> None:
    raw = request.cookies.get(SESSION_COOKIE_NAME)
    if raw:
        sess = db.scalar(select(UserSession).where(UserSession.session_hash == hash_token(raw)))
        if sess and not sess.is_revoked:
            sess.is_revoked = True


def _issue_authenticated_session(
    *,
    db: Session,
    response: Response,
    user: User,
    remember_me: bool,
    mfa_verified: bool,
    ip_address: str,
    user_agent: str,
) -> str:
    settings = get_settings()
    now = utc_now()
    if remember_me:
        expires_at = now + timedelta(days=settings.remember_me_days)
        idle_expires_at = min(expires_at, now + timedelta(minutes=settings.remember_me_idle_minutes))
        cookie_max_age = settings.remember_me_days * 86400
    else:
        expires_at = now + timedelta(minutes=settings.session_ttl_minutes)
        idle_expires_at = min(expires_at, now + timedelta(minutes=settings.session_idle_minutes))
        cookie_max_age = None

    raw_session_token = generate_token(32)
    session_hash = hash_token(raw_session_token)
    csrf_nonce = generate_token(24)

    session_row = UserSession(
        session_hash=session_hash,
        user_id=user.id,
        csrf_nonce=csrf_nonce,
        ip_address=ip_address[:64],
        user_agent=sanitize_user_agent(user_agent),
        remember_me=remember_me,
        mfa_verified=mfa_verified,
        is_revoked=False,
        created_at=now,
        last_seen_at=now,
        expires_at=expires_at,
        idle_expires_at=idle_expires_at,
    )
    db.add(session_row)

    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_session_token,
        **_cookie_kwargs(max_age=cookie_max_age),
    )
    return compute_session_csrf_token(session_hash, csrf_nonce)


def _user_summary(user: User) -> dict:
    role_name = user.role.name if user.role else "user"
    return {
        "id": user.id,
        "username": user.username,
        "email": user.email,
        "display_name": user.display_name,
        "role": role_name,
        "mfa_enabled": user.mfa_enabled,
        "is_active": user.is_active,
    }


def _default_landing(user: User, next_url: str | None) -> str:
    role_name = user.role.name if user.role else "user"
    default_path = "/dashboard" if role_name in {"admin", "analyst"} else "/account"
    candidate = sanitize_safe_redirect(next_url, default=default_path)
    if candidate.startswith("/dashboard") and role_name not in {"admin", "analyst"}:
        return "/account"
    return candidate


@router.get("/csrf")
def get_csrf_token(
    request: Request,
    response: Response,
    auth: AuthContext | None = Depends(get_optional_auth),
) -> dict:
    """Return active session CSRF token or issue a signed pre-authentication CSRF token."""
    if auth is not None:
        return {"csrf_token": auth.csrf_token}

    existing_cookie = request.cookies.get(PRE_CSRF_COOKIE_NAME, "")
    nonce = verify_pre_csrf_cookie(existing_cookie) if existing_cookie else None
    if not nonce:
        nonce = generate_token(24)
        response.set_cookie(
            key=PRE_CSRF_COOKIE_NAME,
            value=sign_pre_csrf_cookie(nonce),
            **_cookie_kwargs(max_age=7200),
        )
    return {"csrf_token": compute_pre_csrf_token(nonce)}


@router.post("/register", status_code=status.HTTP_201_CREATED)
def register_account(
    payload: RegisterRequest,
    request: Request,
    _csrf: None = Depends(verify_pre_auth_csrf),
    db: Session = Depends(get_db),
) -> dict:
    """Public self-registration strictly provisioned with least-privilege 'user' role."""
    ip_address = get_client_ip(request)
    ua = sanitize_user_agent(request.headers.get("user-agent"))

    allowed, retry_after = rate_limiter.check_and_record(
        f"register:{ip_address}",
        5,
        60,
    )
    if not allowed:
        log_security_event(
            db,
            event_type="RATE_LIMIT_EXCEEDED",
            severity="HIGH",
            ip_address=ip_address,
            user_agent=ua,
            resource="/api/auth/register",
            message="Registration rate limit exceeded for IP address.",
            metadata={"retry_after": retry_after},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many registration attempts. Please try again later.",
            headers={"Retry-After": str(retry_after)},
        )

    if detect_suspicious_input(payload.username) or detect_suspicious_input(payload.display_name):
        log_security_event(
            db,
            event_type="SUSPICIOUS_INPUT",
            severity="HIGH",
            ip_address=ip_address,
            user_agent=ua,
            resource="/api/auth/register",
            message="Suspicious payload detected during account registration.",
        )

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
            detail="Username or email is already registered.",
        )

    strength_errors = validate_password_strength(
        payload.password,
        username=payload.username,
        email=normalized_email,
    )
    if strength_errors:
        raise HTTPException(status_code=422, detail=" ".join(strength_errors))

    user_role = db.scalar(select(Role).where(Role.name == "user"))
    if not user_role:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="System role configuration missing.",
        )

    user = User(
        username=payload.username,
        email=normalized_email,
        display_name=payload.display_name,
        password_hash=hash_password(payload.password),
        role_id=user_role.id,
        is_active=True,
    )
    db.add(user)
    db.flush()

    log_security_event(
        db,
        event_type="USER_REGISTERED",
        severity="INFO",
        user_id=user.id,
        actor_username=user.username,
        ip_address=ip_address,
        user_agent=ua,
        resource="/api/auth/register",
        message=f"New account '{user.username}' registered with standard 'user' access.",
    )

    approval_status = "active"
    if payload.requested_role in {"analyst", "admin"}:
        approval_status = "pending"
        db.add(
            RoleRequest(
                user_id=user.id,
                current_role="user",
                requested_role=payload.requested_role,
                reason="Requested during account registration",
                status="pending",
            )
        )
        log_security_event(
            db,
            event_type="ROLE_REQUEST_SUBMITTED",
            severity="INFO",
            user_id=user.id,
            actor_username=user.username,
            ip_address=ip_address,
            user_agent=ua,
            resource="/api/auth/register",
            message=f"New user '{user.username}' requested '{payload.requested_role}' access (pending admin approval).",
        )

    db.commit()
    msg = (
        f"Account created with Standard User access. Your '{payload.requested_role}' request is pending Main Admin approval."
        if approval_status == "pending"
        else "Standard user account created. You can sign in now."
    )
    return {
        "status": "registered",
        "approval_status": approval_status,
        "requested_role": payload.requested_role,
        "message": msg,
        "user": _user_summary(user),
    }


@router.post("/login")
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    _csrf: None = Depends(verify_pre_auth_csrf),
    db: Session = Depends(get_db),
) -> dict:
    settings = get_settings()
    ip_address = get_client_ip(request)
    ua = sanitize_user_agent(request.headers.get("user-agent"))

    # Per-IP rate limit
    allowed, retry_after = rate_limiter.check_and_record(
        f"login:{ip_address}",
        settings.login_rate_limit_max,
        settings.login_rate_limit_window_seconds,
    )
    if not allowed:
        log_security_event(
            db,
            event_type="RATE_LIMIT_EXCEEDED",
            severity="HIGH",
            ip_address=ip_address,
            user_agent=ua,
            resource="/api/auth/login",
            message="Login rate limit exceeded for IP address.",
            metadata={"retry_after": retry_after},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many authentication attempts. Please try again later.",
            headers={"Retry-After": str(retry_after)},
        )

    identifier_raw = payload.identifier.strip()
    identifier_norm = identifier_raw.lower()

    if detect_suspicious_input(identifier_raw):
        log_security_event(
            db,
            event_type="SUSPICIOUS_INPUT",
            severity="HIGH",
            ip_address=ip_address,
            user_agent=ua,
            resource="/api/auth/login",
            message="Suspicious injection or script payload detected in login identifier.",
            metadata={"identifier_sample": identifier_raw[:60]},
        )

    user = db.scalar(
        select(User)
        .options(joinedload(User.role))
        .where(
            or_(
                func.lower(User.username) == identifier_norm,
                func.lower(User.email) == identifier_norm,
            )
        )
    )

    if not user:
        # Constant-time Argon2id work to prevent timing-based user enumeration
        verify_password(DUMMY_PASSWORD_HASH, payload.password)
        db.add(
            LoginActivity(
                user_id=None,
                username_attempted=identifier_raw[:120],
                success=False,
                failure_reason="invalid_credentials",
                ip_address=ip_address,
                user_agent=ua,
            )
        )
        log_security_event(
            db,
            event_type="LOGIN_FAILED",
            severity="WARNING",
            ip_address=ip_address,
            user_agent=ua,
            resource="/api/auth/login",
            message="Failed login attempt for unknown identifier.",
            metadata={"username_attempted": identifier_raw[:60]},
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=GENERIC_AUTH_ERROR)

    now = utc_now()
    locked_until = ensure_utc(user.locked_until)
    if locked_until and locked_until > now:
        verify_password(DUMMY_PASSWORD_HASH, payload.password)
        db.add(
            LoginActivity(
                user_id=user.id,
                username_attempted=user.username,
                success=False,
                failure_reason="account_locked",
                ip_address=ip_address,
                user_agent=ua,
            )
        )
        log_security_event(
            db,
            event_type="LOGIN_FAILED",
            severity="WARNING",
            user_id=user.id,
            actor_username=user.username,
            ip_address=ip_address,
            user_agent=ua,
            resource="/api/auth/login",
            message="Login attempt rejected while account is temporarily locked.",
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=GENERIC_AUTH_ERROR)

    if not user.is_active:
        verify_password(DUMMY_PASSWORD_HASH, payload.password)
        db.add(
            LoginActivity(
                user_id=user.id,
                username_attempted=user.username,
                success=False,
                failure_reason="inactive_account",
                ip_address=ip_address,
                user_agent=ua,
            )
        )
        log_security_event(
            db,
            event_type="LOGIN_FAILED",
            severity="WARNING",
            user_id=user.id,
            actor_username=user.username,
            ip_address=ip_address,
            user_agent=ua,
            resource="/api/auth/login",
            message="Login attempt rejected for deactivated account.",
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=GENERIC_AUTH_ERROR)

    if not verify_password(user.password_hash, payload.password):
        user.failed_login_attempts += 1
        db.add(
            LoginActivity(
                user_id=user.id,
                username_attempted=user.username,
                success=False,
                failure_reason="invalid_credentials",
                ip_address=ip_address,
                user_agent=ua,
            )
        )

        if user.failed_login_attempts >= settings.account_lockout_threshold:
            user.locked_until = now + timedelta(minutes=settings.account_lockout_minutes)
            log_security_event(
                db,
                event_type="ACCOUNT_LOCKED",
                severity="HIGH",
                user_id=user.id,
                actor_username=user.username,
                ip_address=ip_address,
                user_agent=ua,
                resource="/api/auth/login",
                message=(
                    f"Account locked for {settings.account_lockout_minutes} minutes after "
                    f"{user.failed_login_attempts} failed attempts."
                ),
            )
        else:
            log_security_event(
                db,
                event_type="LOGIN_FAILED",
                severity="WARNING",
                user_id=user.id,
                actor_username=user.username,
                ip_address=ip_address,
                user_agent=ua,
                resource="/api/auth/login",
                message="Invalid password supplied during authentication.",
                metadata={"failed_attempts": user.failed_login_attempts},
            )
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=GENERIC_AUTH_ERROR)

    # Password verified; upgrade hash parameters if needed
    if password_needs_rehash(user.password_hash):
        user.password_hash = hash_password(payload.password)

    user.failed_login_attempts = 0
    user.locked_until = None

    # Prevent session fixation by invalidating any prior session cookie
    _revoke_presented_session(request, db)

    if user.mfa_enabled:
        response.delete_cookie(SESSION_COOKIE_NAME, **_delete_cookie_kwargs())
        raw_challenge = generate_token(32)
        challenge = PendingMfaChallenge(
            challenge_hash=hash_token(raw_challenge),
            user_id=user.id,
            remember_me=payload.remember_me,
            ip_address=ip_address,
            user_agent=ua,
            attempts=0,
            consumed=False,
            created_at=now,
            expires_at=now + timedelta(minutes=settings.mfa_challenge_ttl_minutes),
        )
        db.add(challenge)
        log_security_event(
            db,
            event_type="MFA_CHALLENGE_ISSUED",
            severity="INFO",
            user_id=user.id,
            actor_username=user.username,
            ip_address=ip_address,
            user_agent=ua,
            resource="/api/auth/login",
            message="Primary credentials verified; TOTP MFA challenge issued.",
        )
        db.commit()
        response.set_cookie(
            key=MFA_COOKIE_NAME,
            value=raw_challenge,
            **_cookie_kwargs(max_age=settings.mfa_challenge_ttl_minutes * 60),
        )
        return {
            "status": "mfa_required",
            "message": "Enter the 6-digit code from your authenticator app.",
        }

    unusual, unusual_reason = is_unusual_login(db, user, ip_address)
    new_device = detect_and_notify_new_device(db, user=user, ip_address=ip_address, user_agent=ua)
    user.last_login_at = now
    user.last_login_ip = ip_address
    csrf_token = _issue_authenticated_session(
        db=db,
        response=response,
        user=user,
        remember_me=payload.remember_me,
        mfa_verified=False,
        ip_address=ip_address,
        user_agent=ua,
    )
    db.add(
        LoginActivity(
            user_id=user.id,
            username_attempted=user.username,
            success=True,
            failure_reason=None,
            ip_address=ip_address,
            user_agent=ua,
            mfa_used=False,
            is_unusual=unusual,
        )
    )
    if new_device:
        log_security_event(
            db,
            event_type="NEW_DEVICE_LOGIN",
            severity="WARNING",
            user_id=user.id,
            actor_username=user.username,
            ip_address=ip_address,
            user_agent=ua,
            resource="/api/auth/login",
            message=f"New device/IP login notification dispatched to {user.email}.",
        )
    log_security_event(
        db,
        event_type="UNUSUAL_LOGIN" if unusual else "LOGIN_SUCCESS",
        severity="HIGH" if unusual else "INFO",
        user_id=user.id,
        actor_username=user.username,
        ip_address=ip_address,
        user_agent=ua,
        resource="/api/auth/login",
        message=(
            f"Unusual login detected ({unusual_reason})."
            if unusual
            else "User authenticated successfully."
        ),
        metadata={"remember_me": payload.remember_me},
    )
    db.commit()
    response.delete_cookie(PRE_CSRF_COOKIE_NAME, **_delete_cookie_kwargs())

    return {
        "status": "authenticated",
        "redirect_to": _default_landing(user, payload.next_url),
        "csrf_token": csrf_token,
        "user": _user_summary(user),
    }


@router.post("/mfa/verify")
def verify_mfa(
    payload: MfaVerifyRequest,
    request: Request,
    response: Response,
    _csrf: None = Depends(verify_pre_auth_csrf),
    db: Session = Depends(get_db),
) -> dict:
    settings = get_settings()
    ip_address = get_client_ip(request)
    ua = sanitize_user_agent(request.headers.get("user-agent"))

    allowed, retry_after = rate_limiter.check_and_record(
        f"mfa:{ip_address}",
        settings.mfa_rate_limit_max,
        settings.mfa_rate_limit_window_seconds,
    )
    if not allowed:
        log_security_event(
            db,
            event_type="RATE_LIMIT_EXCEEDED",
            severity="HIGH",
            ip_address=ip_address,
            user_agent=ua,
            resource="/api/auth/mfa/verify",
            message="MFA verification rate limit exceeded.",
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many MFA attempts. Please try again later.",
            headers={"Retry-After": str(retry_after)},
        )

    raw_challenge = request.cookies.get(MFA_COOKIE_NAME)
    if not raw_challenge:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="MFA session expired. Sign in again.")

    challenge = db.scalar(
        select(PendingMfaChallenge).where(PendingMfaChallenge.challenge_hash == hash_token(raw_challenge))
    )
    now = utc_now()
    if not challenge or challenge.consumed:
        response.delete_cookie(MFA_COOKIE_NAME, path="/")
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="MFA session expired. Sign in again.")

    expires_at = ensure_utc(challenge.expires_at)
    if not expires_at or now >= expires_at:
        challenge.consumed = True
        db.commit()
        response.delete_cookie(MFA_COOKIE_NAME, path="/")
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="MFA session expired. Sign in again.")

    user = db.scalar(select(User).options(joinedload(User.role)).where(User.id == challenge.user_id))
    if not user or not user.is_active or not user.mfa_enabled or not user.totp_secret_encrypted:
        challenge.consumed = True
        db.commit()
        response.delete_cookie(MFA_COOKIE_NAME, path="/")
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=GENERIC_AUTH_ERROR)

    locked_until = ensure_utc(user.locked_until)
    if locked_until and locked_until > now:
        challenge.consumed = True
        db.commit()
        response.delete_cookie(MFA_COOKIE_NAME, path="/")
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=GENERIC_AUTH_ERROR)

    secret = decrypt_totp_secret(user.totp_secret_encrypted)
    valid, matched_step = verify_totp_code(secret, payload.code, user.last_totp_step)
    if not valid or matched_step is None:
        challenge.attempts += 1
        db.add(
            LoginActivity(
                user_id=user.id,
                username_attempted=user.username,
                success=False,
                failure_reason="mfa_failed",
                ip_address=ip_address,
                user_agent=ua,
                mfa_used=True,
            )
        )
        if challenge.attempts >= 5:
            challenge.consumed = True
            user.locked_until = now + timedelta(minutes=settings.account_lockout_minutes)
            log_security_event(
                db,
                event_type="ACCOUNT_LOCKED",
                severity="HIGH",
                user_id=user.id,
                actor_username=user.username,
                ip_address=ip_address,
                user_agent=ua,
                resource="/api/auth/mfa/verify",
                message="Account temporarily locked after repeated failed MFA verification attempts.",
            )
            db.commit()
            response.delete_cookie(MFA_COOKIE_NAME, path="/")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="MFA challenge invalidated due to repeated failures. Sign in again.",
            )

        log_security_event(
            db,
            event_type="MFA_FAILED",
            severity="WARNING",
            user_id=user.id,
            actor_username=user.username,
            ip_address=ip_address,
            user_agent=ua,
            resource="/api/auth/mfa/verify",
            message="Invalid or replayed TOTP MFA code submitted.",
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid authentication code.")

    # Valid TOTP: consume challenge, prevent replay, regenerate fresh session ID
    challenge.consumed = True
    user.last_totp_step = matched_step
    _revoke_presented_session(request, db)
    response.delete_cookie(MFA_COOKIE_NAME, **_delete_cookie_kwargs())
    response.delete_cookie(PRE_CSRF_COOKIE_NAME, **_delete_cookie_kwargs())

    unusual, unusual_reason = is_unusual_login(db, user, ip_address)
    new_device = detect_and_notify_new_device(db, user=user, ip_address=ip_address, user_agent=ua)
    user.last_login_at = now
    user.last_login_ip = ip_address
    csrf_token = _issue_authenticated_session(
        db=db,
        response=response,
        user=user,
        remember_me=challenge.remember_me,
        mfa_verified=True,
        ip_address=ip_address,
        user_agent=ua,
    )
    db.add(
        LoginActivity(
            user_id=user.id,
            username_attempted=user.username,
            success=True,
            failure_reason=None,
            ip_address=ip_address,
            user_agent=ua,
            mfa_used=True,
            is_unusual=unusual,
        )
    )
    if new_device:
        log_security_event(
            db,
            event_type="NEW_DEVICE_LOGIN",
            severity="WARNING",
            user_id=user.id,
            actor_username=user.username,
            ip_address=ip_address,
            user_agent=ua,
            resource="/api/auth/mfa/verify",
            message=f"New device/IP MFA login notification dispatched to {user.email}.",
        )
    log_security_event(
        db,
        event_type="UNUSUAL_LOGIN" if unusual else "LOGIN_SUCCESS",
        severity="HIGH" if unusual else "INFO",
        user_id=user.id,
        actor_username=user.username,
        ip_address=ip_address,
        user_agent=ua,
        resource="/api/auth/mfa/verify",
        message=(
            f"Unusual MFA login detected ({unusual_reason})."
            if unusual
            else "User completed TOTP MFA authentication successfully."
        ),
        metadata={"remember_me": challenge.remember_me, "mfa_used": True},
    )
    db.commit()

    return {
        "status": "authenticated",
        "redirect_to": _default_landing(user, payload.next_url),
        "csrf_token": csrf_token,
        "user": _user_summary(user),
    }


@router.post("/logout")
def logout(
    request: Request,
    response: Response,
    auth: AuthContext = Depends(verify_session_csrf),
    db: Session = Depends(get_db),
) -> dict:
    auth.session.is_revoked = True
    log_security_event(
        db,
        event_type="LOGOUT",
        severity="INFO",
        user_id=auth.user.id,
        actor_username=auth.user.username,
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("user-agent", "unknown"),
        resource="/api/auth/logout",
        message="User logged out and server-side session revoked.",
    )
    db.commit()
    response.delete_cookie(SESSION_COOKIE_NAME, **_delete_cookie_kwargs())
    response.delete_cookie(MFA_COOKIE_NAME, **_delete_cookie_kwargs())
    return {"status": "logged_out"}


@router.post("/logout-all")
def logout_all(
    request: Request,
    response: Response,
    auth: AuthContext = Depends(verify_session_csrf),
    db: Session = Depends(get_db),
) -> dict:
    db.execute(
        update(UserSession)
        .where(UserSession.user_id == auth.user.id, UserSession.is_revoked.is_(False))
        .values(is_revoked=True)
    )
    log_security_event(
        db,
        event_type="LOGOUT_ALL",
        severity="INFO",
        user_id=auth.user.id,
        actor_username=auth.user.username,
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("user-agent", "unknown"),
        resource="/api/auth/logout-all",
        message="User revoked all active sessions across all devices.",
    )
    db.commit()
    response.delete_cookie(SESSION_COOKIE_NAME, **_delete_cookie_kwargs())
    return {"status": "all_sessions_revoked"}


@router.get("/me")
def get_me(
    auth: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> dict:
    return {
        "user": _user_summary(auth.user),
        "csrf_token": auth.csrf_token,
        "security_status": compute_account_security_status(db, auth.user),
    }


@router.post("/mfa/setup")
def setup_mfa(
    request: Request,
    auth: AuthContext = Depends(verify_session_csrf),
    db: Session = Depends(get_db),
) -> dict:
    if auth.user.mfa_enabled:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="MFA is already enabled on this account.",
        )

    secret = generate_totp_secret()
    auth.user.pending_totp_secret_encrypted = encrypt_totp_secret(secret)
    uri = build_totp_provisioning_uri(secret, auth.user.username)
    qr_data_uri = generate_qr_data_uri(uri)

    log_security_event(
        db,
        event_type="MFA_SETUP_INITIATED",
        severity="INFO",
        user_id=auth.user.id,
        actor_username=auth.user.username,
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("user-agent", "unknown"),
        resource="/api/auth/mfa/setup",
        message="User initiated TOTP MFA enrollment.",
    )
    db.commit()
    return {
        "manual_secret": secret,
        "provisioning_uri": uri,
        "qr_data_uri": qr_data_uri,
    }


@router.post("/mfa/confirm")
def confirm_mfa(
    payload: MfaConfirmRequest,
    request: Request,
    auth: AuthContext = Depends(verify_session_csrf),
    db: Session = Depends(get_db),
) -> dict:
    if not auth.user.pending_totp_secret_encrypted:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No pending MFA setup found. Start enrollment first.",
        )

    secret = decrypt_totp_secret(auth.user.pending_totp_secret_encrypted)
    valid, matched_step = verify_totp_code(secret, payload.code, auth.user.last_totp_step)
    if not valid or matched_step is None:
        log_security_event(
            db,
            event_type="MFA_FAILED",
            severity="WARNING",
            user_id=auth.user.id,
            actor_username=auth.user.username,
            ip_address=get_client_ip(request),
            user_agent=request.headers.get("user-agent", "unknown"),
            resource="/api/auth/mfa/confirm",
            message="MFA enrollment confirmation failed due to invalid TOTP code.",
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid 6-digit verification code.")

    auth.user.totp_secret_encrypted = auth.user.pending_totp_secret_encrypted
    auth.user.pending_totp_secret_encrypted = None
    auth.user.mfa_enabled = True
    auth.user.last_totp_step = matched_step
    auth.session.mfa_verified = True

    log_security_event(
        db,
        event_type="MFA_ENABLED",
        severity="INFO",
        user_id=auth.user.id,
        actor_username=auth.user.username,
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("user-agent", "unknown"),
        resource="/api/auth/mfa/confirm",
        message="TOTP Multi-Factor Authentication enabled on account.",
    )
    db.commit()
    return {"status": "mfa_enabled"}


@router.post("/mfa/disable")
def disable_mfa(
    payload: MfaDisableRequest,
    request: Request,
    auth: AuthContext = Depends(verify_session_csrf),
    db: Session = Depends(get_db),
) -> dict:
    if not auth.user.mfa_enabled or not auth.user.totp_secret_encrypted:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="MFA is not enabled.")

    if not verify_password(auth.user.password_hash, payload.current_password):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Current password is incorrect.")

    secret = decrypt_totp_secret(auth.user.totp_secret_encrypted)
    valid, matched_step = verify_totp_code(secret, payload.code, auth.user.last_totp_step)
    if not valid:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid TOTP code.")

    auth.user.mfa_enabled = False
    auth.user.totp_secret_encrypted = None
    auth.user.pending_totp_secret_encrypted = None
    auth.user.last_totp_step = matched_step

    log_security_event(
        db,
        event_type="MFA_DISABLED",
        severity="WARNING",
        user_id=auth.user.id,
        actor_username=auth.user.username,
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("user-agent", "unknown"),
        resource="/api/auth/mfa/disable",
        message="User disabled TOTP Multi-Factor Authentication.",
    )
    db.commit()
    return {"status": "mfa_disabled"}


@router.post("/password")
def change_password(
    payload: ChangePasswordRequest,
    request: Request,
    auth: AuthContext = Depends(verify_session_csrf),
    db: Session = Depends(get_db),
) -> dict:
    if not verify_password(auth.user.password_hash, payload.current_password):
        log_security_event(
            db,
            event_type="PASSWORD_CHANGE_FAILED",
            severity="WARNING",
            user_id=auth.user.id,
            actor_username=auth.user.username,
            ip_address=get_client_ip(request),
            user_agent=request.headers.get("user-agent", "unknown"),
            resource="/api/auth/password",
            message="Password change rejected due to incorrect current password.",
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Current password is incorrect.")

    if hmac.compare_digest(payload.new_password, payload.current_password) or verify_password(
        auth.user.password_hash, payload.new_password
    ):
        raise HTTPException(
            status_code=422,
            detail="New password must be different from your current password.",
        )

    strength_errors = validate_password_strength(
        payload.new_password,
        username=auth.user.username,
        email=auth.user.email,
    )
    if strength_errors:
        raise HTTPException(status_code=422, detail=" ".join(strength_errors))

    auth.user.password_hash = hash_password(payload.new_password)
    auth.user.password_changed_at = utc_now()

    # Revoke all other sessions on password change
    db.execute(
        update(UserSession)
        .where(
            UserSession.user_id == auth.user.id,
            UserSession.id != auth.session.id,
            UserSession.is_revoked.is_(False),
        )
        .values(is_revoked=True)
    )

    log_security_event(
        db,
        event_type="PASSWORD_CHANGED",
        severity="INFO",
        user_id=auth.user.id,
        actor_username=auth.user.username,
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("user-agent", "unknown"),
        resource="/api/auth/password",
        message="Password updated and other active sessions invalidated.",
    )
    db.commit()
    return {"status": "password_updated"}


@router.post("/forgot-password")
def forgot_password(
    payload: ForgotPasswordRequest,
    request: Request,
    _csrf: None = Depends(verify_pre_auth_csrf),
    db: Session = Depends(get_db),
) -> dict:
    """Issue single-use hashed password recovery token with generic anti-enumeration response."""
    ip_address = get_client_ip(request)
    ua = sanitize_user_agent(request.headers.get("user-agent"))

    allowed, retry_after = rate_limiter.check_and_record(f"forgot:{ip_address}", 5, 60)
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many password recovery requests. Please try again later.",
            headers={"Retry-After": str(retry_after)},
        )

    normalized_email = payload.email.lower()
    user = db.scalar(select(User).where(func.lower(User.email) == normalized_email))
    now = utc_now()

    if user and user.is_active:
        db.execute(
            update(PasswordResetToken)
            .where(PasswordResetToken.user_id == user.id, PasswordResetToken.used.is_(False))
            .values(used=True)
        )
        raw_token = generate_token(32)
        db.add(
            PasswordResetToken(
                token_hash=hash_token(raw_token),
                user_id=user.id,
                ip_address=ip_address,
                used=False,
                created_at=now,
                expires_at=now + timedelta(minutes=15),
            )
        )
        log_security_event(
            db,
            event_type="PASSWORD_RESET_REQUESTED",
            severity="INFO",
            user_id=user.id,
            actor_username=user.username,
            ip_address=ip_address,
            user_agent=ua,
            resource="/api/auth/forgot-password",
            message="Password recovery token generated and dispatched.",
        )
        db.commit()

        base_url = str(request.base_url).rstrip("/")
        reset_link = f"{base_url}/login?reset_token={raw_token}"
        email_body = (
            f"Hello {user.display_name},\n\n"
            f"A password recovery request was received from IP {ip_address}.\n"
            f"Use this single-use token (valid for 15 minutes): {raw_token}\n"
            f"Or open: {reset_link}\n\n"
            "If you did not request this, ignore this message."
        )
        dispatch_email(user.email, "Password Recovery Instructions", email_body)
    else:
        log_security_event(
            db,
            event_type="PASSWORD_RESET_REQUESTED",
            severity="INFO",
            ip_address=ip_address,
            user_agent=ua,
            resource="/api/auth/forgot-password",
            message="Password recovery requested for unrecognized or inactive email.",
        )
        db.commit()

    return {
        "status": "ok",
        "message": "If an active account matches that email, password recovery instructions have been sent.",
    }


@router.post("/reset-password")
def reset_password(
    payload: ResetPasswordRequest,
    request: Request,
    _csrf: None = Depends(verify_pre_auth_csrf),
    db: Session = Depends(get_db),
) -> dict:
    """Verify single-use recovery token, enforce password policy, and revoke active sessions."""
    ip_address = get_client_ip(request)
    ua = sanitize_user_agent(request.headers.get("user-agent"))

    allowed, retry_after = rate_limiter.check_and_record(f"reset:{ip_address}", 8, 60)
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many reset attempts. Please try again later.",
            headers={"Retry-After": str(retry_after)},
        )

    token_row = db.scalar(
        select(PasswordResetToken).where(PasswordResetToken.token_hash == hash_token(payload.token))
    )
    now = utc_now()
    if not token_row or token_row.used:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or expired recovery token.")

    expires_at = ensure_utc(token_row.expires_at)
    if not expires_at or now >= expires_at:
        token_row.used = True
        db.commit()
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or expired recovery token.")

    user = db.scalar(select(User).where(User.id == token_row.user_id))
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or expired recovery token.")

    if verify_password(user.password_hash, payload.new_password):
        raise HTTPException(
            status_code=422,
            detail="New password must be different from your current password.",
        )

    strength_errors = validate_password_strength(
        payload.new_password,
        username=user.username,
        email=user.email,
    )
    if strength_errors:
        raise HTTPException(status_code=422, detail=" ".join(strength_errors))

    token_row.used = True
    user.password_hash = hash_password(payload.new_password)
    user.password_changed_at = now
    user.failed_login_attempts = 0
    user.locked_until = None

    db.execute(
        update(UserSession)
        .where(UserSession.user_id == user.id, UserSession.is_revoked.is_(False))
        .values(is_revoked=True)
    )
    log_security_event(
        db,
        event_type="PASSWORD_RESET_COMPLETED",
        severity="WARNING",
        user_id=user.id,
        actor_username=user.username,
        ip_address=ip_address,
        user_agent=ua,
        resource="/api/auth/reset-password",
        message="Password recovered using single-use token; all prior sessions revoked.",
    )
    db.commit()
    return {"status": "password_reset", "message": "Password has been reset. You may now sign in."}
