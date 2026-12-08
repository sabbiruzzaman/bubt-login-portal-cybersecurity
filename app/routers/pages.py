"""Server-rendered HTML routes with RBAC enforcement and Open Redirect protection."""

from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Depends, Request, Response, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.dependencies import PRE_CSRF_COOKIE_NAME, AuthContext, get_optional_auth
from app.middleware import get_client_ip
from app.monitoring import log_security_event
from app.security import (
    compute_pre_csrf_token,
    generate_token,
    sanitize_safe_redirect,
    sign_pre_csrf_cookie,
    verify_pre_csrf_cookie,
)

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

router = APIRouter(tags=["pages"])


@router.get("/", response_class=HTMLResponse)
def root_redirect(auth: AuthContext | None = Depends(get_optional_auth)) -> Response:
    if auth is None:
        return RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)
    role_name = auth.user.role.name if auth.user.role else "user"
    target = "/dashboard" if role_name in {"admin", "analyst"} else "/account"
    return RedirectResponse(url=target, status_code=status.HTTP_302_FOUND)


@router.get("/login", response_class=HTMLResponse)
def login_page(
    request: Request,
    next: str | None = None,
    auth: AuthContext | None = Depends(get_optional_auth),
) -> Response:
    if auth is not None:
        role_name = auth.user.role.name if auth.user.role else "user"
        default = "/dashboard" if role_name in {"admin", "analyst"} else "/account"
        return RedirectResponse(url=sanitize_safe_redirect(next, default=default), status_code=status.HTTP_302_FOUND)

    settings = get_settings()
    existing_cookie = request.cookies.get(PRE_CSRF_COOKIE_NAME, "")
    nonce = verify_pre_csrf_cookie(existing_cookie) if existing_cookie else None
    need_set_cookie = False
    if not nonce:
        nonce = generate_token(24)
        need_set_cookie = True

    csrf_token = compute_pre_csrf_token(nonce)
    safe_next = sanitize_safe_redirect(next, default="/dashboard")

    resp = templates.TemplateResponse(
        request=request,
        name="login.html",
        context={
            "app_name": settings.app_name,
            "csrf_token": csrf_token,
            "next_url": safe_next,
        },
    )
    if need_set_cookie:
        resp.set_cookie(
            key=PRE_CSRF_COOKIE_NAME,
            value=sign_pre_csrf_cookie(nonce),
            httponly=True,
            secure=settings.cookie_secure,
            samesite=settings.cookie_samesite,
            path="/",
            max_age=7200,
        )
    return resp


@router.get("/dashboard", response_class=HTMLResponse)
def dashboard_page(
    request: Request,
    auth: AuthContext | None = Depends(get_optional_auth),
    db: Session = Depends(get_db),
) -> Response:
    if auth is None:
        return RedirectResponse(url="/login?next=/dashboard", status_code=status.HTTP_302_FOUND)

    role_name = auth.user.role.name if auth.user.role else "user"
    if role_name not in {"admin", "analyst"}:
        log_security_event(
            db,
            event_type="UNAUTHORIZED_ACCESS",
            severity="HIGH",
            user_id=auth.user.id,
            actor_username=auth.user.username,
            ip_address=get_client_ip(request),
            user_agent=request.headers.get("user-agent", "unknown"),
            resource="/dashboard",
            message=f"Non-privileged role '{role_name}' attempted to load Admin Dashboard HTML.",
        )
        db.commit()
        return templates.TemplateResponse(
            request=request,
            name="forbidden.html",
            context={
                "app_name": get_settings().app_name,
                "username": auth.user.username,
                "role": role_name,
            },
            status_code=status.HTTP_403_FORBIDDEN,
        )

    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={
            "app_name": get_settings().app_name,
            "csrf_token": auth.csrf_token,
            "user": auth.user,
            "role": role_name,
        },
    )


@router.get("/account", response_class=HTMLResponse)
def account_page(
    request: Request,
    auth: AuthContext | None = Depends(get_optional_auth),
) -> Response:
    if auth is None:
        return RedirectResponse(url="/login?next=/account", status_code=status.HTTP_302_FOUND)

    role_name = auth.user.role.name if auth.user.role else "user"
    return templates.TemplateResponse(
        request=request,
        name="account.html",
        context={
            "app_name": get_settings().app_name,
            "csrf_token": auth.csrf_token,
            "user": auth.user,
            "role": role_name,
        },
    )
