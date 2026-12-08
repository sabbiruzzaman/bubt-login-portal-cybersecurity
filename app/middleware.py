"""HTTP security headers, Origin validation, payload size guard, and error masking."""

from __future__ import annotations

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from app.config import get_settings
from app.database import SessionLocal
from app.monitoring import log_security_event
from app.security import sanitize_user_agent

MAX_BODY_BYTES = 1_048_576  # 1 MiB
UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def get_client_ip(request: Request) -> str:
    """Use direct peer socket address; do not trust spoofable X-Forwarded-For headers."""
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


class SecurityHeadersAndOriginMiddleware(BaseHTTPMiddleware):
    """Apply strict security headers, body size bounds, and Origin checks."""

    async def dispatch(self, request: Request, call_next) -> Response:
        settings = get_settings()
        ip_address = get_client_ip(request)
        ua = sanitize_user_agent(request.headers.get("user-agent"))

        # Guard against oversized payloads
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                if int(content_length) > MAX_BODY_BYTES:
                    return JSONResponse(
                        status_code=413,
                        content={"detail": "Request payload exceeds maximum allowed size."},
                    )
            except ValueError:
                return JSONResponse(status_code=400, content={"detail": "Invalid Content-Length header."})

        # Enforce Origin / Referer on unsafe requests when present
        if request.method in UNSAFE_METHODS:
            origin = request.headers.get("origin")
            if origin is not None:
                origin_clean = origin.strip().rstrip("/")
                host_header = request.headers.get("host", "")
                same_origin = f"{request.url.scheme}://{host_header}"
                if origin_clean == "null" or (
                    origin_clean not in settings.allowed_origins and origin_clean != same_origin
                ):
                    with SessionLocal() as db:
                        log_security_event(
                            db,
                            event_type="CSRF_FAILURE",
                            severity="HIGH",
                            ip_address=ip_address,
                            user_agent=ua,
                            resource=request.url.path,
                            message="Blocked state-changing request due to untrusted Origin header.",
                            metadata={"origin": origin_clean[:100]},
                        )
                        db.commit()
                    return JSONResponse(
                        status_code=403,
                        content={"detail": "Request origin is not permitted."},
                    )

        response: Response = await call_next(request)

        # Build strict Content Security Policy (zero inline scripts, zero external CDNs)
        csp_directives = [
            "default-src 'self'",
            "script-src 'self'",
            "style-src 'self'",
            "img-src 'self' data:",
            "font-src 'self'",
            "connect-src 'self'",
            "object-src 'none'",
            "frame-ancestors 'none'",
            "base-uri 'self'",
            "form-action 'self'",
        ]
        if settings.https_redirect or settings.is_production:
            csp_directives.append("upgrade-insecure-requests")

        response.headers["Content-Security-Policy"] = "; ".join(csp_directives)
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = (
            "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()"
        )
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["X-Permitted-Cross-Domain-Policies"] = "none"

        if request.url.scheme == "https" or settings.is_production:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"

        # Prevent caching of sensitive views and API responses
        if not request.url.path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
            response.headers["Pragma"] = "no-cache"

        # Minimize server fingerprinting
        response.headers["Server"] = "AegisSOC"
        return response
