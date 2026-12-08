"""Security event logging, sensitive-data redaction, and SOC alert analytics."""

from __future__ import annotations

import json
import re
from datetime import timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database import ensure_utc, utc_now
from app.models import LoginActivity, SecurityLog, User, UserSession
from app.security import sanitize_user_agent

_SENSITIVE_KEY_PATTERN = re.compile(
    r"(?i)(password|passwd|pwd|secret|token|cookie|authorization|totp|csrf|session_id|api_key)"
)


def _redact_dict(data: dict[str, Any] | None) -> dict[str, Any]:
    if not data:
        return {}
    redacted: dict[str, Any] = {}
    for k, v in data.items():
        if _SENSITIVE_KEY_PATTERN.search(str(k)):
            redacted[str(k)] = "[REDACTED]"
        elif isinstance(v, dict):
            redacted[str(k)] = _redact_dict(v)
        elif isinstance(v, str):
            redacted[str(k)] = re.sub(r"[\r\n\x00-\x1f\x7f]", " ", v)[:200]
        else:
            redacted[str(k)] = v
    return redacted


def log_security_event(
    db: Session,
    *,
    event_type: str,
    severity: str,
    ip_address: str,
    user_agent: str,
    resource: str,
    message: str,
    user_id: int | None = None,
    actor_username: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> SecurityLog:
    """Persist an append-only security log with automatic secret redaction."""
    safe_severity = severity.upper()
    if safe_severity not in {"INFO", "WARNING", "HIGH", "CRITICAL"}:
        safe_severity = "INFO"

    entry = SecurityLog(
        event_type=event_type[:64],
        severity=safe_severity,
        user_id=user_id,
        actor_username=actor_username[:80] if actor_username else None,
        ip_address=ip_address[:64],
        user_agent=sanitize_user_agent(user_agent),
        resource=resource[:120],
        message=re.sub(r"[\r\n\x00-\x1f\x7f]", " ", message)[:500],
        metadata_json=json.dumps(_redact_dict(metadata)),
    )
    db.add(entry)
    return entry


def is_unusual_login(
    db: Session,
    user: User,
    ip_address: str,
) -> tuple[bool, str | None]:
    """Detect unusual login patterns such as a new IP or recent failures before success."""
    reasons: list[str] = []

    if user.last_login_ip and user.last_login_ip != ip_address:
        reasons.append(f"new_ip_from_{user.last_login_ip}")

    cutoff = utc_now() - timedelta(minutes=30)
    recent_failures = db.scalar(
        select(func.count(LoginActivity.id)).where(
            LoginActivity.user_id == user.id,
            LoginActivity.success.is_(False),
            LoginActivity.created_at >= cutoff,
        )
    ) or 0
    if recent_failures >= 2:
        reasons.append(f"preceded_by_{recent_failures}_failures")

    if reasons:
        return True, ",".join(reasons)
    return False, None


def get_suspicious_ips(db: Session, hours: int = 24) -> list[dict[str, Any]]:
    """Aggregate IP addresses exhibiting suspicious or brute-force activity."""
    cutoff = utc_now() - timedelta(hours=hours)

    failed_rows = db.execute(
        select(
            LoginActivity.ip_address,
            func.count(LoginActivity.id).label("failed_count"),
            func.max(LoginActivity.created_at).label("last_seen"),
        )
        .where(LoginActivity.success.is_(False), LoginActivity.created_at >= cutoff)
        .group_by(LoginActivity.ip_address)
    ).all()

    alert_rows = db.execute(
        select(
            SecurityLog.ip_address,
            func.count(SecurityLog.id).label("alert_count"),
            func.max(SecurityLog.created_at).label("last_alert"),
        )
        .where(
            SecurityLog.severity.in_(["WARNING", "HIGH", "CRITICAL"]),
            SecurityLog.created_at >= cutoff,
        )
        .group_by(SecurityLog.ip_address)
    ).all()

    combined: dict[str, dict[str, Any]] = {}
    for row in failed_rows:
        combined[row.ip_address] = {
            "ip_address": row.ip_address,
            "failed_attempts": int(row.failed_count),
            "security_alerts": 0,
            "last_seen": ensure_utc(row.last_seen).isoformat() if row.last_seen else None,
        }

    for row in alert_rows:
        entry = combined.setdefault(
            row.ip_address,
            {
                "ip_address": row.ip_address,
                "failed_attempts": 0,
                "security_alerts": 0,
                "last_seen": None,
            },
        )
        entry["security_alerts"] = int(row.alert_count)
        last_alert = ensure_utc(row.last_alert).isoformat() if row.last_alert else None
        if last_alert and (entry["last_seen"] is None or last_alert > entry["last_seen"]):
            entry["last_seen"] = last_alert

    suspicious = []
    for item in combined.values():
        risk_score = item["failed_attempts"] * 15 + item["security_alerts"] * 25
        if item["failed_attempts"] >= 3 or item["security_alerts"] >= 2:
            item["risk_level"] = "CRITICAL" if risk_score >= 100 else "HIGH" if risk_score >= 50 else "MEDIUM"
            item["risk_score"] = min(100, risk_score)
            suspicious.append(item)

    suspicious.sort(key=lambda x: (x["risk_score"], x["failed_attempts"]), reverse=True)
    return suspicious[:25]


def compute_account_security_status(db: Session, user: User) -> dict[str, Any]:
    """Compute real-time account security posture from verified controls."""
    now = utc_now()
    active_sessions = db.scalar(
        select(func.count(UserSession.id)).where(
            UserSession.user_id == user.id,
            UserSession.is_revoked.is_(False),
            UserSession.expires_at > now,
            UserSession.idle_expires_at > now,
        )
    ) or 0

    recent_cutoff = now - timedelta(hours=24)
    recent_failed = db.scalar(
        select(func.count(LoginActivity.id)).where(
            LoginActivity.user_id == user.id,
            LoginActivity.success.is_(False),
            LoginActivity.created_at >= recent_cutoff,
        )
    ) or 0

    locked_until = ensure_utc(user.locked_until)
    is_locked = bool(locked_until and locked_until > now)

    score = 50
    recommendations: list[str] = []
    if user.mfa_enabled:
        score += 35
    else:
        recommendations.append("Enable TOTP Multi-Factor Authentication to protect your account.")

    if user.is_active and not is_locked:
        score += 10
    if recent_failed == 0:
        score += 5
    else:
        recommendations.append(f"{recent_failed} failed login attempt(s) recorded in the last 24 hours.")

    if active_sessions > 3:
        recommendations.append("Multiple active sessions detected; review and revoke unused sessions.")

    return {
        "security_score": min(100, score),
        "mfa_enabled": user.mfa_enabled,
        "is_active": user.is_active,
        "is_locked": is_locked,
        "locked_until": locked_until.isoformat() if is_locked and locked_until else None,
        "active_sessions": int(active_sessions),
        "recent_failed_attempts_24h": int(recent_failed),
        "password_changed_at": ensure_utc(user.password_changed_at).isoformat()
        if user.password_changed_at
        else None,
        "last_login_at": ensure_utc(user.last_login_at).isoformat() if user.last_login_at else None,
        "last_login_ip": user.last_login_ip,
        "recommendations": recommendations,
    }
