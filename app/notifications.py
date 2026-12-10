"""Email & New-Device Login notification dispatcher (SMTP when configured, safe local outbox otherwise)."""

from __future__ import annotations

import logging
import os
import smtplib
from email.message import EmailMessage

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import BASE_DIR
from app.database import utc_now
from app.models import LoginActivity, SecurityNotification, User
from app.security import sanitize_user_agent

logger = logging.getLogger("aegissoc.notifications")


def dispatch_email(to_email: str, subject: str, body: str) -> str:
    """Send email via configured SMTP server or write safely to local host outbox log."""
    smtp_host = os.getenv("SMTP_HOST", "").strip()
    smtp_port = int(os.getenv("SMTP_PORT", "587"))
    smtp_user = os.getenv("SMTP_USER", "").strip()
    smtp_password = os.getenv("SMTP_PASSWORD", "")
    smtp_from = os.getenv("SMTP_FROM", "").strip() or smtp_user or "security@aegissoc.local"
    use_tls = os.getenv("SMTP_USE_TLS", "true").strip().lower() in {"1", "true", "yes"}

    if smtp_host:
        try:
            msg = EmailMessage()
            msg["From"] = smtp_from
            msg["To"] = to_email
            msg["Subject"] = subject
            msg.set_content(body)

            with smtplib.SMTP(smtp_host, smtp_port, timeout=10) as server:
                if use_tls:
                    server.starttls()
                if smtp_user and smtp_password:
                    server.login(smtp_user, smtp_password)
                server.send_message(msg)
            return "smtp"
        except Exception as exc:
            logger.warning("SMTP dispatch failed (%s); falling back to local outbox.", type(exc).__name__)

    outbox_dir = BASE_DIR / "logs"
    outbox_dir.mkdir(exist_ok=True)
    outbox_file = outbox_dir / "email_outbox.log"
    timestamp = utc_now().isoformat()
    with outbox_file.open("a", encoding="utf-8") as fh:
        fh.write(f"=== [{timestamp}] TO: {to_email} | SUBJECT: {subject} ===\n{body}\n\n")
    return "local_outbox"


def detect_and_notify_new_device(
    db: Session,
    *,
    user: User,
    ip_address: str,
    user_agent: str,
) -> bool:
    """Detect if a successful login comes from a new IP/User-Agent and record/send notification."""
    clean_ua = sanitize_user_agent(user_agent)
    prior_same_device = db.scalar(
        select(LoginActivity.id).where(
            LoginActivity.user_id == user.id,
            LoginActivity.success.is_(True),
            LoginActivity.ip_address == ip_address,
            LoginActivity.user_agent == clean_ua,
        ).limit(1)
    )
    if prior_same_device is not None:
        return False

    # First login or new device/IP combination
    has_any_prior = db.scalar(
        select(LoginActivity.id).where(
            LoginActivity.user_id == user.id,
            LoginActivity.success.is_(True),
        ).limit(1)
    )
    if has_any_prior is None:
        return False

    subject = "Security Alert: New Device Sign-In Detected"
    message = (
        f"A new sign-in to your account (@{user.username}) was detected from IP {ip_address} "
        f"using device '{clean_ua[:120]}'. If this was not you, revoke your sessions and change your password."
    )
    via = dispatch_email(user.email, subject, message)
    db.add(
        SecurityNotification(
            user_id=user.id,
            channel="email",
            recipient=user.email,
            subject=subject,
            message=message[:500],
            ip_address=ip_address[:64],
            device_info=clean_ua[:255],
            dispatched_via=via,
        )
    )
    return True
