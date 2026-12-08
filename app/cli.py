"""Administrative CLI for secure bootstrapping without hardcoded credentials."""

from __future__ import annotations

import argparse
import getpass
import ipaddress
import os
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from sqlalchemy import func, or_, select

from app.config import BASE_DIR
from app.database import SessionLocal, init_db
from app.models import Role, User
from app.security import hash_password, validate_password_strength


def cmd_generate_env(force: bool = False) -> None:
    env_path = BASE_DIR / ".env"
    example_path = BASE_DIR / ".env.example"
    if env_path.exists() and not force:
        print(f"[!] {env_path} already exists. Use --force to overwrite.")
        return

    template = example_path.read_text(encoding="utf-8")
    secret_key = secrets.token_urlsafe(48)
    totp_key = Fernet.generate_key().decode("ascii")

    content = template.replace(
        "REPLACE_WITH_AT_LEAST_32_CHARS_CRYPTO_RANDOM_SECRET", secret_key
    ).replace("REPLACE_WITH_VALID_FERNET_KEY", totp_key)

    env_path.write_text(content, encoding="utf-8")
    print(f"[+] Generated secure .env at {env_path}")


def cmd_init_db() -> None:
    init_db()
    print("[+] Database schema initialized and default roles seeded (admin, analyst, user).")


def cmd_create_user(role_name: str) -> None:
    init_db()

    env_prefix = "INITIAL_ADMIN_" if role_name == "admin" else "INITIAL_USER_"
    username = os.getenv(f"{env_prefix}USERNAME", "").strip()
    email = os.getenv(f"{env_prefix}EMAIL", "").strip()
    display_name = os.getenv(f"{env_prefix}DISPLAY_NAME", "").strip()
    password = os.getenv(f"{env_prefix}PASSWORD", "")

    if not username:
        username = input(f"Enter {role_name} username (3-50 chars): ").strip()
    if not email:
        email = input(f"Enter {role_name} email: ").strip()
    if not display_name:
        display_name = input("Enter display name: ").strip() or username
    if not password:
        password = getpass.getpass("Enter strong password (>=12 chars, upper/lower/digit/symbol): ")
        confirm = getpass.getpass("Confirm password: ")
        if password != confirm:
            raise SystemExit("Error: Passwords do not match.")

    username_norm = username.lower()
    email_norm = email.lower()
    errors = validate_password_strength(password, username=username_norm, email=email_norm)
    if errors:
        raise SystemExit("Password policy violation:\n- " + "\n- ".join(errors))

    with SessionLocal() as db:
        role = db.scalar(select(Role).where(Role.name == role_name))
        if not role:
            raise SystemExit(f"Role '{role_name}' not found.")

        existing = db.scalar(
            select(User).where(
                or_(func.lower(User.username) == username_norm, func.lower(User.email) == email_norm)
            )
        )
        if existing:
            raise SystemExit("Error: A user with that username or email already exists.")

        user = User(
            username=username_norm,
            email=email_norm,
            display_name=display_name,
            password_hash=hash_password(password),
            role_id=role.id,
            is_active=True,
        )
        db.add(user)
        db.commit()
        print(f"[+] Created {role_name} user '{user.username}' (id={user.id}).")


def cmd_generate_cert() -> None:
    """Generate a self-signed TLS certificate for local HTTPS testing."""
    certs_dir = BASE_DIR / "certs"
    certs_dir.mkdir(exist_ok=True)
    key_path = certs_dir / "localhost.key"
    cert_path = certs_dir / "localhost.crt"

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "AegisSOC Local Dev"),
            x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
        ]
    )
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )

    key_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    print(f"[+] Generated local TLS cert: {cert_path} and key: {key_path}")


def main() -> None:
    parser = argparse.ArgumentParser(description="AegisSOC Administration CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    gen_env = sub.add_parser("generate-env", help="Generate .env with random cryptographic secrets")
    gen_env.add_argument("--force", action="store_true", help="Overwrite existing .env")

    sub.add_parser("init-db", help="Initialize database tables and default roles")

    create_admin = sub.add_parser("create-admin", help="Create an administrator account")
    create_admin.add_argument("--role", choices=["admin", "analyst", "user"], default="admin")

    sub.add_parser("generate-cert", help="Generate self-signed localhost TLS cert for HTTPS testing")

    args = parser.parse_args()
    if args.command == "generate-env":
        cmd_generate_env(force=args.force)
    elif args.command == "init-db":
        cmd_init_db()
    elif args.command == "create-admin":
        cmd_create_user(args.role)
    elif args.command == "generate-cert":
        cmd_generate_cert()


if __name__ == "__main__":
    main()
