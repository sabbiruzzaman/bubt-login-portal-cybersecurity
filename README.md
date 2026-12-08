# AegisSOC — Hardened Cybersecurity Web Application

AegisSOC is a full-stack cybersecurity authentication portal, Role-Based Access Control (RBAC) system, and Security Operations Center (SOC) Admin Dashboard built with **FastAPI**, **SQLAlchemy 2.0**, **Argon2id**, **PyOTP (TOTP MFA)**, and a strict-CSP vanilla HTML/CSS/JavaScript frontend.

---

## Key Features

- **Hardened Login Page (`/login`)**
  - Dark cybersecurity UI, responsive across mobile, tablet, and desktop.
  - Email/Username & Password authentication with Show/Hide password toggle.
  - Secure **Remember Me** (extends server-side session lifetime with rotating `HttpOnly`, `SameSite=Strict`, `Secure` cookie; zero tokens in `localStorage`).
  - Two-step **TOTP Multi-Factor Authentication** with local SVG QR code enrollment and replay protection.
  - Loading animation, client-side validation hints, and generic anti-enumeration server error responses.
- **SOC Admin Dashboard (`/dashboard`)**
  - Accessible only to `admin` and `analyst` roles (enforced server-side).
  - Real-time KPIs: Total Users, Active Sessions, Failed Logins (24h/Total), Successful Logins (24h/Total), Security Alerts.
  - **Security Monitoring**: Suspicious IP risk scoring, Account Lockout events, Unusual Login detection, filterable Security Event Logs (`INFO`, `WARNING`, `HIGH`, `CRITICAL`), and Login Attempt History.
  - **Active Sessions**: Inspect active sessions across users and revoke sessions immediately (`admin`).
  - **User Management (`admin`)**: Create users with strong password enforcement, assign/change roles (`user`, `analyst`, `admin`), unlock locked accounts, activate/deactivate accounts, and self-lockout/last-admin guards.
- **User Account Security Portal (`/account`)**
  - Least-privilege portal for standard users: own security posture score, profile editing, TOTP MFA setup/disable, password rotation, own active session revocation, and personal login history.

---

## Project Structure

```text
├── app/
│   ├── cli.py              # CLI for env generation, DB init, admin creation, TLS cert generation
│   ├── config.py           # Environment-driven configuration (fail-closed in production)
│   ├── database.py         # SQLAlchemy engine, WAL/FK pragmas, role seeding
│   ├── dependencies.py     # Session validation, CSRF guards, RBAC dependencies
│   ├── main.py             # FastAPI app, security middleware, sanitized error handlers
│   ├── middleware.py       # Security headers (CSP, XFO, HSTS), Origin check, payload limit
│   ├── models.py           # roles, users, user_sessions, pending_mfa_challenges, login_activity, security_logs
│   ├── monitoring.py       # Redacted audit logging, anomaly detection, suspicious IP scoring
│   ├── rate_limit.py       # Thread-safe sliding-window rate limiter
│   ├── schemas.py          # Strict Pydantic v2 schemas (extra="forbid")
│   ├── security.py         # Argon2id, password policy, Fernet TOTP encryption, PyOTP, CSRF, redirect guard
│   ├── routers/            # auth.py, admin.py, account.py, pages.py
│   ├── static/             # styles.css, common.js, login.js, dashboard.js, account.js
│   └── templates/          # base.html, login.html, dashboard.html, account.html, forbidden.html
├── tests/
│   ├── conftest.py
│   └── test_security_and_functional.py
├── .env.example
├── pyproject.toml
├── requirements.txt
├── run.py
├── SECURITY.md
└── SECURITY_TEST_REPORT.md
```

---

## Installation & Local Setup (Windows PowerShell)

### 1. Create Virtual Environment & Install Dependencies
```powershell
python -m venv .venv
.venv\Scripts\pip.exe install -r requirements.txt
```

### 2. Generate Cryptographic `.env` Configuration
```powershell
.venv\Scripts\python.exe -m app.cli generate-env
```
This creates `.env` from `.env.example` with a cryptographically random `APP_SECRET_KEY` (48 bytes) and `TOTP_ENCRYPTION_KEY` (Fernet 256-bit key). Never commit `.env` to version control.

### 3. Initialize Database & Create Initial Admin Account
```powershell
.venv\Scripts\python.exe -m app.cli init-db
.venv\Scripts\python.exe -m app.cli create-admin
```
Follow the interactive prompts to set the initial administrator's username, email, display name, and strong password (minimum 12 characters with uppercase, lowercase, digit, and symbol).

*(Optional)* Create a standard `user` or `analyst` account for RBAC / IDOR testing:
```powershell
.venv\Scripts\python.exe -m app.cli create-admin --role analyst
.venv\Scripts\python.exe -m app.cli create-admin --role user
```

### 4. Run the Application

**Option A: Local HTTP Development**
```powershell
.venv\Scripts\python.exe run.py
```
Open `http://127.0.0.1:8000/login`.

**Option B: Local HTTPS (Recommended for Pentesting `Secure` Cookies & HSTS)**
```powershell
.venv\Scripts\python.exe -m app.cli generate-cert
```
Update `.env`:
```env
PORT=8443
COOKIE_SECURE=true
HTTPS_REDIRECT=true
```
Then run:
```powershell
.venv\Scripts\python.exe run.py
```
Open `https://127.0.0.1:8443/login`.

---

## Production Deployment Checklist

1. Set `APP_ENV=production`, `DEBUG=false`, `COOKIE_SECURE=true`, `HTTPS_REDIRECT=true`, and `ENABLE_API_DOCS=false` in `.env`.
2. Switch `DATABASE_URL` to a dedicated PostgreSQL instance with least-privilege database user permissions (e.g., `postgresql+psycopg://app_user:...@db.internal:5432/aegissoc`) and TLS (`sslmode=require`).
3. Configure `ALLOWED_HOSTS` and `ALLOWED_ORIGINS` strictly to your production domain(s).
4. Place the application behind a TLS-terminating reverse proxy (Nginx / Caddy / Cloud Load Balancer) with an HSTS-enabled valid certificate.
5. Run with multiple workers or Gunicorn/Uvicorn behind the proxy and restrict filesystem permissions on `.env` (`chmod 600 .env`).

---

## Running Automated Security & Functional Tests

```powershell
.venv\Scripts\pytest.exe -v
```
