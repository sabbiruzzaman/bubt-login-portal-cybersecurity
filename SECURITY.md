# Security Architecture & Controls (`SECURITY.md`)

This document details the security controls implemented in **AegisSOC**, how common attack classes are mitigated, database security design, and remaining security limitations.

> **Disclaimer:** No software system can honestly be claimed to be 100% unhackable. Security depends on defense-in-depth, proper operational deployment, host/network hardening, and ongoing dependency maintenance. See Section 5 for known limitations and residual risks.

---

## 1. Authentication & Session Security

| Control | Implementation | Location |
|---|---|---|
| **Password Hashing** | **Argon2id** (`time_cost=3`, `memory_cost=65536` / 64 MiB, `parallelism=2`, `salt_len=16`) via `argon2-cffi`. Automatic rehash on login if parameters upgrade. | `app/security.py` |
| **Password Policy** | Minimum 12 chars (max 128), requires uppercase, lowercase, digit, special char, rejects common passwords, rejects username/email substrings. | `app/security.py` |
| **Zero Plaintext Storage** | Passwords are never stored or logged in plaintext. TOTP secrets are encrypted at rest with **Fernet** (AES-128-CBC + HMAC-SHA256) using `TOTP_ENCRYPTION_KEY`. | `app/security.py`, `app/models.py` |
| **No `localStorage` Tokens** | Session IDs are stored exclusively in `HttpOnly`, `SameSite=Strict`, `Secure` (in HTTPS/prod) cookies. CSRF tokens live only in DOM `<meta>` / memory. | `app/routers/auth.py`, `app/static/js/common.js` |
| **Session Hashing** | Raw 256-bit tokens (`secrets.token_urlsafe(32)`) are never stored in the database; only their SHA-256 digest (`session_hash`) is persisted. | `app/routers/auth.py`, `app/dependencies.py` |
| **Session Fixation Defense** | Any pre-existing session cookie is revoked and a brand-new session ID + CSRF nonce is generated upon login and again upon MFA completion. | `app/routers/auth.py` |
| **Session Expiration & Revocation** | Enforces both idle timeout (`30 min` standard, `24 hr` Remember Me) and absolute expiration (`8 hr` standard, `7 days` Remember Me). Logout, password change, deactivation, and role changes immediately revoke sessions server-side. | `app/dependencies.py`, `app/routers/auth.py` |
| **TOTP Multi-Factor Auth** | RFC 6238 6-digit TOTP via `pyotp` + local SVG QR generation (`segno`, zero external requests). Enforces `last_totp_step` tracking to block TOTP code replay within the same time window, and isolates pre-MFA state in short-lived `pending_mfa_challenges`. | `app/security.py`, `app/routers/auth.py` |
| **Anti-Enumeration & Recovery** | Login returns generic `"Invalid credentials or authentication failed."` plus dummy Argon2id timing; `POST /api/auth/forgot-password` always returns an identical generic message without disclosing tokens and stores only SHA-256 hashes of single-use 15-min reset tokens. | `app/routers/auth.py` |
| **New-Device Login Alerting** | Compares client IP + sanitized User-Agent against prior successful logins; dispatches alert email via SMTP or `logs/email_outbox.log`, stores a record in `security_notifications` (`/account`), and logs `NEW_DEVICE_LOGIN`. | `app/notifications.py`, `app/routers/account.py` |

---

## 2. Protection Against Top Web Attack Vectors

1. **SQL Injection (SQLi):** All database queries use SQLAlchemy ORM parameterized statements (`select(...).where(...)`). Zero raw SQL string formatting or interpolation exists. Suspicious SQLi probes in login identifiers are also logged (`SUSPICIOUS_INPUT`).
2. **Cross-Site Scripting (XSS):** Jinja2 autoescaping is enabled; frontend JS uses `textContent` and `document.createElement()` exclusively (zero `innerHTML`, `outerHTML`, `document.write`, or `eval`); strict CSP (`script-src 'self'`, `style-src 'self'`, `object-src 'none'`) blocks inline scripts.
3. **Cross-Site Request Forgery (CSRF):**
   - Authenticated mutations require `X-CSRF-Token` verified with `hmac.compare_digest` against a session-bound HMAC token.
   - Pre-auth endpoints (`/api/auth/login`, `/api/auth/mfa/verify`) require a signed `HttpOnly` pre-CSRF cookie paired with `X-CSRF-Token`.
   - `SameSite=Strict` cookies plus server-side `Origin` header validation (rejecting untrusted origins and `"null"`).
4. **Brute Force Attacks:** Sliding-window per-IP rate limiting (`429 Too Many Requests` + `Retry-After`), using direct socket IP (ignoring spoofable `X-Forwarded-For`), combined with per-account lockout after 5 failed attempts (`ACCOUNT_LOCKED` alert).
5. **Session Hijacking & Fixation:** SHA-256 hashed session IDs, `HttpOnly; SameSite=Strict; Secure`, idle + absolute expiration, session IP-change anomaly logging (`SESSION_IP_CHANGE`), and mandatory session regeneration on authentication.
6. **Broken Access Control & Privilege Escalation:** Deny-by-default RBAC dependencies (`require_roles`, `require_roles_csrf`) verify role from the database on every request. All Pydantic request models use `ConfigDict(extra="forbid")` to block mass-assignment (`role: "admin"`). Admins cannot self-deactivate, self-demote, or remove the last active admin.
7. **IDOR (Insecure Direct Object Reference):** `/api/users/{user_id}` and `/api/account/sessions/{session_id}` enforce strict ownership checks (`target.user_id == auth.user.id` or `admin` role for `/api/users/{id}`). Violations return `403 Forbidden` and log `IDOR_ATTEMPT`.
8. **Clickjacking:** Enforced via `X-Frame-Options: DENY` and `Content-Security-Policy: frame-ancestors 'none'`.
9. **Path Traversal:** Static assets are served strictly via Starlette `StaticFiles` confinement; no endpoint opens user-supplied filesystem paths.
10. **Open Redirect:** `sanitize_safe_redirect()` rejects external schemes, network locations, protocol-relative `//`, backslashes, and unallowlisted paths, defaulting safely to `/dashboard` or `/account`.
11. **Command Injection:** Zero calls to `os.system`, `subprocess(..., shell=True)`, `eval`, or `exec`.
12. **Sensitive Information Disclosure:** Production error handlers mask all `500` tracebacks; `422` validation handler strips raw `input` fields so submitted passwords are never reflected; OpenAPI `/docs` & `/openapi.json` are disabled by default; security logs automatically redact sensitive keys (`password`, `token`, `secret`, `cookie`, `totp`, `csrf`).

---

## 3. HTTP Security Headers & Transport

Configured in `app/middleware.py` and `app/main.py`:
- `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'`
- `X-Frame-Options: DENY`
- `X-Content-Type-Options: nosniff`
- `Referrer-Policy: strict-origin-when-cross-origin`
- `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()`
- `Cross-Origin-Opener-Policy: same-origin` & `Cross-Origin-Resource-Policy: same-origin`
- `Strict-Transport-Security: max-age=31536000; includeSubDomains` (on HTTPS / production)
- `Cache-Control: no-store, no-cache, must-revalidate, private` on non-static routes
- `TrustedHostMiddleware` restricting `Host` headers to `ALLOWED_HOSTS`
- Restrictive `CORSMiddleware` using explicit `ALLOWED_ORIGINS` (no wildcards)

---

## 4. Database Schema Security

Nine normalized tables with foreign-key constraints, check constraints, and indexes:
- `roles`: Immutable role definitions (`admin`, `analyst`, `user`).
- `users`: Unique indexed `username` & `email`, Argon2id `password_hash`, encrypted TOTP secrets, `failed_login_attempts >= 0` check constraint, `ON DELETE RESTRICT` role FK.
- `user_sessions`: Indexed `session_hash` (SHA-256), `user_id` FK (`ON DELETE CASCADE`), `csrf_nonce`, revocation & expiry timestamps.
- `pending_mfa_challenges`: Single-use short-lived pre-MFA challenges (`consumed` flag, `attempts` cap).
- `password_reset_tokens`: Single-use 15-minute password recovery token hashes (`token_hash`, `used`, `expires_at`, `requested_ip`).
- `security_notifications`: Persistent new-device login alerts per account (`channel`, `recipient`, `subject`, `ip_address`, `device_info`, `dispatched_via`).
- `login_activity`: Append-only audit table tracking attempts, generic failure categories, IP, User-Agent, MFA usage, and unusual-activity flags.
- `security_logs`: Event log with severity (`INFO`/`WARNING`/`HIGH`/`CRITICAL`), redacted JSON metadata, and indexes on severity, type, IP, and timestamp. Only `admin` (with valid CSRF) can clear logs, and clearing automatically records a `LOGS_CLEARED` audit trail event.
- `role_requests`: Stores elevated role upgrade requests (`analyst`/`admin`) from `user` accounts (`pending`/`approved`/`rejected`) requiring explicit `admin` approval with CSRF verification.

---

## 5. Remaining Security Risks & Limitations

Honest engineering assessment of residual risks:
1. **In-Memory Rate Limiter Scope:** The current `SlidingWindowRateLimiter` lives in-process memory. In a multi-worker or multi-instance production deployment, rate-limit counters are per-process unless backed by a shared store like Redis.
2. **Direct Socket IP vs. Reverse Proxy:** `get_client_ip()` intentionally ignores `X-Forwarded-For` to prevent trivial header spoofing. If deployed behind a reverse proxy (Nginx/ALB), a `TRUSTED_PROXY_IPS` mechanism must be configured so rate limiting keys on the true client IP rather than the proxy IP.
3. **Distributed Brute-Force / Password Spraying:** Per-IP rate limiting and per-account lockout protect against single-source brute force and targeted account guessing, respectively, but a slow distributed botnet spraying one common password across many accounts requires additional WAF/threat-intel blocking.
4. **Local Email Outbox Fallback:** Password recovery and new-device login notifications dispatch via SMTP when `SMTP_HOST` is configured, and otherwise log safely to `logs/email_outbox.log` (never exposed over HTTP). Production deployments must configure authenticated SMTPS/TLS.
5. **SQLite Concurrency & File Permissions:** SQLite with WAL mode is well-suited for single-node/academic evaluation, whereas production multi-user environments should migrate to PostgreSQL with encrypted connections and strict DB role separation (e.g., append-only `INSERT` grants on `security_logs`).
6. **Local HTTP Testing Mode:** When `COOKIE_SECURE=false` is used for local `http://127.0.0.1` testing without TLS, cookies are not protected against passive network interception. Always enable TLS (`COOKIE_SECURE=true`, `HTTPS_REDIRECT=true`) for real deployments or network-exposed pentesting.
