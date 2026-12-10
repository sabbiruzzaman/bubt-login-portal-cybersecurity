# Security Testing & Penetration Test Report (`SECURITY_TEST_REPORT.md`)

**Target Application:** Secure Login & Admin Dashboard — Cyber Security Project (`v1.0.0`)  
**Test Date:** 2026-12-10  
**Methodology:** Automated white-box / grey-box security test suite (`tests/test_security_and_functional.py`) executed via `pytest` against FastAPI `TestClient` over HTTPS (`base_url="https://testserver"`).

---

## 1. Executive Summary

All **14 security and functional test suites** passed (`14 passed`) after resolving all issues identified during iterative security testing. No unmitigated critical, high, or medium vulnerabilities were observed across the tested OWASP Top 10 / authentication / access-control / recovery / notification scenarios.

---

## 2. Vulnerability Test Matrix & Observed Results

| # | Test Scenario | Attack Vectors / Payloads Tested | Result | Observed Outcome & Defense |
|---|---|---|---|---|
| 1 | **SQL Injection** | `' OR '1'='1`, `admin'--`, `' UNION SELECT id, username, password_hash FROM users --`, `" OR 1=1 --` on `/api/auth/login` | **PASS (Blocked)** | All payloads returned HTTP `401` with generic error `"Invalid credentials or authentication failed."`; parameterized SQLAlchemy queries prevented SQL execution; `SUSPICIOUS_INPUT` alerts logged in `security_logs`. |
| 2 | **Stored & Reflected XSS + CSP** | `<script>alert(1)</script>` in username, `<img src=x onerror=alert(1)>` in `display_name`, `javascript:alert(1)` in `/login?next=` | **PASS (Blocked)** | Input validation rejected script payloads with `422`; `next` parameter sanitized to `/dashboard`; `Content-Security-Policy` enforced `script-src 'self'`; DOM JS uses `textContent` only. |
| 3 | **CSRF Attacks** | `POST /api/auth/login` without `X-CSRF-Token`; `Origin: https://evil.attacker`; `Origin: null` (sandboxed iframe); `POST /api/auth/logout` without session CSRF token | **PASS (Blocked)** | All forged/missing-token/untrusted-origin requests rejected with HTTP `403 Forbidden` and logged as `CSRF_FAILURE`. |
| 4 | **Brute Force & Rate Limiting** | 5 consecutive wrong passwords on valid user; valid password attempt during lockout; >15 rapid login requests with spoofed `X-Forwarded-For` headers | **PASS (Blocked)** | Account locked after 5 failures (`ACCOUNT_LOCKED` `HIGH` log); valid password rejected during lockout with generic `401`; IP rate limiter returned `429 Too Many Requests` + `Retry-After` despite `X-Forwarded-For` spoofing. |
| 5 | **Session Manipulation, Fixation & Logout** | Pre-setting `aegis_session=attacker_fixed_session_id_12345` prior to login; tampering with session cookie; replaying session cookie after `/api/auth/logout`; checking Remember Me cookie flags & DB storage | **PASS (Blocked)** | Server regenerated a new 256-bit `aegis_session` cookie (`HttpOnly; Secure; SameSite=strict; Max-Age=...`); DB stored only SHA-256 hash; tampered and post-logout cookies rejected with `401`. |
| 6 | **Unauthorized Dashboard & Admin API Access** | Unauthenticated `GET /dashboard`, `GET /api/admin/overview`, `GET /api/admin/users`, `GET /api/admin/monitoring/logs` | **PASS (Blocked)** | `/dashboard` redirected `302` to `/login?next=/dashboard`; all `/api/admin/*` endpoints returned `401 Unauthorized`. |
| 7 | **Broken Access Control & Role Manipulation** | Standard `user` accessing `/dashboard`, `/api/admin/*`; `analyst` attempting `POST /api/admin/users`; `user` sending `{"role": "admin"}` in `PATCH /api/account/profile` | **PASS (Blocked)** | Standard user received `403 Forbidden` on `/dashboard` and `/api/admin/*`; `analyst` allowed read-only monitoring (`200`) but blocked from mutations (`403`); mass-assignment `role` rejected with `422`. |
| 8 | **IDOR Vulnerabilities** | User 1 requesting `GET /api/users/{user2_id}` and `DELETE /api/account/sessions/{user2_session_id}` | **PASS (Blocked)** | Both cross-user requests rejected with `403 Forbidden` and logged as `IDOR_ATTEMPT` (`HIGH` severity). Own profile/session access succeeded (`200`). |
| 9 | **MFA (TOTP) Bypass & Replay** | Accessing `/api/auth/me` after password step before TOTP verify; replaying the same 6-digit TOTP code used in `/api/auth/mfa/confirm` | **PASS (Blocked)** | Pre-MFA state returned `401` on `/api/auth/me`; replaying previously consumed TOTP step rejected (`401`); fresh next-step TOTP code succeeded (`200`) and issued authenticated session. |
| 10 | **Weak Password Validation** | `"short1!"`, `"NoDigitsOrSymbols"`, `"password123!"`, `"MynewtesterPass!1"` (contains username) | **PASS (Blocked)** | All weak passwords rejected with `422`, and rejected passwords were NOT echoed in error responses. |
| 11 | **Path Traversal, Open Redirect & Secret Disclosure** | `GET /static/../../.env`, `GET /static/%2e%2e/%2e%2e/app/config.py`, `/login?next=https://evil.com`, `/login?next=//evil.com/phish`, `/docs`, `/openapi.json`, scanning `security_logs` & `login_activity` for plaintext passwords | **PASS (Blocked)** | Traversal returned `404`; Open Redirect normalized to `/dashboard`; `/docs` and `/openapi.json` returned `404`; zero passwords/tokens/hashes found in logs or API responses. |
| 12 | **Self-Registration & Admin Role Approval** | Mass-assignment `role: "admin"` on `POST /api/auth/register`; `requested_role: "admin"` signup; `user` & `analyst` attempting `POST /api/admin/role-requests/{id}/approve`; CSRF bypass | **PASS (Blocked)** | Mass-assignment rejected (`422`); elevated requests strictly assign `user` role until `admin` approves; `user`/`analyst` approval attempts returned `403`. |
| 13 | **Password Reuse, Admin User Deletion & Log Reset** | Reusing current password on `POST /api/auth/password`; self-deletion; non-admin `DELETE /api/admin/users/{id}` & `DELETE /api/admin/monitoring/logs` | **PASS (Blocked)** | Password reuse rejected (`422`); self-deletion rejected (`400`); non-admin delete/log-clear rejected (`403`); valid admin log clear preserves `LOGS_CLEARED` `INFO` audit record. |
| 14 | **Search, Password Recovery & New Device Alerts** | New-device login vs repeat known-device login; `/api/auth/forgot-password` anti-enumeration; single-use `/api/auth/reset-password` policy & replay; parameterized search + `' OR '1'='1` on users, activity & logs | **PASS (Verified)** | New-device alert recorded once per unrecognized device; identical `200` anti-enumeration response; reset token invalidates after first use & revokes sessions; SQLi search safely returns empty matches (`200`). |

---

## 3. Issues Discovered & Remediated During Testing

1. **Quoted SQLi Tautology Detection Gap:** Initial suspicious-input regex matched `OR 1=1` but missed quoted `' OR '1'='1`. Updated `_SUSPICIOUS_PATTERNS` in `app/security.py` so all 4 SQLi payloads trigger `SUSPICIOUS_INPUT` alerts cleanly.
2. **Duplicate `Set-Cookie` Header on Session Regeneration:** Login previously called `response.delete_cookie("aegis_session")` followed by `response.set_cookie("aegis_session", ...)` in the same response, emitting a redundant deletion header (`SameSite=lax` default) before the new `SameSite=strict` cookie. Fixed `app/routers/auth.py` to emit `delete_cookie` (with explicit `httponly`, `secure`, `samesite`) only when transitioning to `mfa_required` or logging out.
3. **Lab `.local` Email Compatibility:** `pydantic.EmailStr` rejected `.local` domains (e.g., `admin@aegissoc.local`) due to `email-validator`'s special-use domain blocklist. Implemented `SafeEmailStr` in `app/schemas.py` with strict format/length validation that supports both standard public domains and university lab `.local` domains.

---

## 4. Test Execution Summary

Command executed:
```powershell
.venv\Scripts\pytest.exe -v
```
Result: **14 passed** (100% pass rate after final code edits).

---

## 5. Scope & Remaining Limitations

- Tests were executed using FastAPI's in-process `TestClient` against an isolated SQLite database rather than an external network scanner (e.g., OWASP ZAP / Burp Suite Active Scan).
- Browser-rendered UI flows (`/login`, `/dashboard`, `/account`) and responsive screenshots were additionally verified live against the running server using headless Microsoft Edge via CDP.
- See `SECURITY.md` Section 5 for architectural limitations (in-memory rate limiter scaling, reverse-proxy IP forwarding, and SQLite vs. PostgreSQL production recommendations).
