"""Comprehensive functional and authorized penetration tests for AegisSOC."""

from __future__ import annotations

import re
import time

import pyotp
from fastapi.testclient import TestClient
from sqlalchemy import select


def _get_pre_csrf(client: TestClient) -> str:
    resp = client.get("/api/auth/csrf")
    assert resp.status_code == 200
    return resp.json()["csrf_token"]


def _login_user(
    client: TestClient,
    identifier: str,
    password: str,
    remember_me: bool = False,
):
    csrf = _get_pre_csrf(client)
    return client.post(
        "/api/auth/login",
        json={
            "identifier": identifier,
            "password": password,
            "remember_me": remember_me,
        },
        headers={"X-CSRF-Token": csrf},
    )


def test_security_headers_and_disabled_docs(client: TestClient):
    resp = client.get("/login")
    assert resp.status_code == 200
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert "frame-ancestors 'none'" in resp.headers["Content-Security-Policy"]
    assert "script-src 'self'" in resp.headers["Content-Security-Policy"]
    assert "no-store" in resp.headers["Cache-Control"]
    assert resp.headers["Server"] == "AegisSOC"

    # OpenAPI / Swagger disabled by default for reduced attack surface
    assert client.get("/docs").status_code == 404
    assert client.get("/openapi.json").status_code == 404


def test_sqli_attempts_blocked_and_logged(client: TestClient, seeded_users):
    db_mod = seeded_users["db_mod"]
    from app.models import SecurityLog

    sqli_payloads = [
        "' OR '1'='1",
        "admin'--",
        "' UNION SELECT id, username, password_hash FROM users --",
        "\" OR 1=1 --",
    ]
    for payload in sqli_payloads:
        resp = _login_user(client, payload, "anything123!")
        assert resp.status_code == 401
        assert resp.json()["detail"] == "Invalid credentials or authentication failed."

    with db_mod.SessionLocal() as db:
        suspicious = db.scalars(
            select(SecurityLog).where(SecurityLog.event_type == "SUSPICIOUS_INPUT")
        ).all()
        assert len(suspicious) >= len(sqli_payloads)


def test_xss_prevention_and_csp(client: TestClient, seeded_users):
    uname, _email, pwd = seeded_users["creds"]["admin"]
    resp = _login_user(client, uname, pwd)
    assert resp.status_code == 200
    csrf = resp.json()["csrf_token"]

    # Attempt Stored XSS in user creation display_name & username
    xss_resp = client.post(
        "/api/admin/users",
        json={
            "username": "<script>alert(1)</script>",
            "email": "xss@example.com",
            "display_name": "<img src=x onerror=alert(1)>",
            "password": "ValidStrongPass!2026",
            "role": "user",
        },
        headers={"X-CSRF-Token": csrf},
    )
    assert xss_resp.status_code == 422

    # Reflected XSS in next query param must be neutralized
    login_html = client.get("/login?next=javascript:alert(1)").text
    assert "javascript:alert(1)" not in login_html


def test_csrf_and_origin_enforcement(client: TestClient, seeded_users):
    uname, _email, pwd = seeded_users["creds"]["admin"]

    # Pre-auth login without CSRF token fails
    no_csrf = client.post("/api/auth/login", json={"identifier": uname, "password": pwd})
    assert no_csrf.status_code == 403

    # Untrusted Origin rejected
    csrf = _get_pre_csrf(client)
    evil_origin = client.post(
        "/api/auth/login",
        json={"identifier": uname, "password": pwd},
        headers={"X-CSRF-Token": csrf, "Origin": "https://evil.attacker"},
    )
    assert evil_origin.status_code == 403

    # Null Origin (sandboxed iframe CSRF) rejected
    null_origin = client.post(
        "/api/auth/login",
        json={"identifier": uname, "password": pwd},
        headers={"X-CSRF-Token": csrf, "Origin": "null"},
    )
    assert null_origin.status_code == 403

    # Authenticated mutation without CSRF token fails
    login_ok = _login_user(client, uname, pwd)
    assert login_ok.status_code == 200
    no_auth_csrf = client.post("/api/auth/logout")
    assert no_auth_csrf.status_code == 403


def test_brute_force_lockout_and_rate_limiting(test_env, client: TestClient, seeded_users):
    _db_mod, _main_mod, rl_mod = test_env
    uname, _email, pwd = seeded_users["creds"]["user"]

    # 5 failed attempts trigger account lockout
    for _ in range(5):
        r = _login_user(client, uname, "WrongPassword!999")
        assert r.status_code == 401
        assert r.json()["detail"] == "Invalid credentials or authentication failed."

    # Even valid password must be rejected while account is locked
    locked_resp = _login_user(client, uname, pwd)
    assert locked_resp.status_code == 401
    assert locked_resp.json()["detail"] == "Invalid credentials or authentication failed."

    # Exceeding IP rate limit returns 429; X-Forwarded-For spoofing does NOT bypass it
    got_429 = False
    for i in range(15):
        csrf = _get_pre_csrf(client)
        r = client.post(
            "/api/auth/login",
            json={"identifier": "nonexistent_user", "password": "BadPassword!123"},
            headers={"X-CSRF-Token": csrf, "X-Forwarded-For": f"10.0.0.{i + 1}"},
        )
        if r.status_code == 429:
            got_429 = True
            assert "Retry-After" in r.headers
            break
    assert got_429
    rl_mod.rate_limiter.reset()


def test_session_security_fixation_logout_and_remember_me(client: TestClient, seeded_users):
    db_mod = seeded_users["db_mod"]
    from app.models import UserSession

    uname, _email, pwd = seeded_users["creds"]["admin"]

    # Session Fixation: pre-set attacker cookie on same domain before login
    client.cookies.set("aegis_session", "attacker_fixed_session_id_12345", domain="testserver.local")
    resp = _login_user(client, uname, pwd, remember_me=True)
    assert resp.status_code == 200

    # Cookie must be regenerated (not attacker's value) and have HttpOnly/SameSite/Secure
    set_cookie_headers = resp.headers.get_list("set-cookie")
    session_cookie_hdr = [h for h in set_cookie_headers if h.startswith("aegis_session=")][0]
    assert "attacker_fixed_session_id_12345" not in session_cookie_hdr
    assert "HttpOnly" in session_cookie_hdr
    assert "Secure" in session_cookie_hdr
    assert "SameSite=strict" in session_cookie_hdr.replace("SameSite=Strict", "SameSite=strict")
    assert "Max-Age=" in session_cookie_hdr

    # Database stores only SHA-256 hash, never raw session token
    raw_cookie = client.cookies.get("aegis_session", domain="testserver.local")
    assert raw_cookie is not None
    assert raw_cookie != "attacker_fixed_session_id_12345"
    with db_mod.SessionLocal() as db:
        rows = db.scalars(select(UserSession)).all()
        assert all(r.session_hash != raw_cookie for r in rows)
        assert len(rows) == 1
        assert rows[0].remember_me is True

    # Tampered cookie rejected
    csrf = resp.json()["csrf_token"]
    saved_cookie = raw_cookie
    client.cookies.set("aegis_session", "tampered_cookie_value", domain="testserver.local")
    assert client.get("/api/auth/me").status_code == 401

    # Restore valid cookie -> works, then logout invalidates it server-side
    client.cookies.set("aegis_session", saved_cookie, domain="testserver.local")
    assert client.get("/api/auth/me").status_code == 200
    assert client.post("/api/auth/logout", headers={"X-CSRF-Token": csrf}).status_code == 200

    # Replaying old session cookie after logout must fail
    client.cookies.set("aegis_session", saved_cookie, domain="testserver.local")
    assert client.get("/api/auth/me").status_code == 401


def test_rbac_broken_access_control_and_privilege_escalation(client: TestClient, seeded_users):
    # Unauthenticated access blocked
    assert client.get("/api/admin/overview").status_code == 401
    assert client.get("/api/admin/users").status_code == 401
    dash_unauth = client.get("/dashboard", follow_redirects=False)
    assert dash_unauth.status_code == 302
    assert "/login" in dash_unauth.headers["location"]

    # Login as standard user
    std_user, _std_email, std_pwd = seeded_users["creds"]["user"]
    login_std = _login_user(client, std_user, std_pwd)
    assert login_std.status_code == 200
    assert login_std.json()["redirect_to"] == "/account"
    std_csrf = login_std.json()["csrf_token"]

    # Standard user blocked from Admin Dashboard & APIs
    assert client.get("/dashboard").status_code == 403
    assert client.get("/api/admin/overview").status_code == 403
    assert client.get("/api/admin/users").status_code == 403
    assert client.get("/api/admin/monitoring/logs").status_code == 403

    # Privilege escalation via mass-assignment on profile update blocked
    privesc = client.patch(
        "/api/account/profile",
        json={"display_name": "Pwned", "email": "user@aegissoc.local", "role": "admin"},
        headers={"X-CSRF-Token": std_csrf},
    )
    assert privesc.status_code == 422

    # Standard user cannot delete any user even with valid CSRF token
    assert (
        client.delete(
            f"/api/admin/users/{seeded_users['ids']['user2']}",
            headers={"X-CSRF-Token": std_csrf},
        ).status_code
        == 403
    )

    # Logout standard user, login as analyst
    client.post("/api/auth/logout", headers={"X-CSRF-Token": std_csrf})
    an_user, _an_email, an_pwd = seeded_users["creds"]["analyst"]
    login_an = _login_user(client, an_user, an_pwd)
    assert login_an.status_code == 200
    an_csrf = login_an.json()["csrf_token"]

    # Analyst can read SOC monitoring, cannot manage, delete users, or clear security logs
    assert client.get("/api/admin/overview").status_code == 200
    assert client.get("/api/admin/monitoring/logs").status_code == 200
    assert client.get("/api/admin/users").status_code == 403
    assert (
        client.delete(
            "/api/admin/monitoring/logs",
            headers={"X-CSRF-Token": an_csrf},
        ).status_code
        == 403
    )
    assert (
        client.delete(
            f"/api/admin/users/{seeded_users['ids']['user']}",
            headers={"X-CSRF-Token": an_csrf},
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/admin/users",
            json={
                "username": "rogueadmin",
                "email": "rogue@aegissoc.local",
                "display_name": "Rogue",
                "password": "StrongPassword!2026",
                "role": "admin",
            },
            headers={"X-CSRF-Token": an_csrf},
        ).status_code
        == 403
    )


def test_idor_protection(client: TestClient, seeded_users):
    user1_id = seeded_users["ids"]["user"]
    user2_id = seeded_users["ids"]["user2"]
    db_mod = seeded_users["db_mod"]
    from app.models import SecurityLog

    # Login as user2 first to create a session for user2
    u2_name, _u2_email, u2_pwd = seeded_users["creds"]["user2"]
    r2 = _login_user(client, u2_name, u2_pwd)
    assert r2.status_code == 200
    u2_sess_id = client.get("/api/account/sessions").json()["sessions"][0]["id"]
    client.cookies.clear()

    # Login as user1 and attempt IDOR on user2's profile and session
    u1_name, _u1_email, u1_pwd = seeded_users["creds"]["user"]
    r1 = _login_user(client, u1_name, u1_pwd)
    assert r1.status_code == 200
    u1_csrf = r1.json()["csrf_token"]

    assert client.get(f"/api/users/{user1_id}").status_code == 200
    assert client.get(f"/api/users/{user2_id}").status_code == 403
    assert (
        client.delete(
            f"/api/account/sessions/{u2_sess_id}",
            headers={"X-CSRF-Token": u1_csrf},
        ).status_code
        == 403
    )

    with db_mod.SessionLocal() as db:
        idor_logs = db.scalars(select(SecurityLog).where(SecurityLog.event_type == "IDOR_ATTEMPT")).all()
        assert len(idor_logs) >= 2


def test_mfa_totp_enrollment_login_and_replay_prevention(client: TestClient, seeded_users):
    uname, _email, pwd = seeded_users["creds"]["admin"]
    r = _login_user(client, uname, pwd)
    assert r.status_code == 200
    csrf = r.json()["csrf_token"]

    # Setup MFA
    setup_resp = client.post("/api/auth/mfa/setup", headers={"X-CSRF-Token": csrf})
    assert setup_resp.status_code == 200
    secret = setup_resp.json()["manual_secret"]
    assert setup_resp.json()["qr_data_uri"].startswith("data:image/svg+xml;base64,")

    totp = pyotp.TOTP(secret)
    valid_code = totp.now()

    # Confirm MFA
    confirm_resp = client.post(
        "/api/auth/mfa/confirm",
        json={"code": valid_code},
        headers={"X-CSRF-Token": csrf},
    )
    assert confirm_resp.status_code == 200

    # Logout and re-login -> must require MFA and block dashboard until verified
    client.post("/api/auth/logout", headers={"X-CSRF-Token": csrf})
    mfa_login = _login_user(client, uname, pwd)
    assert mfa_login.status_code == 200
    assert mfa_login.json()["status"] == "mfa_required"
    assert client.get("/api/auth/me").status_code == 401

    # Replaying the exact same TOTP step used during confirmation must be rejected!
    pre_csrf = _get_pre_csrf(client)
    replay_resp = client.post(
        "/api/auth/mfa/verify",
        json={"code": valid_code},
        headers={"X-CSRF-Token": pre_csrf},
    )
    assert replay_resp.status_code == 401

    # Advance to next time window (using pyotp.at for next 30s step? Wait: server checks real time.time()).
    # Instead, let's verify a future/previous valid code only if within +/-1 window that wasn't used!
    next_step_code = totp.at(int(time.time()) + 30)
    if next_step_code == valid_code:
        next_step_code = totp.at(int(time.time()) + 60)
    verify_ok = client.post(
        "/api/auth/mfa/verify",
        json={"code": next_step_code},
        headers={"X-CSRF-Token": pre_csrf},
    )
    assert verify_ok.status_code == 200
    assert verify_ok.json()["status"] == "authenticated"
    assert client.get("/api/auth/me").status_code == 200


def test_weak_password_path_traversal_open_redirect_and_no_secret_leaks(client: TestClient, seeded_users):
    db_mod = seeded_users["db_mod"]
    from app.models import LoginActivity, SecurityLog

    uname, _email, pwd = seeded_users["creds"]["admin"]
    r = _login_user(client, uname, pwd)
    csrf = r.json()["csrf_token"]

    # Weak passwords rejected
    for weak in ["short1!", "NoDigitsOrSymbols", "password123!", "MynewtesterPass!1"]:
        res = client.post(
            "/api/admin/users",
            json={
                "username": "newtester",
                "email": "newtester@aegissoc.local",
                "display_name": "New Tester",
                "password": weak,
                "role": "user",
            },
            headers={"X-CSRF-Token": csrf},
        )
        assert res.status_code == 422
        assert weak not in res.text  # Never echo submitted password in 422 error

    # Path traversal blocked
    assert client.get("/static/../../.env").status_code in (400, 404)
    assert client.get("/static/%2e%2e/%2e%2e/app/config.py").status_code in (400, 404)

    # Open redirect blocked on login page
    client.post("/api/auth/logout", headers={"X-CSRF-Token": csrf})
    for bad_next in ["https://evil.com", "//evil.com/phish", "/\\evil.com"]:
        html = client.get(f"/login?next={bad_next}").text
        assert 'data-next-url="/dashboard"' in html
        assert "evil.com" not in html

    # Verify no passwords or hashes leaked in logs or /api/auth/me
    secret_probe_pwd = "ProbeSecretPassword!987"
    _login_user(client, uname, secret_probe_pwd)
    with db_mod.SessionLocal() as db:
        logs = db.scalars(select(SecurityLog)).all()
        acts = db.scalars(select(LoginActivity)).all()
        for l in logs:
            assert secret_probe_pwd not in l.message
            assert secret_probe_pwd not in l.metadata_json
        for a in acts:
            assert secret_probe_pwd not in (a.failure_reason or "")
            assert secret_probe_pwd not in a.username_attempted


def test_admin_dashboard_monitoring_user_mgmt_and_password_change(client: TestClient, seeded_users):
    uname, _email, pwd = seeded_users["creds"]["admin"]
    std_uname, _std_email, std_pwd = seeded_users["creds"]["user"]
    std_id = seeded_users["ids"]["user"]

    # Generate some failed activity on standard user so suspicious IP & activity metrics populate
    for _ in range(3):
        _login_user(client, std_uname, "WrongPassword!999")

    # Admin login
    login_resp = _login_user(client, uname, pwd)
    assert login_resp.status_code == 200
    csrf = login_resp.json()["csrf_token"]

    # Dashboard HTML loads for admin
    dash_html = client.get("/dashboard")
    assert dash_html.status_code == 200
    assert "Secure Login &amp; Admin Dashboard" in dash_html.text
    assert "Cyber Security Project" in dash_html.text

    # Overview & monitoring endpoints
    overview = client.get("/api/admin/overview")
    assert overview.status_code == 200
    metrics = overview.json()["metrics"]
    assert metrics["total_users"] == 4
    assert metrics["failed_logins_24h"] >= 3
    assert metrics["successful_logins_24h"] >= 1
    assert metrics["active_sessions"] >= 1

    assert client.get("/api/admin/monitoring/activity").status_code == 200
    act_p1 = client.get("/api/admin/monitoring/activity?page=1&page_size=2")
    assert act_p1.status_code == 200
    assert len(act_p1.json()["activities"]) == 2
    assert act_p1.json()["pagination"]["total_items"] >= 4
    act_p2 = client.get("/api/admin/monitoring/activity?page=2&page_size=2")
    assert act_p2.status_code == 200
    assert act_p1.json()["activities"][0]["id"] != act_p2.json()["activities"][0]["id"]
    assert client.get("/api/admin/monitoring/activity?page=0&page_size=10").status_code == 422
    assert client.get("/api/admin/monitoring/activity?page=1&page_size=999").status_code == 422

    assert client.get("/api/admin/monitoring/logs").status_code == 200
    assert client.get("/api/admin/monitoring/alerts").status_code == 200
    sus_ips = client.get("/api/admin/monitoring/suspicious-ips").json()["suspicious_ips"]
    assert len(sus_ips) >= 1

    # Admin unlocks standard user and promotes/demotes safely, cannot self-deactivate
    assert (
        client.patch(
            f"/api/admin/users/{seeded_users['ids']['admin']}",
            json={"is_active": False},
            headers={"X-CSRF-Token": csrf},
        ).status_code
        == 400
    )

    assert (
        client.patch(
            f"/api/admin/users/{std_id}",
            json={"unlock_account": True, "role": "analyst"},
            headers={"X-CSRF-Token": csrf},
        ).status_code
        == 200
    )

    # Admin creates a new user
    create_resp = client.post(
        "/api/admin/users",
        json={
            "username": "pentestuser",
            "email": "pentest@aegissoc.local",
            "display_name": "Pentest User",
            "password": "CyberOps#2026!Qx",
            "role": "user",
        },
        headers={"X-CSRF-Token": csrf},
    )
    assert create_resp.status_code == 201

    # Reusing the exact current password must be rejected
    same_pwd_change = client.post(
        "/api/auth/password",
        json={"current_password": pwd, "new_password": pwd},
        headers={"X-CSRF-Token": csrf},
    )
    assert same_pwd_change.status_code == 422

    # Admin changes own password and verifies old password no longer works
    new_admin_pwd = "RotatedStrong!2026#Qz"
    pwd_change = client.post(
        "/api/auth/password",
        json={"current_password": pwd, "new_password": new_admin_pwd},
        headers={"X-CSRF-Token": csrf},
    )
    assert pwd_change.status_code == 200
    client.post("/api/auth/logout", headers={"X-CSRF-Token": csrf})

    assert _login_user(client, uname, pwd).status_code == 401
    relogin = _login_user(client, uname, new_admin_pwd)
    assert relogin.status_code == 200
    csrf2 = relogin.json()["csrf_token"]

    # Self-deletion blocked; deleting created pentestuser succeeds with CSRF + admin role
    created_user_id = create_resp.json()["user"]["id"]
    assert (
        client.delete(
            f"/api/admin/users/{seeded_users['ids']['admin']}",
            headers={"X-CSRF-Token": csrf2},
        ).status_code
        == 400
    )
    assert client.delete(f"/api/admin/users/{created_user_id}").status_code == 403
    assert (
        client.delete(
            f"/api/admin/users/{created_user_id}",
            headers={"X-CSRF-Token": csrf2},
        ).status_code
        == 200
    )
    # Admin can clear security logs & login activity with CSRF, resetting dashboard counters to 0
    assert client.delete("/api/admin/monitoring/logs").status_code == 403
    clear_logs_resp = client.delete(
        "/api/admin/monitoring/logs",
        headers={"X-CSRF-Token": csrf2},
    )
    assert clear_logs_resp.status_code == 200
    remaining_logs = client.get("/api/admin/monitoring/logs").json()["logs"]
    assert len(remaining_logs) == 1
    assert remaining_logs[0]["event_type"] == "LOGS_CLEARED"
    assert remaining_logs[0]["severity"] == "INFO"

    reset_metrics = client.get("/api/admin/overview").json()["metrics"]
    assert reset_metrics["failed_logins_24h"] == 0
    assert reset_metrics["successful_logins_24h"] == 0
    assert reset_metrics["security_alerts_24h"] == 0
    assert reset_metrics["suspicious_ips_count"] == 0

    # Logout admin, then verify deleted user cannot log in anymore
    client.post("/api/auth/logout", headers={"X-CSRF-Token": csrf2})
    assert _login_user(client, "pentestuser", "CyberOps#2026!Qx").status_code == 401


def test_env_bootstrap_initial_admin(test_env, monkeypatch):
    db_mod, _main_mod, _rl_mod = test_env
    from sqlalchemy import select
    from app.models import User

    monkeypatch.setenv("INITIAL_ADMIN_USERNAME", "cloudadmin")
    monkeypatch.setenv("INITIAL_ADMIN_EMAIL", "cloudadmin@bubt.edu.bd")
    monkeypatch.setenv("INITIAL_ADMIN_PASSWORD", "CloudBUBT#2026!Qx")
    assert db_mod.bootstrap_admin_from_env() is True
    # Running again when users exist is a no-op
    assert db_mod.bootstrap_admin_from_env() is False

    with db_mod.SessionLocal() as db:
        u = db.scalar(select(User).where(User.username == "cloudadmin"))
        assert u is not None
        assert u.role.name == "admin"


def test_public_registration_and_admin_role_approval_flow(client: TestClient, seeded_users):
    # CSRF required on registration
    no_csrf = client.post(
        "/api/auth/register",
        json={
            "username": "selfreg1",
            "email": "selfreg1@bubt.edu.bd",
            "display_name": "Self Reg One",
            "password": "StrongReg!2026#Qx",
        },
    )
    assert no_csrf.status_code == 403

    # Privilege escalation via extra 'role' field rejected
    pre_csrf = _get_pre_csrf(client)
    privesc_reg = client.post(
        "/api/auth/register",
        json={
            "username": "selfreg1",
            "email": "selfreg1@bubt.edu.bd",
            "display_name": "Self Reg One",
            "password": "StrongReg!2026#Qx",
            "role": "admin",
        },
        headers={"X-CSRF-Token": pre_csrf},
    )
    assert privesc_reg.status_code == 422

    # Valid registration with requested_role='admin' STILL grants only 'user' until main admin approves
    reg_elevated = client.post(
        "/api/auth/register",
        json={
            "username": "selfreg2",
            "email": "selfreg2@bubt.edu.bd",
            "display_name": "Self Reg Two",
            "password": "StrongReg!2026#Qx",
            "requested_role": "admin",
        },
        headers={"X-CSRF-Token": pre_csrf},
    )
    assert reg_elevated.status_code == 201
    assert reg_elevated.json()["user"]["role"] == "user"
    assert reg_elevated.json()["approval_status"] == "pending"

    # Self-registered elevated requester cannot access /dashboard before admin approval
    login_reg2 = _login_user(client, "selfreg2", "StrongReg!2026#Qx")
    assert login_reg2.status_code == 200
    assert login_reg2.json()["user"]["role"] == "user"
    assert client.get("/dashboard").status_code == 403
    client.post("/api/auth/logout", headers={"X-CSRF-Token": login_reg2.json()["csrf_token"]})

    # Valid registration always grants only 'user' role
    pre_csrf = _get_pre_csrf(client)
    reg_ok = client.post(
        "/api/auth/register",
        json={
            "username": "selfreg1",
            "email": "selfreg1@bubt.edu.bd",
            "display_name": "Self Reg One",
            "password": "StrongReg!2026#Qx",
        },
        headers={"X-CSRF-Token": pre_csrf},
    )
    assert reg_ok.status_code == 201
    assert reg_ok.json()["user"]["role"] == "user"

    # Log in as newly registered user -> lands on /account, blocked from /dashboard
    login_reg = _login_user(client, "selfreg1", "StrongReg!2026#Qx")
    assert login_reg.status_code == 200
    assert login_reg.json()["redirect_to"] == "/account"
    user_csrf = login_reg.json()["csrf_token"]
    assert client.get("/dashboard").status_code == 403

    # Submit role upgrade request to 'analyst'
    req_resp = client.post(
        "/api/account/role-requests",
        json={"requested_role": "analyst", "reason": "Assigned to SOC lab"},
        headers={"X-CSRF-Token": user_csrf},
    )
    assert req_resp.status_code == 201
    request_id = req_resp.json()["request_id"]

    # Standard user cannot self-approve their own role request
    assert (
        client.post(
            f"/api/admin/role-requests/{request_id}/approve",
            headers={"X-CSRF-Token": user_csrf},
        ).status_code
        == 403
    )

    # Analyst also cannot approve role requests
    client.post("/api/auth/logout", headers={"X-CSRF-Token": user_csrf})
    an_user, _an_email, an_pwd = seeded_users["creds"]["analyst"]
    an_login = _login_user(client, an_user, an_pwd)
    an_csrf = an_login.json()["csrf_token"]
    assert (
        client.post(
            f"/api/admin/role-requests/{request_id}/approve",
            headers={"X-CSRF-Token": an_csrf},
        ).status_code
        == 403
    )
    client.post("/api/auth/logout", headers={"X-CSRF-Token": an_csrf})

    # Admin logs in and approves the request
    adm_user, _adm_email, adm_pwd = seeded_users["creds"]["admin"]
    adm_login = _login_user(client, adm_user, adm_pwd)
    adm_csrf = adm_login.json()["csrf_token"]
    approve_resp = client.post(
        f"/api/admin/role-requests/{request_id}/approve",
        headers={"X-CSRF-Token": adm_csrf},
    )
    assert approve_resp.status_code == 200
    assert approve_resp.json()["new_role"] == "analyst"
    client.post("/api/auth/logout", headers={"X-CSRF-Token": adm_csrf})

    # Newly approved user logs in again and now has 'analyst' access
    relogin = _login_user(client, "selfreg1", "StrongReg!2026#Qx")
    assert relogin.status_code == 200
    assert relogin.json()["user"]["role"] == "analyst"
    assert relogin.json()["redirect_to"] == "/dashboard"
    assert client.get("/api/admin/overview").status_code == 200
    assert client.get("/api/admin/users").status_code == 403  # Still not admin


def test_admin_search_password_recovery_and_new_device_notification(
    client: TestClient,
    seeded_users,
    monkeypatch,
):
    sent_emails: list[dict[str, str]] = []

    def fake_dispatch_email(to_email: str, subject: str, body: str) -> str:
        sent_emails.append({"to": to_email, "subject": subject, "body": body})
        return "mock_outbox"

    monkeypatch.setattr("app.routers.auth.dispatch_email", fake_dispatch_email)
    monkeypatch.setattr("app.notifications.dispatch_email", fake_dispatch_email)

    u_name, u_email, u_pwd = seeded_users["creds"]["user"]

    # 1. First login from Device A sets baseline (no new-device alert yet)
    csrf_a1 = _get_pre_csrf(client)
    login_a1 = client.post(
        "/api/auth/login",
        json={"identifier": u_name, "password": u_pwd, "remember_me": False},
        headers={"X-CSRF-Token": csrf_a1, "User-Agent": "Mozilla/5.0 DeviceA"},
    )
    assert login_a1.status_code == 200
    notif_resp1 = client.get("/api/account/notifications")
    assert notif_resp1.status_code == 200
    assert notif_resp1.json()["notifications"] == []
    client.post("/api/auth/logout", headers={"X-CSRF-Token": login_a1.json()["csrf_token"]})

    # 2. Login from Device B triggers New Device Login Notification
    csrf_b1 = _get_pre_csrf(client)
    login_b1 = client.post(
        "/api/auth/login",
        json={"identifier": u_name, "password": u_pwd, "remember_me": False},
        headers={"X-CSRF-Token": csrf_b1, "User-Agent": "Mozilla/5.0 DeviceB"},
    )
    assert login_b1.status_code == 200
    notif_resp2 = client.get("/api/account/notifications")
    assert notif_resp2.status_code == 200
    notifs2 = notif_resp2.json()["notifications"]
    assert len(notifs2) == 1
    assert "New Device" in notifs2[0]["subject"]
    assert "DeviceB" in notifs2[0]["device_info"]
    assert any("New Device" in m["subject"] and m["to"] == u_email for m in sent_emails)
    client.post("/api/auth/logout", headers={"X-CSRF-Token": login_b1.json()["csrf_token"]})

    # 3. Repeating login from known Device B does not send duplicate alert
    csrf_b2 = _get_pre_csrf(client)
    login_b2 = client.post(
        "/api/auth/login",
        json={"identifier": u_name, "password": u_pwd, "remember_me": False},
        headers={"X-CSRF-Token": csrf_b2, "User-Agent": "Mozilla/5.0 DeviceB"},
    )
    assert login_b2.status_code == 200
    assert len(client.get("/api/account/notifications").json()["notifications"]) == 1
    client.post("/api/auth/logout", headers={"X-CSRF-Token": login_b2.json()["csrf_token"]})

    # 4. Password recovery: anti-enumeration on unknown email
    csrf_fg1 = _get_pre_csrf(client)
    fg_unknown = client.post(
        "/api/auth/forgot-password",
        json={"email": "nonexistent_student@bubt.edu.bd"},
        headers={"X-CSRF-Token": csrf_fg1},
    )
    assert fg_unknown.status_code == 200
    assert "reset_token" not in fg_unknown.text
    count_before_known = len(sent_emails)

    # Known email receives recovery token link
    csrf_fg2 = _get_pre_csrf(client)
    fg_known = client.post(
        "/api/auth/forgot-password",
        json={"email": u_email},
        headers={"X-CSRF-Token": csrf_fg2},
    )
    assert fg_known.status_code == 200
    assert fg_known.json()["message"] == fg_unknown.json()["message"]
    assert len(sent_emails) == count_before_known + 1
    reset_body = sent_emails[-1]["body"]
    match = re.search(r"reset_token=([A-Za-z0-9_-]+)", reset_body)
    assert match is not None
    reset_token = match.group(1)

    # Weak password or same password is rejected
    csrf_rs1 = _get_pre_csrf(client)
    assert (
        client.post(
            "/api/auth/reset-password",
            json={"token": reset_token, "new_password": "short"},
            headers={"X-CSRF-Token": csrf_rs1},
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/auth/reset-password",
            json={"token": reset_token, "new_password": u_pwd},
            headers={"X-CSRF-Token": csrf_rs1},
        ).status_code
        == 422
    )

    # Valid reset succeeds, invalidates token reuse, and updates credentials
    new_pwd = "Recovered!2026#Strong"
    csrf_rs2 = _get_pre_csrf(client)
    rs_ok = client.post(
        "/api/auth/reset-password",
        json={"token": reset_token, "new_password": new_pwd},
        headers={"X-CSRF-Token": csrf_rs2},
    )
    assert rs_ok.status_code == 200
    assert rs_ok.json()["status"] == "password_reset"

    # Single-use token cannot be replayed
    csrf_rs3 = _get_pre_csrf(client)
    assert (
        client.post(
            "/api/auth/reset-password",
            json={"token": reset_token, "new_password": "Another!2026#Password"},
            headers={"X-CSRF-Token": csrf_rs3},
        ).status_code
        == 400
    )

    # Old password fails, new password succeeds
    assert _login_user(client, u_name, u_pwd).status_code == 401
    relogin_new = _login_user(client, u_name, new_pwd)
    assert relogin_new.status_code == 200
    client.post("/api/auth/logout", headers={"X-CSRF-Token": relogin_new.json()["csrf_token"]})

    # 5. Admin Dashboard Search (Users, Activity, Logs + SQLi safety)
    adm_user, _adm_email, adm_pwd = seeded_users["creds"]["admin"]
    adm_login = _login_user(client, adm_user, adm_pwd)
    assert adm_login.status_code == 200

    users_search = client.get(f"/api/admin/users?search={u_name}")
    assert users_search.status_code == 200
    assert any(u["username"] == u_name for u in users_search.json()["users"])

    sqli_search = client.get("/api/admin/users", params={"search": "' OR '1'='1"})
    assert sqli_search.status_code == 200
    assert sqli_search.json()["users"] == []

    act_search = client.get("/api/admin/monitoring/activity", params={"search": u_name})
    assert act_search.status_code == 200
    assert len(act_search.json()["activities"]) >= 1

    logs_search = client.get("/api/admin/monitoring/logs", params={"search": "NEW_DEVICE_LOGIN"})
    assert logs_search.status_code == 200
    assert any(log["event_type"] == "NEW_DEVICE_LOGIN" for log in logs_search.json()["logs"])


