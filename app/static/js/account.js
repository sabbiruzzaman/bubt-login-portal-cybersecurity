"use strict";

document.addEventListener("DOMContentLoaded", function () {
  const {
    apiFetch,
    clearEl,
    createCell,
    createPillCell,
    createUserAgentCell,
    formatUtc,
    initPasswordToggles,
    showBanner,
  } = window.AegisUI;
  initPasswordToggles();
  const feedback = document.getElementById("account-feedback");

  async function loadAccount() {
    const data = await apiFetch("/api/account/profile");
    const u = data.user;
    const st = data.security_status;

    document.getElementById("prof-display").value = u.display_name;
    document.getElementById("prof-email").value = u.email;
    document.getElementById("acct-score").textContent = `${st.security_score}%`;
    document.getElementById("acct-meta").textContent =
      `Active sessions: ${st.active_sessions} | Failed (24h): ${st.recent_failed_attempts_24h}`;

    const pill = document.getElementById("acct-mfa-pill");
    pill.className = `pill pill-${st.mfa_enabled ? "success" : "warning"}`;
    pill.textContent = st.mfa_enabled ? "MFA Enabled" : "MFA Disabled";

    document.getElementById("acct-mfa-setup-area").classList.toggle("hidden", st.mfa_enabled);
    document.getElementById("acct-mfa-disable-panel").classList.toggle("hidden", !st.mfa_enabled);
    if (st.mfa_enabled) {
      document.getElementById("acct-mfa-qr-panel").classList.add("hidden");
    }

    const recs = document.getElementById("acct-recs");
    clearEl(recs);
    if (st.recommendations.length === 0) {
      const li = document.createElement("li");
      li.textContent = "All recommended security controls are active.";
      recs.appendChild(li);
    } else {
      st.recommendations.forEach((r) => {
        const li = document.createElement("li");
        li.textContent = r;
        recs.appendChild(li);
      });
    }

    const sessData = await apiFetch("/api/account/sessions");
    const sessBody = document.getElementById("acct-sessions-tbody");
    clearEl(sessBody);
    sessData.sessions.forEach((s) => {
      const tr = document.createElement("tr");
      tr.appendChild(createCell(s.is_current ? `${s.id} (Current)` : s.id, "mono"));
      tr.appendChild(createCell(s.ip_address, "mono"));
      tr.appendChild(createUserAgentCell(s.user_agent));
      tr.appendChild(createCell(formatUtc(s.last_seen_at), "mono"));
      tr.appendChild(createCell(formatUtc(s.expires_at), "mono"));
      const td = document.createElement("td");
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-danger btn-sm";
      btn.textContent = "Revoke";
      btn.addEventListener("click", async () => {
        try {
          await apiFetch(`/api/account/sessions/${s.id}`, { method: "DELETE" });
          showBanner(feedback, `Session ${s.id} revoked.`, "success");
          await loadAccount();
        } catch (err) {
          showBanner(feedback, err.message, "error");
        }
      });
      td.appendChild(btn);
      tr.appendChild(td);
      sessBody.appendChild(tr);
    });

    const actData = await apiFetch("/api/account/activity");
    const actBody = document.getElementById("acct-activity-tbody");
    clearEl(actBody);
    actData.activities.forEach((a) => {
      const tr = document.createElement("tr");
      tr.appendChild(createCell(formatUtc(a.created_at), "mono"));
      tr.appendChild(createPillCell(a.success ? "SUCCESS" : "FAILED", a.success ? "success" : "danger"));
      tr.appendChild(createCell(a.ip_address, "mono"));
      tr.appendChild(createCell(a.mfa_used ? "Yes" : "No"));
      tr.appendChild(createPillCell(a.is_unusual ? "UNUSUAL" : "Normal", a.is_unusual ? "warning" : "cyan"));
      actBody.appendChild(tr);
    });

    const notifData = await apiFetch("/api/account/notifications");
    const notifBody = document.getElementById("acct-notifications-tbody");
    clearEl(notifBody);
    if (notifData.notifications.length === 0) {
      const tr = document.createElement("tr");
      const td = createCell("No new device alerts recorded.");
      td.colSpan = 5;
      tr.appendChild(td);
      notifBody.appendChild(tr);
    } else {
      notifData.notifications.forEach((n) => {
        const tr = document.createElement("tr");
        tr.appendChild(createCell(formatUtc(n.created_at), "mono"));
        tr.appendChild(createPillCell(`${n.channel.toUpperCase()} (${n.dispatched_via})`, "warning"));
        tr.appendChild(createCell(n.message));
        tr.appendChild(createCell(n.ip_address, "mono"));
        tr.appendChild(createUserAgentCell(n.device_info));
        notifBody.appendChild(tr);
      });
    }

    const reqData = await apiFetch("/api/account/role-requests");
    const reqBody = document.getElementById("acct-role-requests-tbody");
    clearEl(reqBody);
    if (reqData.requests.length === 0) {
      const tr = document.createElement("tr");
      const td = createCell("No role upgrade requests submitted.");
      td.colSpan = 4;
      tr.appendChild(td);
      reqBody.appendChild(tr);
    } else {
      reqData.requests.forEach((r) => {
        const tr = document.createElement("tr");
        tr.appendChild(createPillCell(r.requested_role, "cyan"));
        const stVar = r.status === "approved" ? "success" : r.status === "rejected" ? "danger" : "warning";
        tr.appendChild(createPillCell(r.status.toUpperCase(), stVar));
        tr.appendChild(createCell(r.reason || "-"));
        tr.appendChild(createCell(formatUtc(r.created_at), "mono"));
        reqBody.appendChild(tr);
      });
    }
  }

  document.getElementById("role-request-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await apiFetch("/api/account/role-requests", {
        method: "POST",
        body: JSON.stringify({
          requested_role: document.getElementById("req-role-select").value,
          reason: document.getElementById("req-role-reason").value.trim(),
        }),
      });
      e.target.reset();
      showBanner(feedback, "Access upgrade request submitted for Administrator approval.", "success");
      await loadAccount();
    } catch (err) {
      showBanner(feedback, err.message, "error");
    }
  });

  document.getElementById("profile-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await apiFetch("/api/account/profile", {
        method: "PATCH",
        body: JSON.stringify({
          display_name: document.getElementById("prof-display").value.trim(),
          email: document.getElementById("prof-email").value.trim(),
        }),
      });
      showBanner(feedback, "Profile updated.", "success");
      await loadAccount();
    } catch (err) {
      showBanner(feedback, err.message, "error");
    }
  });

  document.getElementById("acct-start-mfa-btn").addEventListener("click", async () => {
    try {
      const data = await apiFetch("/api/auth/mfa/setup", { method: "POST" });
      document.getElementById("acct-mfa-qr-img").src = data.qr_data_uri;
      document.getElementById("acct-mfa-secret").textContent = data.manual_secret;
      document.getElementById("acct-mfa-qr-panel").classList.remove("hidden");
    } catch (err) {
      showBanner(feedback, err.message, "error");
    }
  });

  document.getElementById("acct-mfa-confirm-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const code = document.getElementById("acct-mfa-code").value.trim();
      await apiFetch("/api/auth/mfa/confirm", { method: "POST", body: JSON.stringify({ code }) });
      document.getElementById("acct-mfa-code").value = "";
      showBanner(feedback, "TOTP MFA enabled.", "success");
      await loadAccount();
    } catch (err) {
      showBanner(feedback, err.message, "error");
    }
  });

  document.getElementById("acct-mfa-disable-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await apiFetch("/api/auth/mfa/disable", {
        method: "POST",
        body: JSON.stringify({
          current_password: document.getElementById("acct-disable-pwd").value,
          code: document.getElementById("acct-disable-code").value.trim(),
        }),
      });
      e.target.reset();
      showBanner(feedback, "TOTP MFA disabled.", "warning");
      await loadAccount();
    } catch (err) {
      showBanner(feedback, err.message, "error");
    }
  });

  document.getElementById("acct-password-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const current_password = document.getElementById("acct-cur-pwd").value;
      const new_password = document.getElementById("acct-new-pwd").value;
      if (new_password === current_password) {
        showBanner(feedback, "New password must be different from your current password.", "error");
        return;
      }
      await apiFetch("/api/auth/password", {
        method: "POST",
        body: JSON.stringify({
          current_password,
          new_password,
        }),
      });
      e.target.reset();
      showBanner(feedback, "Password updated and other sessions revoked.", "success");
      await loadAccount();
    } catch (err) {
      showBanner(feedback, err.message, "error");
    }
  });

  document.getElementById("logout-btn").addEventListener("click", async () => {
    await apiFetch("/api/auth/logout", { method: "POST" });
    window.location.assign("/login");
  });

  loadAccount();
});
