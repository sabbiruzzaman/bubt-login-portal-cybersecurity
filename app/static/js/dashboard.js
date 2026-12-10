"use strict";

document.addEventListener("DOMContentLoaded", function () {
  const {
    apiFetch,
    clearEl,
    createCell,
    createPill,
    createPillCell,
    createUserAgentCell,
    formatUtc,
    initPasswordToggles,
    showBanner,
    updatePasswordPolicyChecklist,
  } = window.AegisUI;

  initPasswordToggles();

  const root = document.getElementById("dashboard-root");
  const userRole = root ? root.getAttribute("data-role") : "analyst";
  const feedback = document.getElementById("global-feedback");
  const sidebar = document.getElementById("sidebar");
  const sectionTitle = document.getElementById("section-title");

  const sectionNames = {
    overview: "Security Overview",
    monitoring: "Security Monitoring & Audit Logs",
    sessions: "Active Sessions",
    users: "User Management",
    security: "Account Security & MFA",
  };

  let currentActivityFilter = "all";
  let activitySearch = "";
  let logsSearch = "";
  let usersSearch = "";
  let activityPage = 1;
  let logsPage = 1;
  const PAGE_SIZE = 10;

  function renderPaginationBar(prefix, pagination) {
    const infoEl = document.getElementById(`${prefix}-page-info`);
    const numEl = document.getElementById(`${prefix}-page-num`);
    const prevBtn = document.getElementById(`${prefix}-prev-btn`);
    const nextBtn = document.getElementById(`${prefix}-next-btn`);
    if (!infoEl || !numEl || !prevBtn || !nextBtn || !pagination) return;

    const { page, page_size, total_items, total_pages } = pagination;
    const start = total_items === 0 ? 0 : (page - 1) * page_size + 1;
    const end = Math.min(total_items, page * page_size);
    infoEl.textContent = `Showing ${start}-${end} of ${total_items}`;
    numEl.textContent = `Page ${page} of ${total_pages}`;
    prevBtn.disabled = page <= 1;
    nextBtn.disabled = page >= total_pages;
  }

  document.getElementById("mobile-menu-btn").addEventListener("click", function () {
    sidebar.classList.toggle("open");
  });

  document.querySelectorAll(".nav-item[data-section]").forEach((btn) => {
    btn.addEventListener("click", function () {
      const target = btn.getAttribute("data-section");
      document.querySelectorAll(".nav-item").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      document.querySelectorAll(".dash-section").forEach((sec) => sec.classList.add("hidden"));
      const secEl = document.getElementById(`sec-${target}`);
      if (secEl) secEl.classList.remove("hidden");
      sectionTitle.textContent = sectionNames[target] || "Dashboard";
      sidebar.classList.remove("open");
    });
  });

  function severityVariant(sev) {
    if (sev === "CRITICAL" || sev === "HIGH") return "danger";
    if (sev === "WARNING") return "warning";
    return "cyan";
  }

  async function loadOverview() {
    const data = await apiFetch("/api/admin/overview");
    const m = data.metrics;
    document.getElementById("kpi-total-users").textContent = String(m.total_users);
    document.getElementById("kpi-users-sub").textContent =
      `Active: ${m.active_users} | Locked: ${m.locked_accounts} | MFA: ${m.mfa_adoption_percent}%`;
    document.getElementById("kpi-active-sessions").textContent = String(m.active_sessions);
    document.getElementById("kpi-failed-logins").textContent = String(m.failed_logins_24h);
    document.getElementById("kpi-failed-total").textContent = `Total recorded: ${m.total_failed_logins}`;
    document.getElementById("kpi-success-logins").textContent = String(m.successful_logins_24h);
    document.getElementById("kpi-success-total").textContent = `Total recorded: ${m.total_successful_logins}`;
    document.getElementById("kpi-alerts").textContent = String(m.security_alerts_24h);
    document.getElementById("kpi-suspicious-ips").textContent =
      `Suspicious IPs: ${m.suspicious_ips_count} | Unusual: ${m.unusual_logins_24h}`;

    const st = data.account_security_status;
    document.getElementById("posture-score").textContent = `${st.security_score}%`;
    const mfaPill = document.getElementById("posture-mfa-pill");
    mfaPill.className = `pill pill-${st.mfa_enabled ? "success" : "warning"}`;
    mfaPill.textContent = st.mfa_enabled ? "MFA Enabled" : "MFA Disabled";
    document.getElementById("posture-meta").textContent =
      `Active sessions: ${st.active_sessions} | Failed (24h): ${st.recent_failed_attempts_24h}`;

    const recsList = document.getElementById("posture-recs");
    clearEl(recsList);
    if (st.recommendations.length === 0) {
      const li = document.createElement("li");
      li.textContent = "All recommended account security controls are active.";
      recsList.appendChild(li);
    } else {
      st.recommendations.forEach((rec) => {
        const li = document.createElement("li");
        li.textContent = rec;
        recsList.appendChild(li);
      });
    }

    syncMfaSection(st.mfa_enabled);
  }

  function syncMfaSection(mfaEnabled) {
    const badge = document.getElementById("mfa-status-badge");
    badge.className = `pill pill-${mfaEnabled ? "success" : "warning"}`;
    badge.textContent = mfaEnabled ? "Enabled (TOTP)" : "Not Enabled";
    document.getElementById("mfa-setup-area").classList.toggle("hidden", mfaEnabled);
    document.getElementById("mfa-disable-panel").classList.toggle("hidden", !mfaEnabled);
    if (mfaEnabled) {
      document.getElementById("mfa-qr-panel").classList.add("hidden");
    }
  }

  async function loadAlerts() {
    const data = await apiFetch("/api/admin/monitoring/alerts?limit=15");
    const tbody = document.getElementById("alerts-tbody");
    clearEl(tbody);
    if (data.alerts.length === 0) {
      const tr = document.createElement("tr");
      const td = createCell("No security alerts recorded.");
      td.colSpan = 4;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }
    data.alerts.forEach((a) => {
      const tr = document.createElement("tr");
      tr.appendChild(createPillCell(a.severity, severityVariant(a.severity)));
      tr.appendChild(createCell(a.event_type, "mono"));
      tr.appendChild(createCell(a.ip_address, "mono"));
      tr.appendChild(createCell(formatUtc(a.created_at), "mono"));
      tbody.appendChild(tr);
    });
  }

  async function loadActivities() {
    let url = `/api/admin/monitoring/activity?page=${activityPage}&page_size=${PAGE_SIZE}`;
    if (currentActivityFilter === "failed") url += "&success=false";
    if (currentActivityFilter === "success") url += "&success=true";
    if (currentActivityFilter === "unusual") url += "&unusual_only=true";
    if (activitySearch) url += `&search=${encodeURIComponent(activitySearch)}`;

    const data = await apiFetch(url);
    if (data.pagination) {
      activityPage = data.pagination.page;
      renderPaginationBar("activity", data.pagination);
    }
    const tbody = document.getElementById("activity-tbody");
    clearEl(tbody);
    if (data.activities.length === 0) {
      const tr = document.createElement("tr");
      const td = createCell("No matching login activity.");
      td.colSpan = 7;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }
    data.activities.forEach((act) => {
      const tr = document.createElement("tr");
      tr.appendChild(createCell(formatUtc(act.created_at), "mono"));
      tr.appendChild(createCell(act.username_attempted));
      tr.appendChild(createPillCell(act.success ? "SUCCESS" : "FAILED", act.success ? "success" : "danger"));
      tr.appendChild(createCell(act.failure_reason || "-", "mono"));
      tr.appendChild(createCell(act.ip_address, "mono"));
      tr.appendChild(createCell(act.mfa_used ? "Yes" : "No"));
      tr.appendChild(createPillCell(act.is_unusual ? "UNUSUAL" : "Normal", act.is_unusual ? "warning" : "cyan"));
      tbody.appendChild(tr);
    });
  }

  async function loadSuspiciousIps() {
    const data = await apiFetch("/api/admin/monitoring/suspicious-ips");
    const tbody = document.getElementById("suspicious-ips-tbody");
    clearEl(tbody);
    if (data.suspicious_ips.length === 0) {
      const tr = document.createElement("tr");
      const td = createCell("No suspicious IP addresses detected in the last 24h.");
      td.colSpan = 6;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }
    data.suspicious_ips.forEach((item) => {
      const tr = document.createElement("tr");
      tr.appendChild(createCell(item.ip_address, "mono"));
      tr.appendChild(
        createPillCell(
          item.risk_level,
          item.risk_level === "CRITICAL" || item.risk_level === "HIGH" ? "danger" : "warning"
        )
      );
      tr.appendChild(createCell(`${item.risk_score}/100`));
      tr.appendChild(createCell(item.failed_attempts));
      tr.appendChild(createCell(item.security_alerts));
      tr.appendChild(createCell(formatUtc(item.last_seen), "mono"));
      tbody.appendChild(tr);
    });
  }

  async function loadLogs() {
    const sev = document.getElementById("log-severity-filter").value;
    let url = `/api/admin/monitoring/logs?page=${logsPage}&page_size=${PAGE_SIZE}`;
    if (sev) url += `&severity=${encodeURIComponent(sev)}`;
    if (logsSearch) url += `&search=${encodeURIComponent(logsSearch)}`;
    const data = await apiFetch(url);
    if (data.pagination) {
      logsPage = data.pagination.page;
      renderPaginationBar("logs", data.pagination);
    }
    const tbody = document.getElementById("logs-tbody");
    clearEl(tbody);
    if (data.logs.length === 0) {
      const tr = document.createElement("tr");
      const td = createCell("No matching security logs.");
      td.colSpan = 7;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }
    data.logs.forEach((l) => {
      const tr = document.createElement("tr");
      tr.appendChild(createCell(formatUtc(l.created_at), "mono"));
      tr.appendChild(createPillCell(l.severity, severityVariant(l.severity)));
      tr.appendChild(createCell(l.event_type, "mono"));
      tr.appendChild(createCell(l.actor_username || "-"));
      tr.appendChild(createCell(l.ip_address, "mono"));
      tr.appendChild(createCell(l.resource, "mono"));
      tr.appendChild(createCell(l.message));
      tbody.appendChild(tr);
    });
  }

  async function loadSessions() {
    const data = await apiFetch("/api/admin/sessions");
    const tbody = document.getElementById("sessions-tbody");
    clearEl(tbody);
    data.sessions.forEach((s) => {
      const tr = document.createElement("tr");
      tr.appendChild(createCell(s.id, "mono"));
      tr.appendChild(createCell(s.is_current ? `${s.username} (Current)` : s.username));
      tr.appendChild(createPillCell(s.role, "cyan"));
      tr.appendChild(createCell(s.ip_address, "mono"));
      tr.appendChild(createUserAgentCell(s.user_agent));
      tr.appendChild(createCell(s.mfa_verified ? "Verified" : "No"));
      tr.appendChild(createCell(s.remember_me ? "7d" : "Standard"));
      tr.appendChild(createCell(formatUtc(s.last_seen_at), "mono"));
      tr.appendChild(createCell(formatUtc(s.expires_at), "mono"));

      const actionTd = document.createElement("td");
      if (userRole === "admin") {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "btn btn-danger btn-sm";
        btn.textContent = "Revoke";
        btn.addEventListener("click", async () => {
          try {
            await apiFetch(`/api/admin/sessions/${s.id}`, { method: "DELETE" });
            showBanner(feedback, `Session ${s.id} revoked.`, "success");
            await loadAll();
          } catch (err) {
            showBanner(feedback, err.message, "error");
          }
        });
        actionTd.appendChild(btn);
      } else {
        actionTd.textContent = "Read-only";
      }
      tr.appendChild(actionTd);
      tbody.appendChild(tr);
    });
  }

  async function loadUsers() {
    if (userRole !== "admin") return;
    const url = usersSearch
      ? `/api/admin/users?search=${encodeURIComponent(usersSearch)}`
      : "/api/admin/users";
    const data = await apiFetch(url);
    const tbody = document.getElementById("users-tbody");
    clearEl(tbody);
    if (data.users.length === 0) {
      const tr = document.createElement("tr");
      const td = createCell("No matching users found.");
      td.colSpan = 9;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    data.users.forEach((u) => {
      const tr = document.createElement("tr");
      tr.appendChild(createCell(u.id, "mono"));
      tr.appendChild(createCell(u.username));
      tr.appendChild(createCell(u.email));

      const roleTd = document.createElement("td");
      const roleSelect = document.createElement("select");
      roleSelect.className = "form-select";
      roleSelect.setAttribute("aria-label", `Role for ${u.username}`);
      ["user", "analyst", "admin"].forEach((r) => {
        const opt = document.createElement("option");
        opt.value = r;
        opt.textContent = r;
        if (r === u.role) opt.selected = true;
        roleSelect.appendChild(opt);
      });
      roleSelect.addEventListener("change", async () => {
        try {
          await apiFetch(`/api/admin/users/${u.id}`, {
            method: "PATCH",
            body: JSON.stringify({ role: roleSelect.value }),
          });
          showBanner(feedback, `Updated role for ${u.username} to ${roleSelect.value}.`, "success");
          await loadAll();
        } catch (err) {
          showBanner(feedback, err.message, "error");
          await loadUsers();
        }
      });
      roleTd.appendChild(roleSelect);
      tr.appendChild(roleTd);

      let statusText = u.is_active ? "Active" : "Disabled";
      let statusVar = u.is_active ? "success" : "danger";
      if (u.is_locked) {
        statusText = "Locked";
        statusVar = "warning";
      }
      tr.appendChild(createPillCell(statusText, statusVar));
      tr.appendChild(createPillCell(u.mfa_enabled ? "Enabled" : "Off", u.mfa_enabled ? "success" : "warning"));
      tr.appendChild(createCell(u.failed_login_attempts));
      tr.appendChild(createCell(u.active_sessions));

      const actTd = document.createElement("td");
      const bar = document.createElement("div");
      bar.className = "filter-bar";

      if (u.is_locked) {
        const unlockBtn = document.createElement("button");
        unlockBtn.type = "button";
        unlockBtn.className = "btn btn-secondary btn-sm";
        unlockBtn.textContent = "Unlock";
        unlockBtn.addEventListener("click", async () => {
          try {
            await apiFetch(`/api/admin/users/${u.id}`, {
              method: "PATCH",
              body: JSON.stringify({ unlock_account: true }),
            });
            showBanner(feedback, `Unlocked ${u.username}.`, "success");
            await loadAll();
          } catch (err) {
            showBanner(feedback, err.message, "error");
          }
        });
        bar.appendChild(unlockBtn);
      }

      const toggleBtn = document.createElement("button");
      toggleBtn.type = "button";
      toggleBtn.className = `btn btn-sm ${u.is_active ? "btn-danger" : "btn-secondary"}`;
      toggleBtn.textContent = u.is_active ? "Deactivate" : "Activate";
      toggleBtn.addEventListener("click", async () => {
        try {
          await apiFetch(`/api/admin/users/${u.id}`, {
            method: "PATCH",
            body: JSON.stringify({ is_active: !u.is_active }),
          });
          showBanner(feedback, `Updated status for ${u.username}.`, "success");
          await loadAll();
        } catch (err) {
          showBanner(feedback, err.message, "error");
        }
      });
      bar.appendChild(toggleBtn);

      if (!u.is_self) {
        const deleteBtn = document.createElement("button");
        deleteBtn.type = "button";
        deleteBtn.className = "btn btn-danger btn-sm";
        deleteBtn.textContent = "Delete";
        deleteBtn.addEventListener("click", async () => {
          const confirmed = window.confirm(
            `Permanently delete user '${u.username}'? Active sessions will be terminated while security audit logs are preserved.`
          );
          if (!confirmed) return;
          try {
            await apiFetch(`/api/admin/users/${u.id}`, { method: "DELETE" });
            showBanner(feedback, `Deleted user ${u.username}.`, "success");
            await loadAll();
          } catch (err) {
            showBanner(feedback, err.message, "error");
          }
        });
        bar.appendChild(deleteBtn);
      }

      actTd.appendChild(bar);
      tr.appendChild(actTd);

      tbody.appendChild(tr);
    });
  }

  async function loadRoleRequests() {
    if (userRole !== "admin") return;
    const tbody = document.getElementById("role-requests-tbody");
    if (!tbody) return;
    const data = await apiFetch("/api/admin/role-requests?status_filter=pending");
    clearEl(tbody);
    if (data.requests.length === 0) {
      const tr = document.createElement("tr");
      const td = createCell("No pending role approval requests.");
      td.colSpan = 7;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    data.requests.forEach((r) => {
      const tr = document.createElement("tr");
      tr.appendChild(createCell(r.id, "mono"));
      tr.appendChild(createCell(r.username));
      tr.appendChild(createPillCell(r.current_role, "cyan"));
      tr.appendChild(createPillCell(r.requested_role, "warning"));
      tr.appendChild(createCell(r.reason || "-"));
      tr.appendChild(createCell(formatUtc(r.created_at), "mono"));

      const actTd = document.createElement("td");
      const bar = document.createElement("div");
      bar.className = "filter-bar";

      const approveBtn = document.createElement("button");
      approveBtn.type = "button";
      approveBtn.className = "btn btn-primary btn-sm";
      approveBtn.textContent = "Approve";
      approveBtn.addEventListener("click", async () => {
        try {
          await apiFetch(`/api/admin/role-requests/${r.id}/approve`, { method: "POST" });
          showBanner(feedback, `Approved ${r.requested_role} access for ${r.username}.`, "success");
          await loadAll();
        } catch (err) {
          showBanner(feedback, err.message, "error");
        }
      });

      const rejectBtn = document.createElement("button");
      rejectBtn.type = "button";
      rejectBtn.className = "btn btn-danger btn-sm";
      rejectBtn.textContent = "Reject";
      rejectBtn.addEventListener("click", async () => {
        try {
          await apiFetch(`/api/admin/role-requests/${r.id}/reject`, { method: "POST" });
          showBanner(feedback, `Rejected role request for ${r.username}.`, "warning");
          await loadAll();
        } catch (err) {
          showBanner(feedback, err.message, "error");
        }
      });

      bar.appendChild(approveBtn);
      bar.appendChild(rejectBtn);
      actTd.appendChild(bar);
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    });
  }

  async function loadAll() {
    try {
      await Promise.all([
        loadOverview(),
        loadAlerts(),
        loadActivities(),
        loadSuspiciousIps(),
        loadLogs(),
        loadSessions(),
        loadUsers(),
        loadRoleRequests(),
      ]);
    } catch (err) {
      showBanner(feedback, err.message || "Failed to load dashboard telemetry.", "error");
    }
  }

  document.querySelectorAll(".activity-filter").forEach((btn) => {
    btn.addEventListener("click", async () => {
      document.querySelectorAll(".activity-filter").forEach((b) => b.classList.remove("is-active"));
      btn.classList.add("is-active");
      currentActivityFilter = btn.getAttribute("data-filter") || "all";
      activityPage = 1;
      await loadActivities();
    });
  });

  document.getElementById("activity-prev-btn").addEventListener("click", async () => {
    if (activityPage > 1) {
      activityPage -= 1;
      await loadActivities();
    }
  });
  document.getElementById("activity-next-btn").addEventListener("click", async () => {
    activityPage += 1;
    await loadActivities();
  });

  document.getElementById("log-severity-filter").addEventListener("change", async () => {
    logsPage = 1;
    await loadLogs();
  });
  document.getElementById("logs-prev-btn").addEventListener("click", async () => {
    if (logsPage > 1) {
      logsPage -= 1;
      await loadLogs();
    }
  });
  document.getElementById("logs-next-btn").addEventListener("click", async () => {
    logsPage += 1;
    await loadLogs();
  });
  let searchTimer = null;
  function bindDebouncedSearch(inputId, setter, loader) {
    const el = document.getElementById(inputId);
    if (!el) return;
    el.addEventListener("input", () => {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(() => {
        setter(el.value.trim());
        loader();
      }, 220);
    });
  }

  bindDebouncedSearch(
    "activity-search-input",
    (val) => {
      activitySearch = val;
      activityPage = 1;
    },
    loadActivities
  );
  bindDebouncedSearch(
    "logs-search-input",
    (val) => {
      logsSearch = val;
      logsPage = 1;
    },
    loadLogs
  );
  bindDebouncedSearch(
    "users-search-input",
    (val) => {
      usersSearch = val;
    },
    loadUsers
  );

  document.getElementById("refresh-btn").addEventListener("click", () => {
    window.location.reload();
  });

  // Logout action
  document.getElementById("logout-btn").addEventListener("click", async () => {
    await apiFetch("/api/auth/logout", { method: "POST" });
    window.location.assign("/login");
  });

  // MFA Setup / Confirm / Disable
  document.getElementById("start-mfa-setup-btn").addEventListener("click", async () => {
    try {
      const data = await apiFetch("/api/auth/mfa/setup", { method: "POST" });
      document.getElementById("mfa-qr-img").src = data.qr_data_uri;
      document.getElementById("mfa-manual-secret").textContent = data.manual_secret;
      document.getElementById("mfa-qr-panel").classList.remove("hidden");
    } catch (err) {
      showBanner(feedback, err.message, "error");
    }
  });

  document.getElementById("mfa-confirm-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const code = document.getElementById("mfa-confirm-code").value.trim();
      await apiFetch("/api/auth/mfa/confirm", {
        method: "POST",
        body: JSON.stringify({ code }),
      });
      document.getElementById("mfa-confirm-code").value = "";
      showBanner(feedback, "TOTP MFA has been enabled on your account.", "success");
      await loadAll();
    } catch (err) {
      showBanner(feedback, err.message, "error");
    }
  });

  document.getElementById("mfa-disable-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const current_password = document.getElementById("disable-mfa-password").value;
      const code = document.getElementById("disable-mfa-code").value.trim();
      await apiFetch("/api/auth/mfa/disable", {
        method: "POST",
        body: JSON.stringify({ current_password, code }),
      });
      e.target.reset();
      showBanner(feedback, "TOTP MFA has been disabled.", "warning");
      await loadAll();
    } catch (err) {
      showBanner(feedback, err.message, "error");
    }
  });

  document.getElementById("change-password-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const current_password = document.getElementById("current-password").value;
      const new_password = document.getElementById("new-password").value;
      if (new_password === current_password) {
        showBanner(feedback, "New password must be different from your current password.", "error");
        return;
      }
      await apiFetch("/api/auth/password", {
        method: "POST",
        body: JSON.stringify({ current_password, new_password }),
      });
      e.target.reset();
      showBanner(feedback, "Password updated and other sessions invalidated.", "success");
      await loadAll();
    } catch (err) {
      showBanner(feedback, err.message, "error");
    }
  });

  // Create User Modal (Admin only)
  const modal = document.getElementById("create-user-modal");
  if (modal) {
    const errEl = document.getElementById("create-user-error");
    const createForm = document.getElementById("create-user-form");
    const newUsernameEl = document.getElementById("new-username");
    const newPwdEl = document.getElementById("new-user-password");
    const policyListEl = document.getElementById("create-password-policy");

    const syncPolicy = () =>
      updatePasswordPolicyChecklist(newPwdEl.value, newUsernameEl.value, policyListEl);

    newPwdEl.addEventListener("input", syncPolicy);
    newUsernameEl.addEventListener("input", syncPolicy);

    document.getElementById("open-create-user-btn").addEventListener("click", () => {
      errEl.classList.add("hidden");
      createForm.reset();
      newPwdEl.type = "password";
      syncPolicy();
      modal.classList.remove("hidden");
    });
    document.getElementById("close-create-user-btn").addEventListener("click", () => {
      modal.classList.add("hidden");
    });
    createForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      errEl.classList.add("hidden");
      try {
        await apiFetch("/api/admin/users", {
          method: "POST",
          body: JSON.stringify({
            username: document.getElementById("new-username").value.trim(),
            email: document.getElementById("new-email").value.trim(),
            display_name: document.getElementById("new-display-name").value.trim(),
            role: document.getElementById("new-role").value,
            password: document.getElementById("new-user-password").value,
          }),
        });
        e.target.reset();
        modal.classList.add("hidden");
        showBanner(feedback, "New user account created.", "success");
        await loadAll();
      } catch (err) {
        showBanner(errEl, err.message, "error");
      }
    });
  }

  const clearLogsBtn = document.getElementById("clear-logs-btn");
  if (clearLogsBtn) {
    clearLogsBtn.addEventListener("click", async () => {
      const confirmed = window.confirm(
        "Reset all security logs, alerts, suspicious IPs, and login activity counters to 0? An INFO audit entry (LOGS_CLEARED) will be recorded."
      );
      if (!confirmed) return;
      try {
        const res = await apiFetch("/api/admin/monitoring/logs", { method: "DELETE" });
        showBanner(
          feedback,
          `Cleared ${res.cleared_logs} security log(s) and ${res.cleared_activity} login activity record(s).`,
          "info"
        );
        await loadAll();
      } catch (err) {
        showBanner(feedback, err.message, "error");
      }
    });
  }

  loadAll();
});
