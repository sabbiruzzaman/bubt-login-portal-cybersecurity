"use strict";

/**
 * Safe shared client utilities:
 * - Reads CSRF token from <meta name="csrf-token"> (never localStorage)
 * - Uses strict DOM builders (textContent only, zero innerHTML) to prevent DOM XSS
 */
window.AegisUI = (function () {
  function getCsrfToken() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") || "" : "";
  }

  function setCsrfToken(token) {
    let meta = document.querySelector('meta[name="csrf-token"]');
    if (!meta) {
      meta = document.createElement("meta");
      meta.setAttribute("name", "csrf-token");
      document.head.appendChild(meta);
    }
    meta.setAttribute("content", token);
  }

  async function apiFetch(url, options = {}) {
    const method = (options.method || "GET").toUpperCase();
    const headers = new Headers(options.headers || {});
    if (options.body && !headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }
    if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
      headers.set("X-CSRF-Token", getCsrfToken());
    }

    const resp = await fetch(url, {
      ...options,
      method,
      headers,
      credentials: "same-origin",
    });

    let data = {};
    try {
      data = await resp.json();
    } catch (_err) {
      data = {};
    }

    if (resp.status === 401 && !options.skipAuthRedirect) {
      window.location.assign("/login");
      throw new Error("Session expired.");
    }
    if (!resp.ok) {
      throw new Error(data.detail || "Request failed.");
    }
    return data;
  }

  function clearEl(el) {
    while (el.firstChild) {
      el.removeChild(el.firstChild);
    }
  }

  function createCell(text, className = "") {
    const td = document.createElement("td");
    if (className) td.className = className;
    td.textContent = text === null || text === undefined ? "-" : String(text);
    return td;
  }

  function createPill(text, variant = "cyan") {
    const span = document.createElement("span");
    span.className = `pill pill-${variant}`;
    span.textContent = text;
    return span;
  }

  function createPillCell(text, variant = "cyan") {
    const td = document.createElement("td");
    td.appendChild(createPill(text, variant));
    return td;
  }

  function formatUtc(isoStr) {
    if (!isoStr) return "-";
    const d = new Date(isoStr);
    if (Number.isNaN(d.getTime())) return isoStr;
    return d.toISOString().replace("T", " ").slice(0, 19);
  }

  function formatUserAgent(ua) {
    if (!ua || ua === "unknown") return "Unknown";
    let browser = "";
    const edgeMatch = ua.match(/Edg\/(\d+)/);
    const oprMatch = ua.match(/OPR\/(\d+)/);
    const chromeMatch = ua.match(/Chrome\/(\d+)/);
    const firefoxMatch = ua.match(/Firefox\/(\d+)/);
    const safariMatch = ua.match(/Version\/(\d+).*Safari\//);

    if (edgeMatch) browser = `Edge ${edgeMatch[1]}`;
    else if (oprMatch) browser = `Opera ${oprMatch[1]}`;
    else if (chromeMatch) browser = `Chrome ${chromeMatch[1]}`;
    else if (firefoxMatch) browser = `Firefox ${firefoxMatch[1]}`;
    else if (safariMatch) browser = `Safari ${safariMatch[1]}`;
    else return ua.slice(0, 64);

    let os = "";
    if (/Windows NT/i.test(ua)) os = "Windows";
    else if (/Android/i.test(ua)) os = "Android";
    else if (/iPhone|iPad|iOS/i.test(ua)) os = "iOS";
    else if (/Mac OS X/i.test(ua)) os = "macOS";
    else if (/Linux/i.test(ua)) os = "Linux";

    return os ? `${browser} (${os})` : browser;
  }

  function createUserAgentCell(ua) {
    const td = createCell(formatUserAgent(ua));
    if (ua) td.title = ua;
    return td;
  }

  function showBanner(el, message, type = "info") {
    el.className = `alert alert-${type}`;
    el.textContent = message;
    el.classList.remove("hidden");
  }

  function hideBanner(el) {
    el.textContent = "";
    el.classList.add("hidden");
  }

  function initPasswordToggles() {
    document.querySelectorAll("[data-password-toggle]").forEach((btn) => {
      if (btn.dataset.bound === "true") return;
      btn.dataset.bound = "true";
      btn.addEventListener("click", function () {
        const targetId = btn.getAttribute("data-password-toggle");
        const input = targetId ? document.getElementById(targetId) : null;
        if (!input) return;
        const show = input.type === "password";
        input.type = show ? "text" : "password";
        btn.setAttribute("aria-pressed", String(show));
        btn.setAttribute("aria-label", show ? "Hide password" : "Show password");
        const openIcon = btn.querySelector(".icon-eye-open");
        const closedIcon = btn.querySelector(".icon-eye-closed");
        if (openIcon) openIcon.classList.toggle("hidden", show);
        if (closedIcon) closedIcon.classList.toggle("hidden", !show);
      });
    });
  }

  function updatePasswordPolicyChecklist(password, username, checklistEl) {
    if (!checklistEl) return;
    const uname = (username || "").trim().toLowerCase();
    const lowered = password.toLowerCase();
    const checks = {
      length: password.length >= 12 && password.length <= 128,
      upper: /[A-Z]/.test(password),
      lower: /[a-z]/.test(password),
      digit: /[0-9]/.test(password),
      symbol: /[!@#$%^&*()_\-+=\[\]{};:,.?/~`|\\]/.test(password),
      nouser: password.length > 0 && (uname.length < 3 || !lowered.includes(uname)),
    };
    checklistEl.querySelectorAll("[data-rule]").forEach((item) => {
      const rule = item.getAttribute("data-rule");
      item.classList.toggle("met", Boolean(checks[rule]));
    });
  }

  return {
    getCsrfToken,
    setCsrfToken,
    apiFetch,
    clearEl,
    createCell,
    createPill,
    createPillCell,
    formatUtc,
    formatUserAgent,
    createUserAgentCell,
    showBanner,
    hideBanner,
    initPasswordToggles,
    updatePasswordPolicyChecklist,
  };
})();
