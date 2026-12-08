"use strict";

document.addEventListener("DOMContentLoaded", function () {
  const { apiFetch, showBanner, hideBanner } = window.AegisUI;

  const loginForm = document.getElementById("login-form");
  const mfaForm = document.getElementById("mfa-form");
  const identifierInput = document.getElementById("identifier");
  const passwordInput = document.getElementById("password");
  const rememberInput = document.getElementById("remember_me");
  const toggleBtn = document.getElementById("toggle-password");
  const eyeOpen = document.getElementById("eye-open");
  const eyeClosed = document.getElementById("eye-closed");

  const loginSubmit = document.getElementById("login-submit");
  const loginSpinner = document.getElementById("login-spinner");
  const loginBtnLabel = document.getElementById("login-btn-label");

  const totpInput = document.getElementById("totp-code");
  const mfaSubmit = document.getElementById("mfa-submit");
  const mfaSpinner = document.getElementById("mfa-spinner");
  const mfaBackBtn = document.getElementById("mfa-back-btn");

  const alertBox = document.getElementById("auth-alert");
  const infoBox = document.getElementById("auth-info");
  const idError = document.getElementById("identifier-error");
  const pwdError = document.getElementById("password-error");
  const totpError = document.getElementById("totp-error");

  function setFieldError(el, msg) {
    if (msg) {
      el.textContent = msg;
      el.classList.remove("hidden");
    } else {
      el.textContent = "";
      el.classList.add("hidden");
    }
  }

  function setLoginLoading(loading) {
    loginSubmit.disabled = loading;
    loginSpinner.classList.toggle("hidden", !loading);
    loginBtnLabel.textContent = loading ? "Verifying Credentials..." : "Authenticate Securely";
  }

  function setMfaLoading(loading) {
    mfaSubmit.disabled = loading;
    mfaSpinner.classList.toggle("hidden", !loading);
  }

  // Show / Hide Password toggle
  toggleBtn.addEventListener("click", function () {
    const isPassword = passwordInput.type === "password";
    passwordInput.type = isPassword ? "text" : "password";
    toggleBtn.setAttribute("aria-pressed", String(isPassword));
    toggleBtn.setAttribute("aria-label", isPassword ? "Hide password" : "Show password");
    eyeOpen.classList.toggle("hidden", isPassword);
    eyeClosed.classList.toggle("hidden", !isPassword);
  });

  loginForm.addEventListener("submit", async function (e) {
    e.preventDefault();
    hideBanner(alertBox);
    hideBanner(infoBox);
    setFieldError(idError, "");
    setFieldError(pwdError, "");

    const identifier = identifierInput.value.trim();
    const password = passwordInput.value;

    let valid = true;
    if (identifier.length < 3) {
      setFieldError(idError, "Please enter a valid username or email (at least 3 characters).");
      valid = false;
    }
    if (!password) {
      setFieldError(pwdError, "Password is required.");
      valid = false;
    }
    if (!valid) return;

    setLoginLoading(true);
    try {
      const nextUrl = loginForm.getAttribute("data-next-url") || "/dashboard";
      const result = await apiFetch("/api/auth/login", {
        method: "POST",
        skipAuthRedirect: true,
        body: JSON.stringify({
          identifier,
          password,
          remember_me: Boolean(rememberInput.checked),
          next_url: nextUrl,
        }),
      });

      if (result.status === "mfa_required") {
        passwordInput.value = "";
        loginForm.classList.add("hidden");
        mfaForm.classList.remove("hidden");
        showBanner(infoBox, result.message || "Enter your 6-digit authenticator code.", "info");
        totpInput.focus();
        return;
      }

      if (result.status === "authenticated" && result.redirect_to) {
        window.location.assign(result.redirect_to);
      }
    } catch (err) {
      showBanner(alertBox, err.message || "Authentication failed.", "error");
    } finally {
      setLoginLoading(false);
    }
  });

  mfaForm.addEventListener("submit", async function (e) {
    e.preventDefault();
    hideBanner(alertBox);
    setFieldError(totpError, "");

    const code = totpInput.value.trim();
    if (!/^\d{6}$/.test(code)) {
      setFieldError(totpError, "Enter a valid 6-digit numeric authenticator code.");
      return;
    }

    setMfaLoading(true);
    try {
      const nextUrl = loginForm.getAttribute("data-next-url") || "/dashboard";
      const result = await apiFetch("/api/auth/mfa/verify", {
        method: "POST",
        skipAuthRedirect: true,
        body: JSON.stringify({ code, next_url: nextUrl }),
      });
      if (result.status === "authenticated" && result.redirect_to) {
        window.location.assign(result.redirect_to);
      }
    } catch (err) {
      showBanner(alertBox, err.message || "Invalid authentication code.", "error");
    } finally {
      setMfaLoading(false);
    }
  });

  mfaBackBtn.addEventListener("click", function () {
    totpInput.value = "";
    setFieldError(totpError, "");
    hideBanner(alertBox);
    hideBanner(infoBox);
    mfaForm.classList.add("hidden");
    loginForm.classList.remove("hidden");
  });
});
