"use strict";

document.addEventListener("DOMContentLoaded", function () {
  const { apiFetch, showBanner, hideBanner, initPasswordToggles, updatePasswordPolicyChecklist } = window.AegisUI;
  initPasswordToggles();

  const tabLogin = document.getElementById("tab-login");
  const tabRegister = document.getElementById("tab-register");
  const loginForm = document.getElementById("login-form");
  const mfaForm = document.getElementById("mfa-form");
  const registerForm = document.getElementById("register-form");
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

  const regUsername = document.getElementById("reg-username");
  const regEmail = document.getElementById("reg-email");
  const regDisplayName = document.getElementById("reg-display-name");
  const regRole = document.getElementById("reg-role");
  const regPassword = document.getElementById("reg-password");
  const regPolicyList = document.getElementById("reg-password-policy");
  const regSubmit = document.getElementById("reg-submit");
  const regSpinner = document.getElementById("reg-spinner");
  const regBtnLabel = document.getElementById("reg-btn-label");

  const alertBox = document.getElementById("auth-alert");
  const infoBox = document.getElementById("auth-info");
  const successBox = document.getElementById("auth-success");
  const idError = document.getElementById("identifier-error");
  const pwdError = document.getElementById("password-error");
  const totpError = document.getElementById("totp-error");

  const forgotForm = document.getElementById("forgot-form");
  const resetForm = document.getElementById("reset-form");
  const forgotEmailInput = document.getElementById("forgot-email");
  const resetTokenInput = document.getElementById("reset-token-input");
  const resetNewPwdInput = document.getElementById("reset-new-password");

  function switchAuthMode(mode) {
    hideBanner(alertBox);
    hideBanner(infoBox);
    hideBanner(successBox);
    const isRegister = mode === "register";
    const isForgot = mode === "forgot";
    const isReset = mode === "reset";
    const isLogin = mode === "login";

    tabLogin.classList.toggle("active", isLogin || isForgot || isReset);
    tabRegister.classList.toggle("active", isRegister);
    tabLogin.setAttribute("aria-selected", String(!isRegister));
    tabRegister.setAttribute("aria-selected", String(isRegister));

    mfaForm.classList.add("hidden");
    loginForm.classList.toggle("hidden", !isLogin);
    registerForm.classList.toggle("hidden", !isRegister);
    forgotForm.classList.toggle("hidden", !isForgot);
    resetForm.classList.toggle("hidden", !isReset);
    if (isRegister) {
      updatePasswordPolicyChecklist(regPassword.value, regUsername.value, regPolicyList);
    }
  }

  tabLogin.addEventListener("click", () => switchAuthMode("login"));
  tabRegister.addEventListener("click", () => switchAuthMode("register"));
  document.getElementById("open-forgot-btn").addEventListener("click", () => switchAuthMode("forgot"));
  document.getElementById("forgot-back-btn").addEventListener("click", () => switchAuthMode("login"));
  document.getElementById("open-reset-btn").addEventListener("click", () => switchAuthMode("reset"));
  document.getElementById("reset-back-btn").addEventListener("click", () => switchAuthMode("login"));

  const urlResetToken = new URLSearchParams(window.location.search).get("reset_token");
  if (urlResetToken) {
    resetTokenInput.value = urlResetToken.trim();
    switchAuthMode("reset");
  }

  const syncRegPolicy = () =>
    updatePasswordPolicyChecklist(regPassword.value, regUsername.value, regPolicyList);
  regPassword.addEventListener("input", syncRegPolicy);
  regUsername.addEventListener("input", syncRegPolicy);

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
    hideBanner(successBox);
    mfaForm.classList.add("hidden");
    loginForm.classList.remove("hidden");
  });

  registerForm.addEventListener("submit", async function (e) {
    e.preventDefault();
    hideBanner(alertBox);
    hideBanner(infoBox);
    hideBanner(successBox);

    const username = regUsername.value.trim();
    const email = regEmail.value.trim();
    const display_name = regDisplayName.value.trim();
    const requested_role = regRole.value;
    const password = regPassword.value;

    regSubmit.disabled = true;
    regSpinner.classList.remove("hidden");
    regBtnLabel.textContent = "Creating Account...";
    try {
      const res = await apiFetch("/api/auth/register", {
        method: "POST",
        skipAuthRedirect: true,
        body: JSON.stringify({ username, email, display_name, password, requested_role }),
      });
      registerForm.reset();
      syncRegPolicy();
      switchAuthMode("login");
      identifierInput.value = username;
      showBanner(
        successBox,
        res.message || "Account created. Sign in to continue.",
        "success"
      );
    } catch (err) {
      showBanner(alertBox, err.message || "Registration failed.", "error");
    } finally {
      regSubmit.disabled = false;
      regSpinner.classList.add("hidden");
      regBtnLabel.textContent = "Create Account";
    }
  });

  forgotForm.addEventListener("submit", async function (e) {
    e.preventDefault();
    hideBanner(alertBox);
    hideBanner(infoBox);
    hideBanner(successBox);
    const email = forgotEmailInput.value.trim();
    if (!email) {
      showBanner(alertBox, "Please enter your registered email address.", "error");
      return;
    }
    try {
      const res = await apiFetch("/api/auth/forgot-password", {
        method: "POST",
        skipAuthRedirect: true,
        body: JSON.stringify({ email }),
      });
      forgotForm.reset();
      switchAuthMode("reset");
      showBanner(infoBox, res.message || "Recovery instructions dispatched.", "info");
    } catch (err) {
      showBanner(alertBox, err.message || "Recovery request failed.", "error");
    }
  });

  resetForm.addEventListener("submit", async function (e) {
    e.preventDefault();
    hideBanner(alertBox);
    hideBanner(infoBox);
    hideBanner(successBox);
    const token = resetTokenInput.value.trim();
    const new_password = resetNewPwdInput.value;
    try {
      const res = await apiFetch("/api/auth/reset-password", {
        method: "POST",
        skipAuthRedirect: true,
        body: JSON.stringify({ token, new_password }),
      });
      resetForm.reset();
      switchAuthMode("login");
      showBanner(successBox, res.message || "Password reset complete. Sign in now.", "success");
    } catch (err) {
      showBanner(alertBox, err.message || "Could not reset password.", "error");
    }
  });
});
