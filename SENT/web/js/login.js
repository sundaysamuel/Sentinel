(function () {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const form = $("login-form"), message = $("login-error"), user = $("login-username"), pass = $("login-password"), confirmInput = $("login-confirm");
  let setupMode = false;
  let needCode = false;
  let mfaToken = null;

  function show(text, isError) {
    message.className = "inline-status " + (isError ? "error" : "success");
    message.textContent = text;
  }

  function applyMode(isSetup) {
    setupMode = isSetup;
    $("confirm-row").hidden = !isSetup;
    $("setup-code-row").hidden = !(isSetup && needCode);
    $("login-kicker").textContent = isSetup ? "First run" : "Sign in";
    $("login-title").textContent = isSetup ? "Create the administrator account" : "Sign in";
    $("reset-box").hidden = isSetup;
    $("login-lede").textContent = isSetup
      ? "Welcome. This first account becomes the Super Administrator, who can add everyone else. Choose a username and a password (at least 10 characters). Only a salted hash is stored."
      : "Cyber threat intelligence and exposure analysis.";
    $("login-submit").textContent = isSetup ? "Create account and continue" : "Sign in";
    pass.autocomplete = isSetup ? "new-password" : "current-password";
    pass.placeholder = isSetup ? "At least 10 characters" : "Enter password";
    if (isSetup) user.placeholder = "Choose a username";
  }

  $("show-password").addEventListener("change", (e) => {
    const t = e.target.checked ? "text" : "password";
    pass.type = t; confirmInput.type = t;
  });

  CS.loadSession().then((info) => {
    if (info.authenticated) { location.href = "/dashboard.html"; return; }
    needCode = !!info.setupCodeRequired;
    applyMode(!!info.setupRequired);
  }).catch(() => {});

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (mfaToken) { return submitCode(); }
    const username = user.value.trim();
    const password = pass.value;
    if (!username || !password) { show("Enter both username and password.", true); return; }
    if (setupMode && password !== confirmInput.value) { show("The two passwords do not match.", true); return; }
    const button = $("login-submit");
    CS.setBusy(button, true, setupMode ? "Creating..." : "Signing in...");
    try {
      if (setupMode) await CS.setup(username, password, needCode ? $("login-setup-code").value : undefined);
      else {
        const r = await CS.login(username, password);
        if (r.mfaRequired) { askForCode(r.mfaToken); return; }
      }
      location.href = "/dashboard.html";
    } catch (error) {
      if (error.code === "setup_required") { applyMode(true); show(error.message, true); }
      else if (error.code === "already_configured") { applyMode(false); show(error.message, true); }
      else { pass.value = ""; confirmInput.value = ""; show(error.message, true); }
    } finally {
      CS.setBusy(button, false);
    }
  });

  function askForCode(token) {
    mfaToken = token;
    $("mfa-row").hidden = false; user.disabled = true; pass.disabled = true;
    $("login-submit").textContent = "Verify and sign in";
    show("Password accepted. Enter the 6-digit code from your authenticator app.", false);
    $("login-code").focus();
  }

  async function submitCode() {
    const button = $("login-submit");
    CS.setBusy(button, true, "Verifying...");
    try {
      await CS.loginMfa(mfaToken, $("login-code").value.trim());
      location.href = "/dashboard.html";
    } catch (error) {
      $("login-code").value = "";
      if (error.code === "mfa_expired") { mfaToken = null; $("mfa-row").hidden = true; user.disabled = false; pass.disabled = false; pass.value = ""; $("login-submit").textContent = "Sign in"; }
      show(error.message, true);
    } finally { CS.setBusy(button, false); }
  }

  $("reset-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    try {
      await CS.resetPassword($("reset-user").value.trim(), $("reset-token").value.trim(), $("reset-new").value);
      $("reset-form").reset(); $("reset-box").open = false;
      show("Password changed. Sign in with the new password.", false);
    } catch (error) { show(error.message, true); }
  });
  user.focus();
})();
