(function () {
  "use strict";
  const { esc, fmtTime } = CS;
  const $ = (id) => document.getElementById(id);

  function status(message, isError) {
    const node = $("export-status");
    node.className = "inline-status " + (isError ? "error" : "success");
    node.textContent = message;
  }

  function providerTable(list) {
    const rows = list.map((p) => {
      const ok = p.lastStatus === "ok" || p.lastStatus === "no_data";
      const label = p.lastStatus === "not_called_yet" ? "not called yet" : p.lastStatus === "failed" ? "last call failed" : ok ? "working" : p.lastStatus;
      const cls = p.lastStatus === "failed" ? "high" : ok ? "low" : "medium";
      return `<tr><td><strong>${esc(p.label)}</strong></td><td><span class="pill ${cls}">${esc(label)}</span></td>
        <td class="meta">${p.calls} call(s), ${p.failures} failed</td>
        <td class="meta">${p.lastSuccessAt ? esc(fmtTime(p.lastSuccessAt)) : "never"}</td>
        <td class="meta">${p.lastError ? esc(p.lastError) : "none"}</td></tr>`;
    }).join("");
    return `<table class="provider-table"><thead><tr><th>Provider</th><th>State</th><th>Usage since start</th><th>Last success</th><th>Last error</th></tr></thead><tbody>${rows}</tbody></table>`;
  }

  async function load() {
    try {
      const h = await CS.api("/api/health");
      $("config-summary").innerHTML = `
        <div class="mini-card"><strong>AbuseIPDB key</strong>${h.keyConfigured ? '<span class="pill low">configured</span>' : '<span class="pill high">not configured</span>'}</div>
        <div class="mini-card"><strong>Server</strong>${esc(h.app)} ${esc(h.version)}, up ${esc(Math.round(h.uptimeSeconds / 60))} min</div>
        <div class="mini-card"><strong>Stored investigations</strong>${esc(h.store.investigations)} (data schema v${esc(h.store.schemaVersion)})</div>`;
      $("provider-status").innerHTML = providerTable(h.providers);
    } catch (error) {
      $("config-summary").innerHTML = `<div class="inline-status error">${esc(error.message)}</div>`;
    }
  }

  function mstatus(text, bad) { const n = $("mfa-status"); n.hidden = false; n.className = "inline-status " + (bad ? "error" : "success"); n.textContent = text; }

  async function loadAccount(info) {
    $("account-summary").innerHTML = `<div class="mini-card"><strong>${esc(info.username)}</strong>${esc(info.roleLabel)}</div>`;
    $("mfa-state").textContent = info.mfaEnabled ? "On. Signing in asks for a code from your authenticator app." : "Off. Turn it on so a stolen password alone is not enough.";
    $("mfa-start").hidden = info.mfaEnabled; $("mfa-off").hidden = !info.mfaEnabled;
    const [s, h] = await Promise.all([CS.api("/api/sessions"), CS.api("/api/login-history")]);
    $("session-list").innerHTML = s.sessions.map((x) => `<div class="mini-card"><strong>${esc(x.ip || "unknown address")}${x.current ? " (this browser)" : ""}</strong>
      <span class="meta">${esc(x.userAgent || "")}<br>signed in ${esc(fmtTime(x.created))}, last active ${esc(fmtTime(x.lastSeen))}</span>
      ${x.current ? "" : `<button class="btn btn-secondary small-btn" data-revoke="${esc(x.id)}">Sign out</button>`}</div>`).join("") || '<div class="meta">No sessions.</div>';
    $("history-list").innerHTML = h.events.slice(0, 8).map((e) => `<div class="mini-card"><strong>${esc(e.action)} - ${esc(e.result)}</strong><span class="meta">${esc(fmtTime(e.ts))} from ${esc(e.ip)}</span></div>`).join("") || '<div class="meta">Nothing yet.</div>';
  }

  CS.initPage("settings").then((info) => {
    if (info.mustChange) $("must-change").hidden = false;
    if (!CS.can("system.reset")) $("workspace-card").hidden = true;
    loadAccount(info).catch(() => {});
    $("session-list").addEventListener("click", async (e) => {
      const b = e.target.closest("[data-revoke]"); if (!b) return;
      try { await CS.api("/api/sessions/revoke", { method: "POST", body: { id: b.dataset.revoke } }); loadAccount(await CS.loadSession()); } catch (error) { mstatus(error.message, true); }
    });
    $("mfa-start").addEventListener("click", async () => {
      try { const r = await CS.api("/api/mfa/enroll", { method: "POST" }); $("mfa-secret").textContent = r.secret; $("mfa-uri").textContent = r.uri; $("mfa-setup").hidden = false; $("mfa-start").hidden = true; $("mfa-code").focus(); } catch (error) { mstatus(error.message, true); }
    });
    $("mfa-confirm-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const r = await CS.api("/api/mfa/confirm", { method: "POST", body: { code: $("mfa-code").value.trim() } });
        $("mfa-setup").hidden = true; const box = $("mfa-recovery"); box.hidden = false;
        box.textContent = "Two-factor is ON. Save these one-time recovery codes somewhere safe; they are shown only now and each works once if you lose your phone: " + r.recoveryCodes.join("   ");
        loadAccount(await CS.loadSession());
      } catch (error) { mstatus(error.message, true); }
    });
    $("mfa-off").addEventListener("click", async () => {
      const pw = window.prompt("Enter your password to turn two-factor off:"); if (!pw) return;
      try { await CS.api("/api/mfa/disable", { method: "POST", body: { password: pw } }); mstatus("Two-factor is off.", false); loadAccount(await CS.loadSession()); } catch (error) { mstatus(error.message, true); }
    });
    $("refresh-state").addEventListener("click", async () => { await load(); status("Refreshed."); });
    $("reset-all").addEventListener("click", async () => {
      if (!window.confirm("Clear all stored investigations?\n\nA backup copy is saved in data/backups first.")) return;
      try {
        const data = await CS.api("/api/reset", { method: "POST", body: { confirm: "RESET" } });
        status(`Stored data cleared. Backup saved as data/backups/${data.backup}.`);
        load();
      } catch (error) { status("Reset failed: " + error.message, true); }
    });
    $("pw-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      const out = $("pw-status");
      const say = (t, bad) => { out.className = "inline-status " + (bad ? "error" : "success"); out.textContent = t; };
      if ($("pw-new").value !== $("pw-confirm").value) { say("The new passwords do not match.", true); return; }
      try {
        await CS.api("/api/change-password", { method: "POST", body: { current: $("pw-current").value, new: $("pw-new").value } });
        say("Password changed. Other sessions were signed out.");
        $("pw-form").reset();
        if (!$("must-change").hidden) location.href = "/dashboard.html";
      } catch (error) { say(error.message, true); }
    });
    load();
  });
})();
