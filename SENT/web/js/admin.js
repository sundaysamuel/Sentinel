(function () {
  "use strict";
  const { esc, fmtTime } = CS;
  const $ = (id) => document.getElementById(id);
  let roles = [], users = [], me = null;

  function say(id, text, bad) { const n = $(id); n.hidden = false; n.className = "inline-status " + (bad ? "error" : "success"); n.textContent = text; }

  function roleSelect(u) {
    const sel = roles.filter((r) => r.id !== "super_admin" || me.role === "super_admin")
      .map((r) => `<option value="${esc(r.id)}"${r.id === u.role ? " selected" : ""}>${esc(r.label)}</option>`).join("");
    return `<select data-act="role" data-id="${esc(u.id)}" aria-label="Role of ${esc(u.username)}">${sel}</select>`;
  }

  function userTable() {
    const canManage = CS.can("users.manage");
    const rows = users.map((u) => {
      const locked = u.role === "super_admin" && me.role !== "super_admin";
      const actions = canManage && !locked ? `
        <button class="btn btn-secondary small-btn" data-act="${u.disabled ? "enable" : "disable"}" data-id="${esc(u.id)}">${u.disabled ? "Enable" : "Disable"}</button>
        <button class="btn btn-secondary small-btn" data-act="token" data-id="${esc(u.id)}">Reset password</button>
        ${u.mfaEnabled ? `<button class="btn btn-secondary small-btn" data-act="mfa" data-id="${esc(u.id)}">Reset MFA</button>` : ""}
        <button class="btn btn-secondary small-btn" data-act="sessions" data-id="${esc(u.id)}">End sessions</button>` : '<span class="meta">read only</span>';
      return `<tr>
        <td><strong>${esc(u.username)}</strong>${u.mustChange ? ' <span class="pill medium">must change password</span>' : ""}</td>
        <td>${canManage && !locked ? roleSelect(u) : esc(u.roleLabel)}</td>
        <td>${u.disabled ? '<span class="pill high">disabled</span>' : '<span class="pill low">active</span>'}</td>
        <td>${u.mfaEnabled ? '<span class="pill low">on</span>' : '<span class="pill medium">off</span>'}</td>
        <td class="meta">${u.lastLoginAt ? esc(fmtTime(u.lastLoginAt)) + "<br>" + esc(u.lastLoginIp || "") : "never"}</td>
        <td class="actions-cell">${actions}</td></tr>`;
    }).join("");
    $("user-table").innerHTML = `<table class="provider-table"><thead><tr><th>User</th><th>Role</th><th>Status</th><th>MFA</th><th>Last sign-in</th><th>Actions</th></tr></thead><tbody>${rows}</tbody></table>`;
  }

  function roleTable() {
    const rows = roles.map((r) => `<tr><td><strong>${esc(r.label)}</strong></td><td class="meta">${r.permissions.includes("*") ? "everything" : esc(r.permissions.join(", "))}</td></tr>`).join("");
    $("role-table").innerHTML = `<table class="provider-table"><thead><tr><th>Role</th><th>Permissions</th></tr></thead><tbody>${rows}</tbody></table>`;
  }

  async function loadScopes() {
    if (!CS.can("scan.active")) return;
    $("scope-section").hidden = false;
    const data = await CS.api("/api/scopes");
    $("scope-note").textContent = data.enforced
      ? "Enforced: active checks may only target loopback or an address inside an approved range, and need a written reason."
      : "Not enforced yet (no ranges approved). Until you approve at least one range, the single-user rules apply: private addresses directly, public ones only with an authorization confirmation. Approving a range switches enforcement on.";
    $("scope-list").textContent = data.scopes.length ? data.scopes.map((s) => `${s.cidr}  ${s.label || ""}`).join("\n") : "(none approved)";
    if (CS.can("scope.manage")) { $("scope-edit").hidden = false; $("scope-text").value = data.scopes.map((s) => `${s.cidr}, ${s.label || ""}`).join("\n"); }
  }

  async function load() {
    try {
      const [r, u] = await Promise.all([CS.api("/api/roles"), CS.api("/api/users")]);
      roles = r.roles; users = u.users;
      userTable(); roleTable();
      $("nu-role").innerHTML = roles.filter((x) => x.id !== "super_admin" || me.role === "super_admin").sort((a, b) => (a.id === "super_admin") - (b.id === "super_admin")).map((x) => `<option value="${esc(x.id)}">${esc(x.label)}</option>`).join("");
      $("new-user-card").hidden = !CS.can("users.manage");
      await loadScopes();
    } catch (error) { say("user-status", error.message, true); }
  }

  async function act(button) {
    const id = button.dataset.id, a = button.dataset.act, u = users.find((x) => x.id === id);
    try {
      if (a === "disable" || a === "enable") {
        if (a === "disable" && !window.confirm(`Disable ${u.username}? Their sessions end immediately.`)) return;
        await CS.api("/api/users/update", { method: "POST", body: { id, disabled: a === "disable" } });
      } else if (a === "token") {
        const t = await CS.api("/api/users/reset-token", { method: "POST", body: { id } });
        say("user-status", `Reset token for ${t.username} (shown once, valid ${t.expiresInMinutes} minutes): ${t.token}`, false);
      } else if (a === "mfa") {
        if (!window.confirm(`Turn off two-factor authentication for ${u.username}? They will need to enrol again.`)) return;
        await CS.api("/api/users/reset-mfa", { method: "POST", body: { id } });
      } else if (a === "sessions") {
        const r = await CS.api("/api/users/revoke-sessions", { method: "POST", body: { id } });
        say("user-status", `${r.ended} session(s) ended.`, false);
      }
      if (a !== "token" && a !== "sessions") say("user-status", "Done.", false);
      await load();
    } catch (error) { say("user-status", error.message, true); await load(); }
  }

  CS.initPage("admin").then((info) => {
    me = info;
    $("user-table").addEventListener("click", (e) => { const b = e.target.closest("button[data-act]"); if (b) act(b); });
    $("user-table").addEventListener("change", async (e) => {
      const s = e.target.closest("select[data-act=role]"); if (!s) return;
      try { await CS.api("/api/users/update", { method: "POST", body: { id: s.dataset.id, role: s.value } }); say("user-status", "Role changed. The user's sessions were ended; the new role applies at their next sign-in.", false); }
      catch (error) { say("user-status", error.message, true); }
      await load();
    });
    $("new-user-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const r = await CS.api("/api/users", { method: "POST", body: { username: $("nu-name").value.trim(), role: $("nu-role").value } });
        const box = $("secret-box"); box.hidden = false; box.className = "inline-status success";
        box.textContent = `Created ${r.user.username}. Temporary password (shown once, they must change it at first sign-in): ${r.temporaryPassword}`;
        $("nu-name").value = ""; await load();
      } catch (error) { $("secret-box").hidden = false; $("secret-box").className = "inline-status error"; $("secret-box").textContent = error.message; }
    });
    $("scope-save").addEventListener("click", async () => {
      const scopes = $("scope-text").value.split("\n").map((l) => l.trim()).filter(Boolean).map((l) => { const i = l.indexOf(","); return i < 0 ? { cidr: l, label: "" } : { cidr: l.slice(0, i).trim(), label: l.slice(i + 1).trim() }; });
      try { await CS.api("/api/scopes", { method: "POST", body: { scopes } }); $("scope-status").className = "inline-status success"; $("scope-status").textContent = "Approved scopes saved."; await loadScopes(); }
      catch (error) { $("scope-status").className = "inline-status error"; $("scope-status").textContent = error.message; }
    });
    load();
  });
})();
