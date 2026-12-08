(function () {
  "use strict";
  const { esc, fmtTime } = CS;
  const ACTION = { enrich_ioc: "Check indicator", create_case: "Open case", add_case_note: "Add note", notify: "Notify", block_ip: "Block address", block_domain: "Block domain", disable_account: "Disable account", isolate_host: "Isolate host" };
  const act = (a) => ACTION[a] || a;
  const trig = (t) => { t = t || {}; return `Severity ${esc(t.minSeverity || "any")} or higher${t.ruleIds && t.ruleIds.length ? "; rules " + esc(t.ruleIds.join(", ")) : ""}`; };
  const $ = (id) => document.getElementById(id);
  const say = (el, kind, text) => { el.hidden = false; el.className = "inline-status " + kind; el.textContent = text; };
  let me = "";

  async function loadAll() {
    try {
      const [pb, ap, rn] = await Promise.all([CS.api("/api/soar/playbooks"), CS.api("/api/soar/approvals"), CS.api("/api/soar/runs")]);
      const pending = ap.approvals.filter((a) => a.status === "pending").length; me = ap.me;
      $("m-mode").textContent = pb.responseEnabled ? "ON" : "Off"; $("m-mode-n").textContent = pb.responseEnabled ? `Executor: ${pb.responseExecutor}` : "No containment steps will be requested";
      $("m-pb").textContent = pb.playbooks.filter((p) => p.enabled).length; $("m-pb-n").textContent = `${pb.playbooks.length} available`;
      $("m-ap").textContent = pending; $("m-ap-n").textContent = "Expire after 24 hours"; $("m-runs").textContent = rn.runs.length; $("m-runs-n").textContent = "";
      const manage = CS.can("soar.manage"), run = CS.can("soar.run");
      $("p-table").innerHTML = `<table class="provider-table"><thead><tr><th>Playbook</th><th>Trigger</th><th>Steps</th><th></th></tr></thead><tbody>${pb.playbooks.map((p) => `<tr><td><strong>${esc(p.name)}</strong> ${p.enabled ? '<span class="pill low">on</span>' : '<span class="pill unknown">off</span>'}<div class="meta">${esc(p.description)}</div></td><td>${trig(p.trigger)}</td><td>${(p.steps || []).map((s) => esc(act(s.action)) + (["block_ip", "block_domain", "disable_account", "isolate_host"].includes(s.action) ? " (needs approval)" : "")).join(" &rarr; ")}</td><td>${manage ? `<button class="btn btn-secondary" data-toggle="${esc(p.id)}" data-on="${p.enabled ? "0" : "1"}" type="button">${p.enabled ? "Disable" : "Enable"}</button>` : ""}${run ? ` <button class="btn btn-secondary" data-preview="${esc(p.id)}" type="button">Preview on an alert</button>` : ""}</td></tr>`).join("")}</tbody></table>`;
      const decide = CS.can("soar.approve");
      $("ap-table").innerHTML = ap.approvals.length ? `<table class="provider-table"><thead><tr><th>Request</th><th>Target</th><th>Status</th><th></th></tr></thead><tbody>${ap.approvals.map((a) => `<tr><td><strong>${esc(act(a.action))}</strong><div class="meta">${esc(a.reason)}<br>requested by ${esc(a.requestedBy)} ${esc(fmtTime(a.requestedAt))}</div></td><td>${esc(a.target)}</td><td>${esc(a.status)}${a.decidedBy ? `<div class="meta">by ${esc(a.decidedBy)}</div>` : ""}${a.executedAt ? `<div class="meta">carried out ${esc(fmtTime(a.executedAt))}</div>` : ""}</td><td>${a.status === "pending" && decide ? (a.requestedBy === me ? '<span class="meta">Another approver must decide</span>' : `<button class="btn btn-secondary" data-approve="${esc(a.id)}" type="button">Approve</button> <button class="btn btn-secondary" data-reject="${esc(a.id)}" type="button">Reject</button>`) : ""}${a.status === "approved" && !a.executedAt && decide ? `<button class="btn btn-secondary" data-confirm="${esc(a.id)}" type="button">Confirm it was carried out</button>` : ""}</td></tr>`).join("")}</tbody></table>` : '<div class="empty-state">No approval requests.</div>';
      $("r-table").innerHTML = rn.runs.length ? `<table class="provider-table"><thead><tr><th>When</th><th>Playbook</th><th>Alert</th><th>Status</th><th>Steps</th></tr></thead><tbody>${rn.runs.map((r) => `<tr><td>${esc(fmtTime(r.startedAt))}</td><td>${esc(r.playbookId)}</td><td>${esc(r.alertId)}</td><td>${esc(r.status)}</td><td>${(r.steps || []).map((s) => esc(act(s.action) + ": " + s.status)).join("<br>")}</td></tr>`).join("")}</tbody></table>` : '<div class="empty-state">No runs yet.</div>';
    } catch (e) { say($("p-msg"), "error", e.message); }
  }

  async function loadSettings() {
    if (!CS.can("soar.manage")) return;
    $("settings-section").hidden = false;
    try {
      const s = await CS.api("/api/soar/settings");
      $("s-form").innerHTML = `<div class="alert-top"><label class="inline-check"><input id="s-resp" type="checkbox"${s.responseEnabled ? " checked" : ""} /> Allow response steps to be requested (still needs approval)</label>
        <select id="s-exec" aria-label="Executor"><option value="ticket"${s.responseExecutor === "ticket" ? " selected" : ""}>ticket: a person does it</option><option value="webhook"${s.responseExecutor === "webhook" ? " selected" : ""}>webhook: your own automation</option></select>
        <select id="s-min" aria-label="Notify from severity">${["low", "medium", "high", "critical"].map((x) => `<option${x === s.minSeverity ? " selected" : ""}>${x}</option>`).join("")}</select></div>
        <div class="alert-top"><input id="s-wh" type="text" placeholder="Notification webhook (https)" aria-label="Notification webhook" value="${esc(s.webhookUrl || "")}" /><input id="s-rwh" type="text" placeholder="Response webhook (https)" aria-label="Response webhook" value="${esc(s.responseWebhookUrl || "")}" /><button id="s-save" class="btn btn-secondary" type="button">Save settings</button><button id="s-test" class="btn btn-secondary" type="button">Send test notification</button></div>
        <p class="meta">SMTP password is read only from the server environment (CYBERSUITE_SMTP_PASSWORD); it is never shown or stored here.</p>`;
    } catch (e) { $("s-form").textContent = e.message; }
  }

  CS.initPage("response").then(() => {
    loadAll(); loadSettings();
    document.body.addEventListener("click", async (ev) => {
      const t = ev.target; if (!(t instanceof HTMLElement)) return; const d = t.dataset;
      const post = async (url, body, ok) => { try { await CS.api(url, { method: "POST", body }); if (ok) say($("p-msg"), "success", ok); loadAll(); loadSettings(); } catch (e) { say($("p-msg"), "error", e.message); } };
      if (d.toggle) post("/api/soar/playbooks/toggle", { id: d.toggle, enabled: d.on === "1" });
      if (d.preview) { const a = prompt("Alert id to preview this playbook against"); if (!a) return; try { const r = await CS.api("/api/soar/preview", { method: "POST", body: { playbookId: d.preview, alertId: a } }); say($("p-msg"), "success", "Preview only, nothing was run: " + (r.steps || []).map((s) => s.action + (s.wouldRun ? " would run" : " would not run: " + (s.reason || ""))).join("; ")); } catch (e) { say($("p-msg"), "error", e.message); } }
      if (d.approve) { const n = prompt("Optional note for the record") || ""; post("/api/soar/approvals/decide", { id: d.approve, decision: "approve", note: n }, "Approved."); }
      if (d.reject) { const n = prompt("Why is this rejected?"); if (n) post("/api/soar/approvals/decide", { id: d.reject, decision: "reject", note: n }, "Rejected."); }
      if (d.confirm) { const n = prompt("What was done, and where?") || ""; post("/api/soar/approvals/confirm", { id: d.confirm, note: n }, "Recorded."); }
      if (t.id === "s-save") post("/api/soar/settings", { responseEnabled: $("s-resp").checked, responseExecutor: $("s-exec").value, minSeverity: $("s-min").value, webhookUrl: $("s-wh").value, responseWebhookUrl: $("s-rwh").value }, "Settings saved.");
      if (t.id === "s-test") { try { const r = await CS.api("/api/soar/test-notify", { method: "POST", body: {} }); say($("s-msg"), "success", (r.results || []).join("; ") || "Sent."); } catch (e) { say($("s-msg"), "error", e.message); } }
    });
  });
})();
