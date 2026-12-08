(function () {
  "use strict";
  const { esc, fmtTime } = CS;
  const $ = (id) => document.getElementById(id);
  const SEV = { low: "low", medium: "medium", high: "high", critical: "critical" };
  const STATUS = { new: "New", investigating: "Investigating", resolved: "Resolved", false_positive: "False positive" };

  const err = (el, e) => { el.hidden = false; el.className = "inline-status error"; el.textContent = e.message || String(e); };

  async function loadSummary() {
    try {
      const s = await CS.api("/api/siem/summary");
      $("m-events").textContent = s.eventsLast24h;
      $("m-window").textContent = s.windowSize ? `Of the newest ${s.windowSize} stored events` : "No events received yet";
      $("m-open").textContent = s.alertsOpen;
      $("m-sev").textContent = `${s.openBySeverity.critical} critical, ${s.openBySeverity.high} high, ${s.openBySeverity.medium} medium, ${s.openBySeverity.low} low`;
      $("m-src").textContent = s.sources.active;
      $("m-src-note").textContent = `${s.sources.sendingLast15m} sent data in the last 15 minutes`;
      $("m-rules").textContent = `${s.rules.enabled} of ${s.rules.total}`;
    } catch (e) { $("m-window").textContent = e.message; }
  }

  async function loadAlerts() {
    const p = new URLSearchParams();
    if ($("a-status").value) p.set("status", $("a-status").value);
    if ($("a-sev").value) p.set("severity", $("a-sev").value);
    try {
      const d = await CS.api("/api/siem/alerts?" + p.toString());
      const canTriage = CS.can("alert.triage");
      const rows = d.alerts.map((a) => {
        const ents = Object.values(a.entities || {}).map(esc).join(", ");
        const opts = d.statuses.map((s) => `<option value="${s}"${s === a.status ? " selected" : ""}>${esc(STATUS[s] || s)}</option>`).join("");
        const ctl = canTriage ? `<select data-status="${esc(a.id)}" aria-label="Status of ${esc(a.id)}">${opts}</select> <button class="btn btn-secondary" data-note="${esc(a.id)}" type="button">Add note</button>` : esc(STATUS[a.status] || a.status);
        const notes = (a.notes || []).map((n) => `<div class="meta">${esc(fmtTime(n.at))} ${esc(n.by)}: ${esc(n.text)}</div>`).join("");
        return `<tr><td><span class="pill ${SEV[a.severity] || "low"}">${esc(a.severity)}</span>${a.sample ? ' <span class="pill low">sample data</span>' : ""}</td>
          <td><strong>${esc(a.title)}</strong><div class="meta">${esc(a.ruleId)} &middot; ${esc(a.tactic)} <code>${esc(a.technique)}</code></div>${notes}</td>
          <td class="meta">${ents}</td><td class="meta">${esc(a.occurrences)}x, last ${esc(fmtTime(a.lastSeen))}<br>${esc((a.evidence || []).length)} evidence event(s)</td>
          <td class="meta">${esc(a.assignee || "-")}</td><td>${ctl}</td></tr>`;
      }).join("");
      $("alert-table").innerHTML = d.alerts.length
        ? `<table class="provider-table"><thead><tr><th>Severity</th><th>Alert</th><th>Entities</th><th>Activity</th><th>Assignee</th><th>Status</th></tr></thead><tbody>${rows}</tbody></table>`
        : '<div class="empty-state">No alerts match. Alerts appear here when a detection rule fires on received events.</div>';
    } catch (e) { err($("a-status-msg"), e); }
  }

  async function loadEvents() {
    const p = new URLSearchParams();
    [["e-q", "q"], ["e-ip", "sourceIp"], ["e-user", "user"], ["e-cat", "category"], ["e-out", "outcome"]].forEach(([id, k]) => { const v = $(id).value.trim(); if (v) p.set(k, v); });
    if ($("e-archive").checked) p.set("archive", "1");
    p.set("limit", "100");
    try {
      const d = await CS.api("/api/siem/events?" + p.toString());
      $("e-note").textContent = d.scope === "recent"
        ? `Searched the newest ${d.windowSize} events held in memory.`
        : `Scanned ${d.scanned} stored events${d.truncated ? " (scan limit reached: older events were not searched)" : ""}.`;
      const rows = d.events.map((e) => `<tr><td class="meta">${esc(fmtTime(e.timestamp))}</td><td>${esc(e["log.source"])}</td>
        <td>${esc(e["event.category"])} <code>${esc(e["event.action"] || "")}</code></td><td>${esc(e["event.outcome"])}</td>
        <td class="meta">${esc(e["source.ip"] || "")}</td><td>${esc(e["user.name"] || "")}</td><td>${esc(e["host.name"] || "")}</td>
        <td class="meta">${esc(e.message || "")}${(e.tags || []).includes("sample") ? ' <span class="pill low">sample data</span>' : ""}</td></tr>`).join("");
      $("event-table").innerHTML = d.events.length
        ? `<table class="provider-table"><thead><tr><th>Time</th><th>Source</th><th>Event</th><th>Outcome</th><th>Source IP</th><th>User</th><th>Host</th><th>Message</th></tr></thead><tbody>${rows}</tbody></table>`
        : '<div class="empty-state">No events found.</div>';
    } catch (e) { $("event-table").innerHTML = `<div class="inline-status error" role="alert">${esc(e.message)}</div>`; }
  }

  async function loadRules() {
    try {
      const d = await CS.api("/api/siem/rules");
      const canManage = CS.can("rule.manage");
      $("rule-table").innerHTML = `<table class="provider-table"><thead><tr><th>Rule</th><th>Severity</th><th>ATT&amp;CK</th><th>Logic</th><th>State</th></tr></thead><tbody>${d.rules.map((r) => {
        const logic = r.type === "match" ? "Single event" : `${r.threshold} within ${r.window}s by ${(r.groupBy || []).join(", ")}${r.distinctField ? " (distinct " + r.distinctField + ")" : ""}`;
        const state = canManage ? `<button class="btn btn-secondary" data-rule="${esc(r.id)}" data-on="${r.enabled ? "0" : "1"}" type="button">${r.enabled ? "Disable" : "Enable"}</button>` : (r.enabled ? "Enabled" : "Disabled");
        return `<tr><td><strong>${esc(r.name)}</strong><div class="meta">${esc(r.id)} &middot; ${esc(r.source)}</div><div class="meta">${esc(r.description)}</div></td>
          <td><span class="pill ${SEV[r.severity] || "low"}">${esc(r.severity)}</span></td><td class="meta">${esc(r.tactic)}<br><code>${esc(r.technique)}</code></td><td class="meta">${esc(logic)}</td><td>${state}</td></tr>`;
      }).join("")}</tbody></table>`;
    } catch (e) { $("rule-table").innerHTML = `<div class="inline-status error" role="alert">${esc(e.message)}</div>`; }
  }

  async function loadSources() {
    try {
      const d = await CS.api("/api/siem/sources");
      $("source-table").innerHTML = d.sources.length ? `<table class="provider-table"><thead><tr><th>Name</th><th>Format</th><th>Token</th><th>Events</th><th>Last seen</th><th></th></tr></thead><tbody>${d.sources.map((s) =>
        `<tr><td>${esc(s.name)}${s.builtin ? ' <span class="pill low">built in</span>' : ""}${s.revoked ? ' <span class="pill low">revoked</span>' : ""}</td><td>${esc(s.format)}</td><td class="meta"><code>${esc(s.tokenHint)}</code></td><td>${esc(s.eventCount)}</td><td class="meta">${s.lastSeen ? esc(fmtTime(s.lastSeen)) : "never"}</td>
        <td>${(s.revoked || s.builtin) ? "" : `<button class="btn btn-secondary" data-revoke="${esc(s.id)}" type="button">Revoke</button>`}</td></tr>`).join("")}</tbody></table>`
        : '<div class="empty-state">No log sources yet. Create one to get a token.</div>';
    } catch (e) { $("source-table").innerHTML = `<div class="inline-status error" role="alert">${esc(e.message)}</div>`; }
  }

  function refreshAll() { loadSummary(); loadAlerts(); loadEvents(); }

  CS.initPage("soc").then(() => {
    $("a-apply").addEventListener("click", loadAlerts);
    $("e-apply").addEventListener("click", loadEvents);
    $("alert-table").addEventListener("change", async (ev) => {
      const id = ev.target.dataset && ev.target.dataset.status; if (!id) return;
      try { await CS.api("/api/siem/alerts/update", { method: "POST", body: { id, status: ev.target.value } }); loadSummary(); loadAlerts(); } catch (e) { err($("a-status-msg"), e); }
    });
    $("alert-table").addEventListener("click", async (ev) => {
      const id = ev.target.dataset && ev.target.dataset.note; if (!id) return;
      const text = window.prompt("Note for this alert (max 500 characters):"); if (!text) return;
      try { await CS.api("/api/siem/alerts/update", { method: "POST", body: { id, note: text } }); loadAlerts(); } catch (e) { err($("a-status-msg"), e); }
    });
    $("rule-table").addEventListener("click", async (ev) => {
      const id = ev.target.dataset && ev.target.dataset.rule; if (!id) return;
      try { await CS.api("/api/siem/rules/toggle", { method: "POST", body: { id, enabled: ev.target.dataset.on === "1" } }); loadRules(); loadSummary(); } catch (e) { alert(e.message); }
    });
    if (CS.can("siem.manage")) {
      $("sources-section").hidden = false; loadSources();
      $("s-add").addEventListener("click", async () => {
        const m = $("s-msg"); m.hidden = false;
        try {
          const r = await CS.api("/api/siem/sources", { method: "POST", body: { name: $("s-name").value, format: $("s-format").value } });
          m.className = "inline-status success"; m.textContent = `Token for ${r.source.name} (shown once, copy it now): ${r.token}`; $("s-name").value = ""; loadSources(); loadSummary();
        } catch (e) { m.className = "inline-status error"; m.textContent = e.message; }
      });
      $("source-table").addEventListener("click", async (ev) => {
        const id = ev.target.dataset && ev.target.dataset.revoke; if (!id || !confirm("Revoke this source? It will stop being accepted immediately.")) return;
        try { await CS.api("/api/siem/sources/revoke", { method: "POST", body: { id } }); loadSources(); } catch (e) { alert(e.message); }
      });
    }
    loadRules(); refreshAll();
    setInterval(() => { if (!document.hidden) refreshAll(); }, 30000);
  });
})();
