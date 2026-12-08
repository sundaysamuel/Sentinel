(function () {
  "use strict";
  const { esc, fmtTime } = CS;
  const $ = (id) => document.getElementById(id);
  const say = (el, kind, text) => { el.hidden = false; el.className = "inline-status " + kind; el.textContent = text; };
  const SEV = { low: "low", medium: "medium", high: "high", critical: "critical" };
  let current = null;

  async function loadMetrics() {
    try {
      const m = await CS.api("/api/cases/metrics");
      $("m-open").textContent = m.open; $("m-open-n").textContent = Object.entries(m.openBySeverity).map(([k, v]) => `${k} ${v}`).join(", ") || "None open";
      $("m-res").textContent = m.meanHoursToResolve == null ? "-" : m.meanHoursToResolve; $("m-res-n").textContent = `${m.resolvedCount} resolved case(s)`;
      $("m-a2c").textContent = m.meanMinutesAlertToCase == null ? "-" : m.meanMinutesAlertToCase; $("m-a2c-n").textContent = `${m.fromAlertCount} opened from alerts`;
      $("m-tot").textContent = m.total; $("m-tot-n").textContent = "";
    } catch (e) { $("m-open-n").textContent = e.message; }
  }

  async function loadList() {
    const p = new URLSearchParams(); if ($("c-q").value.trim()) p.set("q", $("c-q").value.trim()); if ($("c-status").value) p.set("status", $("c-status").value);
    try {
      const d = await CS.api("/api/cases?" + p.toString());
      $("c-table").innerHTML = d.cases.length ? `<table class="provider-table"><thead><tr><th>Case</th><th>Severity</th><th>Status</th><th>Tier</th><th>Assignee</th><th>Updated</th></tr></thead><tbody>${d.cases.map((c) => `<tr><td><a href="#" data-open="${esc(c.id)}"><strong class="mono">${esc(c.id)}</strong></a> ${esc(c.title)}</td><td><span class="pill ${SEV[c.severity] || "low"}">${esc(c.severity)}</span></td><td>${esc(c.status)}</td><td>${esc(c.tier)}</td><td>${esc(c.assignee || "")}</td><td>${esc(fmtTime(c.updatedAt))}</td></tr>`).join("")}</tbody></table>` : '<div class="empty-state">No cases.</div>';
    } catch (e) { say($("c-msg"), "error", e.message); }
  }

  async function openCase(id) {
    try {
      const d = await CS.api("/api/cases/detail?id=" + encodeURIComponent(id)); const c = d.case; current = c.id;
      const w = CS.can("case.write");
      const ev = (c.evidence || []).map((e) => `<div class="evidence-card"><strong>${esc(e.name)}</strong> <span class="meta">${esc(e.size)} bytes, added by ${esc(e.uploadedBy)}</span><code class="hash">SHA-256 ${esc(e.sha256)}</code>${d.canDownloadEvidence ? `<a class="btn btn-secondary" href="/api/cases/evidence/download?caseId=${encodeURIComponent(c.id)}&id=${encodeURIComponent(e.id)}">Download</a>` : ""}<ul class="custody">${(e.custody || []).map((x) => `<li>${esc(x.action)} by ${esc(x.by)}, ${esc(fmtTime(x.at))}</li>`).join("")}</ul></div>`).join("");
      $("detail-section").hidden = false;
      $("d-out").innerHTML = `<div class="case-head"><h4>${esc(c.id)}: ${esc(c.title)}</h4><p class="meta"><span class="pill ${SEV[c.severity] || "low"}">${esc(c.severity)}</span> ${esc(c.status)}, tier ${esc(c.tier)}${c.description ? ". " + esc(c.description) : ""}</p></div>
        ${c.resolution ? `<p><strong>Resolution:</strong> ${esc(c.resolution.summary)}</p>` : ""}
        <div class="alert-top">${w ? `<select id="d-status" aria-label="New status">${["open", "investigating", "contained", "resolved", "closed"].map((s) => `<option${s === c.status ? " selected" : ""}>${s}</option>`).join("")}</select><button id="d-setstatus" class="btn btn-primary" type="button">Set status</button><button id="d-escalate" class="btn btn-secondary" type="button">Escalate</button><button id="d-note" class="btn btn-secondary" type="button">Add note</button>` : ""}<button id="d-preview" class="btn btn-primary" type="button">Preview report</button><a class="btn btn-secondary" href="/api/cases/report?id=${encodeURIComponent(c.id)}">Download report</a></div>
        <p class="meta">Linked alerts: ${esc((c.alerts || []).join(", ") || "none")}. Indicators: ${esc((c.iocs || []).join(", ") || "none")}. Assets: ${esc((c.assets || []).join(", ") || "none")}. Findings: ${esc((c.findings || []).join(", ") || "none")}.</p>
        <div class="case-grid">
          <div><h4>Timeline</h4><ul class="timeline-list">${(c.timeline || []).map((t) => `<li class="t-${esc(t.type)}"><div class="t-top"><span class="t-type">${esc(t.type)}</span><span>${esc(t.by)}</span><span class="mono">${esc(fmtTime(t.at))}</span></div><p class="t-text">${esc(t.text)}</p></li>`).join("")}</ul></div>
          <div><h4>Evidence and chain of custody</h4>${ev || '<p class="meta">No evidence attached yet.</p>'}
          ${CS.can("evidence.write") ? '<h4>Add evidence</h4><div class="alert-top"><input id="u-file" type="file" aria-label="Evidence file" /></div><div class="alert-top"><input id="u-desc" type="text" placeholder="What is this file?" aria-label="Evidence description" maxlength="300" /><button id="u-go" class="btn btn-primary" type="button">Upload</button></div><div id="u-msg" class="inline-status empty" hidden></div><p class="meta">Up to 5 MB per file. The fingerprint (SHA-256) is saved on arrival and checked again on every download.</p>' : ""}</div>
        </div>`;
    } catch (e) { say($("c-msg"), "error", e.message); }
  }

  async function sha256(buf) { if (!(window.crypto && crypto.subtle)) return ""; const h = new Uint8Array(await crypto.subtle.digest("SHA-256", buf)); return Array.from(h).map((b) => b.toString(16).padStart(2, "0")).join(""); }
  function b64(bytes) { let s = ""; for (let i = 0; i < bytes.length; i += 8192) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 8192)); return btoa(s); }

  async function upload() {
    const f = $("u-file").files[0]; const m = $("u-msg"); if (!f) return say(m, "error", "Choose a file first.");
    try {
      const buf = await f.arrayBuffer(); const bytes = new Uint8Array(buf); const hash = await sha256(buf);
      const s = await CS.api("/api/cases/evidence/start", { method: "POST", body: { caseId: current, name: f.name, size: bytes.length, description: $("u-desc").value } });
      for (let i = 0, off = 0; off < bytes.length; i++, off += 30000) { say(m, "empty", `Uploading ${Math.min(100, Math.round((off / bytes.length) * 100))}%`); await CS.api("/api/cases/evidence/chunk", { method: "POST", body: { uploadId: s.uploadId, index: i, data: b64(bytes.subarray(off, off + 30000)) } }); }
      const r = await CS.api("/api/cases/evidence/finish", { method: "POST", body: { uploadId: s.uploadId, sha256: hash } });
      say(m, "success", `Stored ${r.evidenceId}. SHA-256 ${r.sha256}`); openCase(current);
    } catch (e) { say(m, "error", e.message); }
  }

  CS.initPage("cases").then(() => {
    loadMetrics(); loadList();
    if (CS.can("case.write")) $("c-new").hidden = false;
    $("c-apply").addEventListener("click", loadList);
    $("n-save").addEventListener("click", async () => {
      try { const r = await CS.api("/api/cases", { method: "POST", body: { title: $("n-title").value, severity: $("n-sev").value, description: $("n-desc").value } }); $("n-title").value = ""; $("n-desc").value = ""; say($("c-msg"), "success", "Opened " + r.case.id); loadMetrics(); loadList(); openCase(r.case.id); } catch (e) { say($("c-msg"), "error", e.message); }
    });
    document.body.addEventListener("click", async (ev) => {
      const t = ev.target; if (!(t instanceof HTMLElement)) return;
      if (t.closest("[data-open]")) { ev.preventDefault(); return openCase(t.closest("[data-open]").dataset.open); }
      const act = async (url, body) => { try { await CS.api(url, { method: "POST", body }); loadMetrics(); loadList(); openCase(current); } catch (e) { say($("c-msg"), "error", e.message); } };
      if (t.id === "d-preview") {
        const url = `/api/cases/report?id=${encodeURIComponent(current)}`;
        CS.api(url, { raw: true }).then((html) => CS.previewDocument({ title: "Case report", views: [{ label: "Document", kind: "html", content: html }],
          downloads: [{ label: "Download HTML", run: () => { location.href = url; } }] })).catch((e) => CS.toast(e.message, "error"));
        return;
      }
      if (t.id === "d-setstatus") { const body = { id: current, status: $("d-status").value }; if (["resolved", "closed"].includes(body.status)) { const r = prompt("Resolution summary (at least 10 characters)"); if (r === null) return; body.resolutionSummary = r; body.rootCause = prompt("Root cause (optional)") || ""; } act("/api/cases/update", body); }
      if (t.id === "d-escalate") { const r = prompt("Why does this need escalating?"); if (r !== null) act("/api/cases/escalate", { id: current, reason: r }); }
      if (t.id === "d-note") { const n = prompt("Note"); if (n) act("/api/cases/update", { id: current, note: n }); }
      if (t.id === "u-go") upload();
    });
  });
})();
