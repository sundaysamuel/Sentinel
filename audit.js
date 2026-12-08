(function () {
  "use strict";
  const { esc, fmtTime } = CS;
  const $ = (id) => document.getElementById(id);
  const PAGE = 50;
  let offset = 0;
  const SEV = { info: "low", notice: "low", warning: "medium", high: "high", critical: "critical" };

  function params(extra) {
    const p = new URLSearchParams();
    if ($("f-user").value.trim()) p.set("user", $("f-user").value.trim());
    if ($("f-action").value.trim()) p.set("action", $("f-action").value.trim());
    if ($("f-result").value) p.set("result", $("f-result").value);
    if ($("f-sev").value) p.set("severity", $("f-sev").value);
    Object.entries(extra || {}).forEach(([k, v]) => p.set(k, v));
    return p;
  }

  async function load() {
    try {
      const data = await CS.api("/api/audit?" + params({ limit: PAGE, offset }).toString());
      const rows = data.events.map((e) => `<tr>
        <td class="meta">${esc(fmtTime(e.ts))}</td><td>${esc(e.user)}</td><td class="meta">${esc(e.ip)}</td>
        <td><code>${esc(e.action)}</code></td><td>${esc(e.resource)}</td>
        <td>${esc(e.result)}</td><td><span class="pill ${SEV[e.severity] || "low"}">${esc(e.severity)}</span></td>
        <td class="meta">${esc(e.detail)}</td><td class="meta"><code>${esc(e.cid)}</code></td></tr>`).join("");
      $("audit-table").innerHTML = data.events.length
        ? `<table class="provider-table"><thead><tr><th>Time</th><th>User</th><th>Address</th><th>Action</th><th>Resource</th><th>Result</th><th>Severity</th><th>Detail</th><th>Request</th></tr></thead><tbody>${rows}</tbody></table>`
        : '<div class="empty-state">No matching records.</div>';
      $("newer").disabled = offset === 0; $("older").disabled = data.events.length < PAGE;
      $("page-note").textContent = data.events.length ? `Records ${offset + 1} to ${offset + data.events.length}, newest first.` : "";
      $("export-csv").href = "/api/audit/export?" + params({ format: "csv" }).toString();
      $("export-json").href = "/api/audit/export?" + params({ format: "json" }).toString();
    } catch (error) { $("audit-table").innerHTML = `<div class="inline-status error" role="alert">${esc(error.message)}</div>`; }
  }

  CS.initPage("audit").then(() => {
    $("f-apply").addEventListener("click", () => { offset = 0; load(); });
    $("newer").addEventListener("click", () => { offset = Math.max(0, offset - PAGE); load(); });
    $("older").addEventListener("click", () => { offset += PAGE; load(); });
    $("verify").addEventListener("click", async () => {
      const n = $("verify-status"); n.hidden = false;
      try {
        const r = await CS.api("/api/audit/verify");
        n.className = "inline-status " + (r.ok ? "success" : "error");
        n.textContent = r.ok ? `Integrity check passed: ${r.records} record(s) form an unbroken chain.` : `INTEGRITY PROBLEM in ${r.file || "the log"} line ${r.line}: ${r.problem}. Records up to this point checked fine.`;
      } catch (error) { n.className = "inline-status error"; n.textContent = error.message; }
      load();
    });
    load();
  });
})();
