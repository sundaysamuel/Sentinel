(function () {
  "use strict";
  const { esc, fmtTime } = CS;
  const $ = (id) => document.getElementById(id);
  let current = null;   // last generated report model

  function status(message, isError) {
    const node = $("export-status");
    node.className = "inline-status " + (isError ? "error" : "success");
    node.textContent = message;
  }

  function download(name, content, type) {
    const blob = new Blob([content], { type });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url; a.download = name;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  }

  function previewCve(m) {
    const c = m.cve || {};
    const refs = (c.references || []).map((r) => ({ label: r.label, url: CS.safeUrl(r.url) })).filter((r) => r.url);
    return `
      <div class="topline"><div><strong class="big-ip">${esc(m.ip)}</strong>${c.name ? `<div class="meta">${esc(c.name)}</div>` : ""}<div class="meta">CVE report ${esc(m.reportId)} &middot; ${esc(fmtTime(m.generatedAt))}</div></div>${CS.pill(m.overall.severity)}</div>
      <div class="detail-grid">
        <div class="mini-card"><strong>CVSS</strong>${c.cvss === null || c.cvss === undefined ? "n/a" : esc(c.cvss)}</div>
        <div class="mini-card"><strong>EPSS</strong>${c.epss === null || c.epss === undefined ? "n/a" : esc(Math.round(c.epss * 100)) + "%"}</div>
        <div class="mini-card"><strong>CISA KEV</strong>${c.kev ? "Yes - known exploited" : "Not listed"}</div>
        <div class="mini-card"><strong>Published</strong>${c.published ? esc(String(c.published).slice(0, 10)) : "n/a"}</div>
      </div>
      <p>${esc(c.summary || "No description available.")}</p>
      <h5 class="sub">References</h5>
      <ul class="plain">${refs.map((r) => `<li>${esc(r.label)}: <a href="${esc(r.url)}" target="_blank" rel="noopener noreferrer">${esc(r.url)}</a></li>`).join("")}</ul>
      <h5 class="sub">Analysed hosts associated with this CVE</h5>
      ${(c.affectedHosts || []).length ? CS.list((c.affectedHosts || []).map((h) => `${h.ip} (analysed ${fmtTime(h.analysedAt)})`)) : '<p class="meta">None among your stored exposure results.</p>'}
      <h5 class="sub">Next steps</h5>${CS.list(m.nextSteps)}
      <p class="meta">${esc(m.disclaimer)}</p>`;
  }

  function preview(m) {
    if (m.kind === "cve") return previewCve(m);
    const part = (title, inv) => inv ? `<h5 class="sub">${esc(title)}</h5>
      <div class="detail-grid">
        <div class="mini-card"><strong>Result</strong>${esc(inv.result.classification)}</div>
        <div class="mini-card"><strong>Severity</strong>${CS.pill(inv.severity)}</div>
        <div class="mini-card"><strong>Score / confidence</strong>${esc(CS.scoreText(inv))} / ${esc(inv.confidence)}</div>
        <div class="mini-card"><strong>Priority</strong>${esc(inv.priority)}</div>
      </div>${CS.providerTable(inv.result.providers)}` : "";
    return `
      <div class="topline"><div><strong class="big-ip">${esc(m.ip)}</strong><div class="meta">Report ${esc(m.reportId)} &middot; ${esc(fmtTime(m.generatedAt))}</div></div>${CS.pill(m.overall.severity)}</div>
      ${m.errors.length ? `<div class="inline-status error"><strong>Provider problems</strong>${CS.list(m.errors)}</div>` : ""}
      ${part("Reputation analysis", m.reputation)}${part("Exposure analysis (passive)", m.exposure)}
      <h5 class="sub">Next steps</h5>${CS.list(m.nextSteps)}
      <p class="meta">${esc(m.disclaimer)}</p>`;
  }

  async function fetchFormat(id, format) {
    return CS.api(`/api/reports/${encodeURIComponent(id)}?format=${format}`, { raw: true });
  }

  function enableExports(on) { ["preview-report", "export-json", "export-txt", "export-html", "export-pdf"].forEach((id) => { $(id).disabled = !on; }); }

  async function loadSaved() {
    try {
      const data = await CS.api("/api/reports");
      $("history").innerHTML = data.reports.length ? data.reports.map((r) => `
        <div class="history-item">
          <div class="topline"><strong>${esc(r.ip)}</strong>${CS.pill(r.severity)}</div>
          <p class="meta">${esc(r.reportId)} &middot; ${esc(fmtTime(r.generatedAt))}</p>
          <button class="btn btn-secondary small-btn open-report" type="button" data-id="${esc(r.reportId)}">Open</button>
        </div>`).join("") : '<div class="empty-state">No saved reports yet.</div>';
    } catch (error) { $("history").innerHTML = `<div class="inline-status error">${esc(error.message)}</div>`; }
  }

  async function loadCveOptions() {
    try {
      const data = await CS.api("/api/investigations?type=exposure");
      const ids = new Set();
      data.investigations.forEach((i) => ((i.result && i.result.vulnerabilities) || []).forEach((v) => ids.add(v.cve)));
      $("report-cve-options").innerHTML = [...ids].slice(0, 100).map((c) => `<option value="${esc(c)}"></option>`).join("");
    } catch (e) { /* the list is only a convenience */ }
  }

  async function loadOptions() {
    try {
      const data = await CS.api("/api/investigations");
      const ips = [...new Set(data.investigations.filter((i) => !i.legacy).map((i) => i.ip))];
      $("report-ip-options").innerHTML = ips.map((ip) => `<option value="${esc(ip)}"></option>`).join("");
      if (!ips.length) status("No analyses yet. Run one in IP Lab or Exposure Analysis first.", false);
      return ips;
    } catch (e) { return []; }
  }

  function show(model) {
    current = model;
    const out = $("report-preview");
    out.className = "output";
    out.innerHTML = preview(model);
    enableExports(true);
  }

  async function generate(ip) {
    const button = $("report-form").querySelector("button[type=submit]");
    CS.setBusy(button, true, "Generating...");
    try {
      const data = await CS.api("/api/reports", { method: "POST", body: { ip } });
      show(data.report);
      status(`Report ${data.report.reportId} created and saved in the reports folder.`);
      loadSaved();
    } catch (error) { status(error.message, true); }
    finally { CS.setBusy(button, false); }
  }

  async function generateCve(id) {
    const button = $("cve-report-form").querySelector("button[type=submit]");
    CS.setBusy(button, true, "Generating...");
    try {
      const data = await CS.api("/api/reports", { method: "POST", body: { cve: id } });
      show(data.report);
      status(`CVE report ${data.report.reportId} created and saved in the reports folder.`);
      loadSaved();
    } catch (error) { status(error.message, true); }
    finally { CS.setBusy(button, false); }
  }

  CS.initPage("reports").then(async () => {
    $("cve-report-form").addEventListener("submit", (event) => {
      event.preventDefault();
      const id = $("report-cve").value.trim().toUpperCase();
      if (!/^CVE-\d{4}-\d{4,7}$/.test(id)) { status("Enter a CVE id like CVE-2021-44228.", true); return; }
      generateCve(id);
    });
    loadCveOptions();
    $("report-form").addEventListener("submit", (event) => {
      event.preventDefault();
      const ip = $("report-ip").value.trim();
      if (!ip) { status("Enter an address you have already analyzed.", true); return; }
      generate(ip);
    });
    $("history").addEventListener("click", async (event) => {
      const b = event.target.closest(".open-report");
      if (!b) return;
      try { show(await CS.api(`/api/reports/${encodeURIComponent(b.dataset.id)}?format=json`)); status("Report loaded."); }
      catch (error) { status(error.message, true); }
    });
    const guard = (fn) => async () => { if (!current) return; try { await fn(); } catch (e) { status(e.message, true); } };
    $("export-json").addEventListener("click", guard(async () => download(`${current.reportId}.json`, JSON.stringify(current, null, 2), "application/json")));
    $("export-txt").addEventListener("click", guard(async () => download(`${current.reportId}.txt`, await fetchFormat(current.reportId, "txt"), "text/plain")));
    $("export-html").addEventListener("click", guard(async () => download(`${current.reportId}.html`, await fetchFormat(current.reportId, "html"), "text/html")));
    $("export-pdf").addEventListener("click", guard(async () => download(`${current.reportId}.pdf`, CSPdf.buildReportPdf(current), "application/pdf")));
    const save = {
      json: () => download(`${current.reportId}.json`, JSON.stringify(current, null, 2), "application/json"),
      txt: async () => download(`${current.reportId}.txt`, await fetchFormat(current.reportId, "txt"), "text/plain"),
      html: async () => download(`${current.reportId}.html`, await fetchFormat(current.reportId, "html"), "text/html"),
      pdf: () => download(`${current.reportId}.pdf`, CSPdf.buildReportPdf(current), "application/pdf")
    };
    $("preview-report").addEventListener("click", guard(async () => {
      const [html, txt] = await Promise.all([fetchFormat(current.reportId, "html"), fetchFormat(current.reportId, "txt")]);
      const run = (fn) => async () => { try { await fn(); } catch (e) { status(e.message, true); } };
      CS.previewDocument({ title: `Report ${current.reportId}`,
        views: [{ label: "Document", kind: "html", content: html }, { label: "Plain text", kind: "text", content: txt }, { label: "JSON", kind: "text", content: JSON.stringify(current, null, 2) }],
        downloads: [{ label: "Download PDF", run: run(save.pdf) }, { label: "Download HTML", run: run(save.html) }, { label: "Download TXT", run: run(save.txt) }, { label: "Download JSON", run: run(save.json) }] });
    }));
    const ips = await loadOptions();
    loadSaved();
    const prefillCve = CS.getQuery("cve");
    if (prefillCve && /^CVE-\d{4}-\d{4,7}$/i.test(prefillCve)) { $("report-cve").value = prefillCve.toUpperCase(); generateCve(prefillCve.toUpperCase()); return; }
    const prefill = CS.getQuery("ip");
    if (prefill) { $("report-ip").value = prefill; generate(prefill); } else if (ips.length === 1) { $("report-ip").value = ips[0]; }
  });
})();
