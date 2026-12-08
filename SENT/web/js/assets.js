(function () {
  "use strict";
  const { esc, fmtTime } = CS;
  const $ = (id) => document.getElementById(id);
  const say = (el, kind, text) => { el.hidden = false; el.className = "inline-status " + kind; el.textContent = text; };
  const PILL = { P1: "critical", P2: "high", P3: "medium", P4: "low" };

  async function loadSummary() {
    try {
      const s = await CS.api("/api/vulns/summary");
      $("m-p1").textContent = s.openByPriority.P1; $("m-p1-n").textContent = `${s.assets} assets, ${s.findings} findings`;
      $("m-p2").textContent = s.openByPriority.P2; $("m-p2-n").textContent = `P3 ${s.openByPriority.P3}, P4 ${s.openByPriority.P4}`;
      $("m-over").textContent = s.overdue; $("m-over-n").textContent = s.meanDaysToFix == null ? "No fixes recorded yet" : `Mean ${s.meanDaysToFix} days to fix`;
      $("m-kev").textContent = s.openKev; $("m-kev-n").textContent = s.averageOpenAgeDays == null ? "" : `Open findings average ${s.averageOpenAgeDays} days old`;
    } catch (e) { $("m-p1-n").textContent = e.message; }
  }

  async function loadFindings() {
    const p = new URLSearchParams(); const st = $("f-status").value;
    if ($("f-q").value.trim()) p.set("q", $("f-q").value.trim());
    if ($("f-prio").value) p.set("priority", $("f-prio").value);
    if (st && st !== "all") p.set("status", st);
    try {
      const d = await CS.api("/api/vulns?" + p.toString());
      let rows = d.findings; if (!st) rows = rows.filter((f) => f.status === "open" || f.status === "in_progress");
      const w = CS.can("vuln.write");
      $("f-table").innerHTML = rows.length ? `<table class="provider-table"><thead><tr><th>Priority</th><th>Finding</th><th>Asset</th><th>Risk</th><th>Due</th><th>Status</th></tr></thead><tbody>${rows.map((f) => `<tr><td><span class="pill ${PILL[f.priority] || "low"}">${esc(f.priority)}</span>${f.kev ? ' <span class="pill high tiny">KEV</span>' : ""}</td>
        <td><strong>${esc(f.cve || "")}</strong> ${esc(f.title || "")}<div class="meta">${esc(f.confidence || "")}${f.port ? " &middot; port " + esc(f.port) : ""}</div></td>
        <td>${esc(f.assetName)}<div class="meta">${esc(f.assetCriticality || "")}</div></td><td>${esc(f.riskScore)}</td>
        <td>${esc(fmtTime(f.due))}${f.overdue ? ' <span class="pill high tiny">overdue</span>' : ""}</td>
        <td>${w ? `<select data-id="${esc(f.id)}" aria-label="Status of ${esc(f.cve || f.title)}">${["open", "in_progress", "fixed", "mitigated", "accepted_risk", "false_positive"].map((s) => `<option${s === f.status ? " selected" : ""}>${s}</option>`).join("")}</select>` : esc(f.status)}</td></tr>`).join("")}</tbody></table>` : '<div class="empty-state">No findings match. Import a scan result below.</div>';
    } catch (e) { say($("f-msg"), "error", e.message); }
  }

  async function loadAssets() {
    try {
      const d = await CS.api("/api/assets");
      $("a-table").innerHTML = d.assets.length ? `<table class="provider-table"><thead><tr><th>Asset</th><th>Addresses</th><th>Criticality</th><th>Open findings</th><th>Top risk</th></tr></thead><tbody>${d.assets.map((a) => `<tr><td><strong>${esc(a.name)}</strong>${a.internetFacing ? ' <span class="pill medium tiny">internet-facing</span>' : ""}<div class="meta">${esc(a.owner || "")} &middot; ${esc(a.source || "")}</div></td><td>${esc((a.ips || []).join(", "))}</td><td>${esc(a.criticality)}</td><td>${esc(a.openFindings)}</td><td>${esc(a.topRisk)}</td></tr>`).join("")}</tbody></table>` : '<div class="empty-state">No assets yet.</div>';
    } catch (e) { say($("a-msg"), "error", e.message); }
  }

  CS.initPage("assets").then(() => {
    loadSummary(); loadFindings(); loadAssets();
    if (CS.can("asset.write")) $("a-add").hidden = false;
    if (CS.can("vuln.write")) $("import-section").hidden = false;
    $("f-apply").addEventListener("click", loadFindings);
    $("f-table").addEventListener("change", async (ev) => {
      const id = ev.target.dataset && ev.target.dataset.id; if (!id) return;
      const body = { id, status: ev.target.value };
      if (["fixed", "mitigated", "false_positive"].includes(body.status)) { const n = prompt("A short note is required (what changed?)"); if (n === null) return loadFindings(); body.note = n; }
      if (body.status === "accepted_risk") {
        const r = prompt("Why is this risk acceptable? (at least 10 characters)"); if (r === null) return loadFindings();
        const days = prompt("Accept for how many days? (1 to 365)", "90"); if (days === null) return loadFindings();
        body.acceptReason = r; body.acceptUntil = new Date(Date.now() + Number(days) * 86400000).toISOString();
      }
      try { await CS.api("/api/vulns/update", { method: "POST", body }); say($("f-msg"), "success", "Updated."); } catch (e) { say($("f-msg"), "error", e.message); }
      loadSummary(); loadFindings();
    });
    $("a-save").addEventListener("click", async () => {
      const body = { name: $("a-name").value, ips: $("a-ips").value.split(",").map((s) => s.trim()).filter(Boolean), criticality: $("a-crit").value, owner: $("a-owner").value, internetFacing: $("a-ext").checked };
      try { await CS.api("/api/assets", { method: "POST", body }); say($("a-msg"), "success", "Asset added."); $("a-name").value = ""; loadAssets(); } catch (e) { say($("a-msg"), "error", e.message); }
    });
    const imp = (url, label) => async () => {
      try { const r = await CS.api(url, { method: "POST", body: { text: $("i-text").value } }); say($("i-msg"), "success", `${label}: ${[["added", r.added], ["updated", r.updated], ["reopened", r.reopened], ["skipped", r.skipped], ["new assets", r.assetsCreated], ["assets", r.assets], ["ports", r.ports]].filter((x) => x[1] != null).map((x) => x[1] + " " + x[0]).join(", ")}.`); $("i-text").value = ""; loadSummary(); loadFindings(); loadAssets(); } catch (e) { say($("i-msg"), "error", e.message); }
    };
    $("i-csv").addEventListener("click", imp("/api/vulns/import", "CSV imported"));
    $("i-nmap").addEventListener("click", imp("/api/assets/import-nmap", "Nmap imported"));
  });
})();
