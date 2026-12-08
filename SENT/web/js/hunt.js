(function () {
  "use strict";
  const { esc, fmtTime } = CS;
  const $ = (id) => document.getElementById(id);
  const say = (el, kind, text) => { el.hidden = false; el.className = "inline-status " + kind; el.textContent = text; };
  const STATE_CLASS = { covered: "cov-covered", partial: "cov-partial", disabled: "cov-disabled", gap: "cov-gap" };
  const qtext = (q) => Object.entries(q || {}).map(([k, v]) => ({ q: "text", sourceIp: "address", hours: "hours back" }[k] || k) + " " + v).join(", ");

  const STATE_TEXT = { covered: "Covered", partial: "Partial", disabled: "Rule is off", gap: "Gap" };
  const STATE_HELP = {
    covered: "At least one enabled rule detects this technique.",
    partial: "Only a sub-technique has an enabled rule, so some variants are watched and others are not.",
    disabled: "A rule exists for this technique but it is switched off. Turn it on under Detection rules to cover it.",
    gap: "No rule maps to this technique yet. Add a custom rule or import a Sigma rule tagged with this technique id to cover it.",
  };
  let cov = null, filter = "all", openId = null;

  function drawCoverage() {
    const c = cov, s = c.summary;
    const all = c.tactics.flatMap((t) => t.techniques);
    const uniq = new Map(); all.forEach((x) => { if (!uniq.has(x.id)) uniq.set(x.id, x); });
    const n = { covered: 0, partial: 0, disabled: 0, gap: 0 }; uniq.forEach((x) => { n[x.state] += 1; });
    const total = uniq.size || 1;
    $("t-sum").textContent = `${s.covered} of ${s.curatedTechniques} techniques in the curated subset have an enabled rule (${s.partial} partial). ${s.enabledRules} of ${s.rulesWithTechnique} rules are enabled.`;
    $("t-bars").innerHTML = `
      <div class="cov-big"><strong>${Math.round((n.covered / total) * 100)}%</strong><span>covered</span></div>
      <div class="cov-stack" role="img" aria-label="${n.covered} covered, ${n.partial} partial, ${n.disabled} rule off, ${n.gap} gaps">
        ${["covered", "partial", "disabled", "gap"].map((k) => `<i class="cs-${k}" style="width:${(n[k] / total) * 100}%"></i>`).join("")}
      </div>
      <div class="cov-counts">${["covered", "partial", "disabled", "gap"].map((k) => `<span><i class="cs-${k}"></i>${STATE_TEXT[k]} <b>${n[k]}</b></span>`).join("")}</div>`;
    $("t-grid").innerHTML = c.tactics.map((t) => {
      const cv = t.techniques.filter((x) => x.state === "covered").length;
      return `<div class="tactic"><div class="tactic-head"><b>${esc(t.name)}</b><span>${cv}/${t.techniques.length}</span></div>
        ${t.techniques.map((x) => `<button type="button" class="tech ${esc(x.state)}${openId === x.id ? " sel" : ""}" data-tech="${esc(x.id)}" ${filter !== "all" && x.state !== filter ? "hidden" : ""} title="${esc(x.name)}: ${esc(STATE_TEXT[x.state])}"><span class="pill ${STATE_CLASS[x.state]} tiny">${esc(x.id)}</span><span class="tech-name">${esc(x.name)}</span>${x.alerts30d ? `<span class="tech-alerts">${esc(x.alerts30d)} alert${x.alerts30d === 1 ? "" : "s"}</span>` : ""}</button>`).join("")}</div>`;
    }).join("") + (c.otherTechniques.length ? `<div class="tactic"><div class="tactic-head"><b>Other</b><span>${c.otherTechniques.length}</span></div>${c.otherTechniques.map((x) => `<span class="tech other"><span class="pill low tiny">${esc(x.id)}</span><span class="tech-name">${esc(x.rule)}${x.enabled ? "" : " (off)"}</span></span>`).join("")}</div>` : "");
  }

  function showTech(id) {
    const x = cov.tactics.flatMap((t) => t.techniques).find((q) => q.id === id);
    const box = $("t-detail");
    if (!x) { box.hidden = true; return; }
    openId = id; box.hidden = false;
    const tactics = cov.tactics.filter((t) => t.techniques.some((q) => q.id === id)).map((t) => t.name).join(", ");
    box.className = "cov-detail " + x.state;
    box.innerHTML = `<div class="topline"><div><span class="pill ${STATE_CLASS[x.state]}">${esc(STATE_TEXT[x.state])}</span> <strong>${esc(x.id)} ${esc(x.name)}</strong></div><button type="button" class="btn btn-secondary small-btn" id="t-close">Close</button></div>
      <p>${esc(STATE_HELP[x.state])}</p>
      <p class="meta">Tactic: ${esc(tactics)}. Alerts raised in the last 30 days: <b>${esc(x.alerts30d || 0)}</b>. ${x.rules.length ? "Rules: " + x.rules.map((r) => `<code>${esc(r)}</code>`).join(" ") : "No rules mapped."} <a href="https://attack.mitre.org/techniques/${encodeURIComponent(x.id).replace("%2E", "/")}/" target="_blank" rel="noopener noreferrer">Read about this technique on MITRE ATT&amp;CK</a></p>`;
    drawCoverage();
    box.scrollIntoView({ block: "nearest", behavior: "smooth" });
  }

  async function loadCoverage() {
    const msg = $("t-msg");
    try {
      cov = await CS.api("/api/attack/coverage");
      msg.hidden = true;
      drawCoverage();
    } catch (e) {
      msg.hidden = false; msg.className = "inline-status error";
      msg.innerHTML = `Coverage could not be loaded: ${esc(e.message)} <button type="button" class="btn btn-secondary small-btn" id="t-retry">Try again</button>`;
      $("t-sum").textContent = "Coverage unavailable.";
    }
  }

  function query() {
    const q = {}; for (const [k, id] of [["q", "h-q"], ["sourceIp", "h-ip"], ["user", "h-user"], ["host", "h-host"], ["hours", "h-hours"]]) { const v = $(id).value.trim(); if (v) q[k] = v; } return q;
  }

  async function search() {
    try {
      const r = await CS.api("/api/hunts/search", { method: "POST", body: { query: query(), archive: $("h-arch").checked } });
      const top = (a) => a.map((x) => esc(x.value) + " (" + x.count + ")").join(", ") || "none";
      $("h-out").innerHTML = `<p class="meta">${r.count} event(s) shown from the ${esc(r.scope)} scope (${esc(r.scanned)} scanned${r.truncated ? ", scan limit reached" : ""}). Top addresses: ${top(r.topIps)}. Top users: ${top(r.topUsers)}. Top hosts: ${top(r.topHosts)}.</p>` + (r.events.length ? `<table class="provider-table"><thead><tr><th>Time</th><th>Source</th><th>Host</th><th>User</th><th>Address</th><th>Message</th></tr></thead><tbody>${r.events.slice(0, 100).map((e) => `<tr><td>${esc(fmtTime(e.timestamp))}</td><td>${esc(e["log.source"])}</td><td>${esc(e["host.name"] || "")}</td><td>${esc(e["user.name"] || "")}</td><td>${esc(e["source.ip"] || "")}</td><td>${esc(e.message || "")}</td></tr>`).join("")}</tbody></table>` : '<div class="empty-state">No events matched.</div>');
      if (CS.can("hunt.write")) $("h-save").hidden = false;
    } catch (e) { say($("h-msg"), "error", e.message); }
  }

  async function loadSaved() {
    try {
      const d = await CS.api("/api/hunts"); const w = CS.can("hunt.write");
      $("s-table").innerHTML = d.hunts.length ? `<table class="provider-table"><thead><tr><th>Hunt</th><th>Query</th><th>Last run</th><th></th></tr></thead><tbody>${d.hunts.map((h) => `<tr><td><strong>${esc(h.name)}</strong> ${h.technique ? `<span class="pill low tiny">${esc(h.technique)}</span>` : ""}<div class="meta">by ${esc(h.createdBy)}</div></td><td>${esc(qtext(h.query))}</td><td>${h.lastRunAt ? esc(fmtTime(h.lastRunAt)) + " (" + esc(h.lastCount) + " events)" : "never"}</td><td><button class="btn btn-secondary" data-run="${esc(h.id)}" type="button">Run</button>${w ? ` <button class="btn btn-secondary" data-del="${esc(h.id)}" type="button">Delete</button>` : ""}</td></tr>`).join("")}</tbody></table>` : '<div class="empty-state">No saved hunts.</div>';
    } catch (e) { say($("h-msg"), "error", e.message); }
  }

  CS.initPage("hunt").then(() => {
    loadCoverage(); loadSaved();
    document.addEventListener("click", (ev) => {
      const t = ev.target.closest("[data-tech]"); if (t) { showTech(t.dataset.tech); return; }
      if (ev.target.closest("#t-close")) { openId = null; $("t-detail").hidden = true; if (cov) drawCoverage(); return; }
      if (ev.target.closest("#t-retry")) { loadCoverage(); return; }
      const f = ev.target.closest("#t-filter [data-f]");
      if (f && cov) { filter = f.dataset.f; document.querySelectorAll("#t-filter [data-f]").forEach((b) => b.classList.toggle("active", b === f)); drawCoverage(); }
    });
    if (CS.can("rule.manage")) $("sigma-section").hidden = false;
    $("h-go").addEventListener("click", search);
    $("hs-go").addEventListener("click", async () => { try { await CS.api("/api/hunts", { method: "POST", body: { name: $("hs-name").value, technique: $("hs-tech").value, query: query() } }); say($("h-msg"), "success", "Hunt saved."); loadSaved(); } catch (e) { say($("h-msg"), "error", e.message); } });
    $("hc-go").addEventListener("click", async () => { try { const r = await CS.api("/api/hunts/tocase", { method: "POST", body: { caseId: $("hc-case").value.trim(), title: $("hs-name").value || "ad hoc hunt", query: query() } }); say($("h-msg"), "success", `Summary of ${r.matched} event(s) added to ${r.case}.`); } catch (e) { say($("h-msg"), "error", e.message); } });
    $("s-table").addEventListener("click", async (ev) => {
      const d = ev.target.dataset || {};
      try {
        if (d.run) { const r = await CS.api("/api/hunts/run", { method: "POST", body: { id: d.run } }); say($("h-msg"), "success", `${r.hunt.name}: ${r.count} event(s).`); loadSaved(); }
        if (d.del) { await CS.api("/api/hunts/delete", { method: "POST", body: { id: d.del } }); loadSaved(); }
      } catch (e) { say($("h-msg"), "error", e.message); }
    });
    $("g-go").addEventListener("click", async () => {
      try { const r = await CS.api("/api/siem/rules/import-sigma", { method: "POST", body: { yaml: $("g-text").value } }); say($("g-msg"), r.imported.length ? "success" : "warning", `${r.imported.length} imported, ${r.unsupported.length} not imported.`); $("g-out").innerHTML = r.imported.map((x) => `Imported ${esc(x.id)}: ${esc(x.title)} (${esc(x.technique)})`).join("<br>") + (r.unsupported.length ? "<br>" + r.unsupported.map((x) => `Not imported: ${esc(x.title)} &mdash; ${esc(x.reason)}`).join("<br>") : ""); loadCoverage(); } catch (e) { say($("g-msg"), "error", e.message); }
    });
  });
})();
