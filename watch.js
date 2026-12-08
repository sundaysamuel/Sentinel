/* Cyber Suite - shared rendering for Nigeria Threat Watch items (alerts page and Threat Intelligence). */
(function (root) {
  "use strict";
  const esc = (root.CS && root.CS.esc) || ((v) => String(v));
  const SECTORS = { banking: "Banking and finance", education: "Education", government: "Government", telecom: "Telecoms", health: "Health", energy: "Energy and oil", other: "Other or unknown" };
  const KINDS = { kev: "Exploited vulnerability", victim: "Ransomware victim", news: "News and advisory", ioc: "Malicious address" };
  const safe = (u) => (root.CS && root.CS.safeUrl ? root.CS.safeUrl(u) : null);
  const when = (ts) => (root.CS && root.CS.fmtTime ? root.CS.fmtTime(ts) : String(ts));

  const dayLabel = (ts) => {
    const k = root.CS.dayKey(ts); if (!k) return "Earlier";
    const today = root.CS.dayKey(Date.now()), yest = root.CS.dayKey(Date.now() - 86400000);
    if (k === today) return "Today"; if (k === yest) return "Yesterday";
    return root.CS.fmtDay(ts);
  };
  const shortDate = (ts) => (root.CS.dayKey(ts) ? root.CS.fmtDay(ts).replace(/ \d{4}$/, "") : "");

  // One compact row; click to open the details (summary, tags, links). Opening an unread row marks it read (alerts page).
  function itemCard(it, opts) {
    const o = opts || {};
    const sev = ["critical", "high", "medium", "low"].includes(it.severity) ? it.severity : "medium";
    const link = safe(it.link);
    const actions = [];
    if (link) actions.push(`<a href="${esc(link)}" target="_blank" rel="noopener noreferrer">Read the source</a>`);
    if (it.cve && /^CVE-\d{4}-\d{4,7}$/.test(it.cve)) actions.push(`<a href="/reports.html?cve=${encodeURIComponent(it.cve)}">Create a CVE report</a>`);
    if (it.ip) actions.push(`<a href="/scanner.html?ip=${encodeURIComponent(it.ip)}">Analyze this address</a>`);
    if (o.withRead && !it.read) actions.push(`<button type="button" class="btn btn-secondary small-btn mark-read" data-id="${esc(it.id)}">Mark as read</button>`);
    const sector = it.sector && SECTORS[it.sector] ? `<span class="tag" title="Guessed from names and wording, not verified">sector (inferred): ${esc(SECTORS[it.sector])}</span>` : "";
    const state = it.state ? `<span class="tag" title="Inferred from a place name in the text">${esc(it.state)}</span>` : "";
    const when_ = it.published ? `<span class="tag">${esc(when(it.published))}</span>` : "";
    const lead = [it.scope === "nigeria" ? (it.state || "Nigeria") : "Worldwide", it.sector && it.scope === "nigeria" && SECTORS[it.sector] && it.sector !== "other" ? SECTORS[it.sector] : null, it.published ? shortDate(it.published) : null].filter(Boolean).join(" · ");
    return `<details class="alert-row sev-${sev}${it.read ? "" : " unread"}" data-id="${esc(it.id)}" data-unread="${it.read ? "0" : "1"}">
      <summary><i class="sev-dot" aria-hidden="true"></i><span class="row-title">${esc(it.title)}</span><span class="row-meta">${esc(lead)}</span></summary>
      <div class="row-body">
        <p>${esc(it.summary || "No further detail was published.")}</p>
        <div class="alert-meta">${CS.pill ? CS.pill(sev) : esc(sev)}
          <span class="tag">${esc(KINDS[it.kind] || it.kind)}</span><span class="tag">${it.scope === "nigeria" ? "Nigeria" : "Worldwide"}</span>${state}${sector}${when_}
          <span class="tag">${esc(it.source || "")}</span></div>
        ${actions.length ? `<div class="alert-actions">${actions.join(" ")}</div>` : ""}
      </div>
    </details>`;
  }

  // A readable advisory card (Threat Intelligence page). Same data as the compact rows, laid out for reading.
  function advisoryCard(it) {
    const sev = ["critical", "high", "medium", "low"].includes(it.severity) ? it.severity : "medium";
    const link = safe(it.link);
    const actions = [];
    if (link) actions.push(`<a class="btn btn-secondary small-btn" href="${esc(link)}" target="_blank" rel="noopener noreferrer">Read the source</a>`);
    if (it.cve && /^CVE-\d{4}-\d{4,7}$/.test(it.cve)) actions.push(`<a class="btn btn-secondary small-btn" href="/reports.html?cve=${encodeURIComponent(it.cve)}">CVE report</a>`);
    const tags = [];
    tags.push(`<span class="tag">${it.scope === "nigeria" ? "Nigeria" : "Worldwide"}</span>`);
    if (it.state) tags.push(`<span class="tag" title="Inferred from a place name in the text">${esc(it.state)}</span>`);
    if (it.sector && SECTORS[it.sector] && it.sector !== "other") tags.push(`<span class="tag" title="Guessed from names and wording, not verified">${esc(SECTORS[it.sector])}</span>`);
    if (it.cve) tags.push(`<span class="tag">${esc(it.cve)}</span>`);
    const summary = String(it.summary || "No further detail was published.");
    const when_ = it.published ? `${root.CS.fmtDay(it.published)}, ${root.CS.ago(it.published)}` : "date not published";
    return `<article class="adv sev-${sev}" data-id="${esc(it.id)}">
      <div class="adv-top"><span class="adv-kind kind-${esc(it.kind)}">${esc(KINDS[it.kind] || it.kind)}</span>${CS.pill ? CS.pill(sev) : esc(sev)}</div>
      <h4>${esc(it.title)}</h4>
      <p class="adv-meta">${esc(it.source || "Unknown source")} &middot; <time title="${esc(it.published ? when(it.published) : "")}">${esc(when_)}</time></p>
      <p class="adv-sum">${esc(summary)}</p>
      ${summary.length > 220 ? '<button type="button" class="adv-more" data-more>Show more</button>' : ""}
      <div class="adv-tags">${tags.join("")}</div>
      ${actions.length ? `<div class="adv-actions">${actions.join(" ")}</div>` : ""}
    </article>`;
  }

  // Groups already-sorted items under Today / Yesterday / This week / date headings.
  function groupedList(items, opts) {
    let last = null, html = "";
    for (const it of items) {
      const label = dayLabel(it.published || it.detected);
      if (label !== last) { html += `<h4 class="day-head">${esc(label)}</h4>`; last = label; }
      html += itemCard(it, opts);
    }
    return html;
  }

  // Every source is shown with its real state; a failed source is never shown as "no threats".
  function sourceBadges(sources) {
    const entries = Object.values(sources || {});
    if (!entries.length) return '<span class="meta">No collection has finished yet. The first run starts a few seconds after the server starts.</span>';
    return entries.map((s) => {
      const ok = s.status === "ok";
      const dot = ok ? "#22c55e" : "#ef4444";
      const text = ok ? ` &middot; ${esc(s.count)}` : " &middot; unavailable";
      return `<span class="source-badge" title="${esc(ok ? "Last success " + when(s.lastOk) : s.error || "unavailable")}"><i style="background:${dot}"></i>${esc(s.label || "")}${text}</span>`;
    }).join("");
  }

  function sourceProblems(sources) {
    return Object.values(sources || {}).filter((s) => s.status === "failed").map((s) => `${s.label || "Source"}: ${s.error || "unavailable"}`);
  }

  const api = { SECTORS, KINDS, advisoryCard, itemCard, groupedList, dayLabel, sourceBadges, sourceProblems };
  root.CyberWatch = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof window !== "undefined" ? window : globalThis);
