/* Cyber Suite - shared front-end helpers.
 *
 * Rules this file follows:
 *  - Every value that came from the server or a provider goes through esc()
 *    before it is placed into HTML (providers can return hostile strings).
 *  - No credentials or data are kept in the browser: the session is an HttpOnly
 *    cookie held by the server, and all records live on the server.
 *  - Failures are shown as failures. Nothing here turns "unknown" into "clean".
 *  - Pure helpers are exported for unit tests (node --test).
 */
(function (root) {
  "use strict";

  const HTML_ESCAPES = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
  const esc = (v) => String(v === null || v === undefined ? "" : v).replace(/[&<>"']/g, (c) => HTML_ESCAPES[c]);

  const SEVERITIES = ["critical", "high", "medium", "low", "unknown"];
  const sevClass = (s) => (SEVERITIES.includes(s) ? s : "unknown");
  const sevLabel = (s) => (s === "unknown" ? "UNKNOWN" : String(s || "unknown").toUpperCase());
  const pill = (s, text) => `<span class="pill ${sevClass(s)}">${esc(text || sevLabel(s))}</span>`;

  /* Times are always shown in one fixed zone (Nigeria, WAT = UTC+1, no daylight saving), whatever
     the computer's own setting is, and in an unambiguous day-month-year form. The server stores UTC. */
  const TZ = (() => { try { return localStorage.getItem("cs-tz") || "Africa/Lagos"; } catch (e) { return "Africa/Lagos"; } })();
  const TZ_LABEL = TZ === "Africa/Lagos" ? "WAT" : TZ;
  const mkFmt = (o) => { try { return new Intl.DateTimeFormat("en-GB", Object.assign({ timeZone: TZ }, o)); } catch (e) { return new Intl.DateTimeFormat("en-GB", o); } };
  const F_FULL = mkFmt({ day: "2-digit", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit", hour12: false });
  const F_DAY = mkFmt({ day: "2-digit", month: "short", year: "numeric" });
  const F_CLOCK = mkFmt({ hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
  const F_KEY = (() => { try { return new Intl.DateTimeFormat("en-CA", { timeZone: TZ, year: "numeric", month: "2-digit", day: "2-digit" }); } catch (e) { return new Intl.DateTimeFormat("en-CA"); } })();
  const toDate = (ts) => { const d = ts instanceof Date ? ts : new Date(ts); return Number.isNaN(d.getTime()) ? null : d; };
  function fmtTime(ts) {
    if (!ts) return "n/a";
    const d = toDate(ts);
    return d ? `${F_FULL.format(d)} ${TZ_LABEL}` : String(ts);
  }
  function fmtDay(ts) { const d = toDate(ts); return d ? F_DAY.format(d) : "n/a"; }
  function fmtClock(ts) { const d = toDate(ts || Date.now()); return d ? `${F_CLOCK.format(d)} ${TZ_LABEL}` : "n/a"; }
  function dayKey(ts) { const d = toDate(ts); return d ? F_KEY.format(d) : ""; }
  function ago(ts) {
    const d = toDate(ts); if (!d) return "";
    const s = Math.round((Date.now() - d.getTime()) / 1000);
    if (s < 45) return "just now"; if (s < 90) return "1 min ago";
    const m = Math.round(s / 60); if (m < 60) return `${m} min ago`;
    const h = Math.round(m / 60); if (h < 24) return `${h} h ago`;
    const days = Math.round(h / 24); return days === 1 ? "yesterday" : `${days} days ago`;
  }

  function scoreText(inv) {
    return inv.score === null || inv.score === undefined ? "n/a" : `${inv.score}/100`;
  }

  const STATUS_TEXT = {
    ok: "OK", no_data: "No data", failed: "FAILED", unsupported: "Not supported", not_configured: "Not configured",
  };
  const statusClass = (s) => (s === "ok" ? "low" : s === "no_data" || s === "unsupported" ? "medium" : "high");

  /* ---------------------------------------------------------------- API */
  class ApiError extends Error {
    constructor(message, code, status, retryAfter) {
      super(message);
      this.name = "ApiError";
      this.code = code;
      this.status = status;
      this.retryAfter = retryAfter;
    }
  }

  let csrfToken = null;
  let currentUser = null;
  let currentInfo = null;

  // What this user may do. Mirrors the server's role table for SHOWING or HIDING controls only;
  // the server checks every request itself, so hiding a button is never the protection.
  const can = (perm) => !!currentInfo && Array.isArray(currentInfo.permissions) && (currentInfo.permissions.includes("*") || currentInfo.permissions.includes(perm));

  async function api(path, options = {}) {
    const method = options.method || "GET";
    const headers = {};
    const init = { method, headers, credentials: "same-origin" };
    if (method === "POST") {
      headers["Content-Type"] = "application/json";
      if (csrfToken) headers["X-CSRF-Token"] = csrfToken;
      init.body = JSON.stringify(options.body || {});
    }
    const controller = new AbortController();
    init.signal = controller.signal;
    const timer = setTimeout(() => controller.abort(), options.timeoutMs || 90000);
    let response;
    try {
      response = await fetch(path, init);
    } catch (error) {
      if (error && error.name === "AbortError") throw new ApiError("The server took too long to respond.", "timeout", 0);
      throw new ApiError("Cannot reach the Cyber Suite server. Make sure it is running (start-server.bat).", "unreachable", 0);
    } finally {
      clearTimeout(timer);
    }
    let data = null;
    const type = response.headers.get("content-type") || "";
    if (type.includes("application/json")) {
      try { data = await response.json(); } catch (e) { data = null; }
    } else if (options.raw) {
      data = await response.text();
    }
    if (!response.ok) {
      const err = (data && data.error) || {};
      if (response.status === 401 && err.code === "unauthenticated" && !location.pathname.endsWith("/login.html")) {
        location.href = "/login.html";
      }
      throw new ApiError(err.message || `Request failed (HTTP ${response.status}).`, err.code || "http_error", response.status, err.retryAfter);
    }
    return data;
  }

  async function loadSession() {
    const info = await api("/api/session");
    if (info.authenticated) { csrfToken = info.csrf; currentUser = info.username; currentInfo = info; }
    return info;
  }

  async function requireSession() {
    const info = await loadSession();
    if (!info.authenticated) { location.href = "/login.html"; return new Promise(() => {}); }
    return info;
  }

  async function setup(username, password, setupCode) {
    const body = { username, password };
    if (setupCode) body.setupCode = setupCode;
    const data = await api("/api/setup", { method: "POST", body });
    return data;
  }

  // Returns { mfaRequired, mfaToken } when a second factor is needed, otherwise signs in.
  async function login(username, password) {
    const data = await api("/api/login", { method: "POST", body: { username, password } });
    if (data.mfaRequired) return data;
    csrfToken = data.csrf; currentUser = data.username;
    return data;
  }

  async function loginMfa(mfaToken, code) {
    const data = await api("/api/login/mfa", { method: "POST", body: { mfaToken, code } });
    csrfToken = data.csrf; currentUser = data.username;
    return data;
  }

  async function resetPassword(username, token, newPassword) {
    return api("/api/password-reset", { method: "POST", body: { username, token, newPassword } });
  }

  async function logout() {
    try { await api("/api/logout", { method: "POST" }); } catch (e) { /* session may already be gone */ }
    location.href = "/login.html";
  }

  /* ---------------------------------------------------------- page shell */
  const PAGES = [
    { key: "dashboard", href: "/dashboard.html", label: "Dashboard" },
    { key: "scanner", href: "/scanner.html", label: "Exposure Analysis" },
    { key: "monitoring", href: "/monitoring.html", label: "Live Monitoring" },
    { key: "threat-intel", href: "/threat-intel.html", label: "Threat Intelligence" },
    { key: "alerts", href: "/alerts.html", label: "Alerts", badge: true },
    { key: "soc", href: "/soc.html", label: "SOC monitoring", perm: "siem.read" },
    { key: "intel", href: "/intel.html", label: "Indicators and feeds", perm: "ioc.read" },
    { key: "overview", href: "/overview.html", label: "SOC overview", perm: "siem.read" },
    { key: "cases", href: "/cases.html", label: "Cases", perm: "case.read" },
    { key: "assets", href: "/assets.html", label: "Assets and vulnerabilities", perm: "asset.read" },
    { key: "response", href: "/response.html", label: "Response workflows", perm: "soar.read" },
    { key: "hunt", href: "/hunt.html", label: "Hunting and ATT&CK", perm: "hunt.read" },
    { key: "reports", href: "/reports.html", label: "Reports" },
    { key: "admin", href: "/admin.html", label: "Users and access", perm: "users.read" },
    { key: "audit", href: "/audit.html", label: "Audit log", perm: "audit.read" },
    { key: "settings", href: "/settings.html", label: "Account and settings" },
    { key: "about", href: "/about.html", label: "About" },
  ];

  const NAV_GROUPS = [
    { title: "Investigate", keys: ["dashboard", "scanner", "threat-intel", "monitoring"] },
    { title: "Detect", keys: ["alerts", "soc", "intel", "hunt"] },
    { title: "Respond", keys: ["cases", "assets", "response"] },
    { title: "Report", keys: ["overview", "reports"] },
    { title: "Administer", keys: ["admin", "audit", "settings", "about"] },
  ];

  /* ---- light / dark theme: saved choice, otherwise the system setting ---- */
  function savedTheme() { try { return localStorage.getItem("cs-theme"); } catch (e) { return null; } }
  function currentTheme() { return savedTheme() || (window.matchMedia && matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light"); }
  function applyTheme(t) { document.documentElement.setAttribute("data-theme", t); }
  applyTheme(currentTheme());
  function toggleTheme() {
    const next = currentTheme() === "dark" ? "light" : "dark";
    try { localStorage.setItem("cs-theme", next); } catch (e) { /* storage can be blocked */ }
    applyTheme(next);
    const b = document.getElementById("theme-toggle");
    if (b) b.textContent = next === "dark" ? "Light mode" : "Dark mode";
  }

  function renderSidebar(page, username, roleLabel) {
    const root = document.getElementById("sidebar-root");
    if (!root) return;
    const visible = PAGES.filter((p) => !p.perm || can(p.perm));
    const groups = NAV_GROUPS.map((g) => ({ title: g.title, items: g.keys.map((k) => visible.find((p) => p.key === k)).filter(Boolean) })).filter((g) => g.items.length);
    const current = groups.find((g) => g.items.some((p) => p.key === page)) || groups[0];
    const tab = (g) => `<a href="${g.items[0].href}" class="${g === current ? "active" : ""}"${g === current ? ' aria-current="true"' : ""}>${g.title}</a>`;
    const link = (p) => `<a href="${p.href}" class="${p.key === page ? "active" : ""}"${p.key === page ? ' aria-current="page"' : ""}>${esc(p.label)}${p.badge ? ' <span id="alert-badge" class="nav-badge" hidden>0</span>' : ""}</a>`;
    root.outerHTML = `
      <div class="shell-head">
        <header class="topbar"><div class="topbar-inner">
          <a class="brand" href="/dashboard.html"><b>Cyber Suite</b><span>SOC Edition, interface v3</span></a>
          <nav class="nav" aria-label="Main"><div class="nav-groups">${groups.map(tab).join("")}</div></nav>
          <div class="topbar-user"><div><p id="sidebar-user">${esc(username || "")}</p>${roleLabel ? `<span class="small-label" id="sidebar-role">${esc(roleLabel)}</span>` : ""}</div><button id="theme-toggle" class="btn btn-secondary" type="button" title="Switch between light and dark">${currentTheme() === "dark" ? "Light mode" : "Dark mode"}</button><button id="logout-button" class="btn btn-secondary" type="button">Log out</button></div>
        </div></header>
        <nav class="subbar" aria-label="${esc(current ? current.title : "Pages")}"><div class="subbar-inner">${current ? current.items.map(link).join("") : ""}</div></nav>
      </div>`;
    const btn = document.getElementById("logout-button");
    if (btn) btn.addEventListener("click", logout);
    const tt = document.getElementById("theme-toggle");
    if (tt) tt.addEventListener("click", toggleTheme);
  }

  /* --------------------------------------------- alerts badge + desktop notices */
  let lastUnread = null;
  let baseTitle = null;
  async function pollAlerts() {
    try {
      const s = await api("/api/watch/summary", { timeoutMs: 15000 });
      const badge = document.getElementById("alert-badge");
      if (badge) { badge.textContent = s.unread > 99 ? "99+" : String(s.unread); badge.hidden = !s.unread; }
      if (baseTitle === null) baseTitle = document.title;
      document.title = (s.unread ? `(${s.unread}) ` : "") + baseTitle;
      if (lastUnread !== null && s.unread > lastUnread && typeof Notification !== "undefined" && Notification.permission === "granted" && s.latest && s.latest[0]) {
        const n = s.unread - lastUnread;
        try { new Notification(n > 1 ? `Cyber Suite: ${n} new alerts` : "Cyber Suite: new alert", { body: s.latest[0].title }); } catch (e) { /* notifications can be blocked */ }
      }
      lastUnread = s.unread;
      return s;
    } catch (e) { return null; }
  }
  function startAlertPolling() { pollAlerts(); setInterval(pollAlerts, 60000); }

  async function initPage(page) {
    const info = await requireSession();
    if (info.mustChange && page !== "settings") { location.href = "/settings.html"; return new Promise(() => {}); }
    renderSidebar(page, info.username, info.roleLabel);
    startAlertPolling();
    return info;
  }

  // Shows a document in a dialog before it is downloaded. The HTML is rendered in a sandboxed frame
  // (no scripts, no same-origin access), so a report can never act on the page that shows it.
  function previewDocument(opts) {
    let dlg = document.getElementById("preview-dialog");
    if (dlg) dlg.remove();
    dlg = document.createElement("dialog");
    dlg.id = "preview-dialog"; dlg.className = "preview-dialog";
    const views = opts.views || [];
    dlg.innerHTML = `<div class="pv-head"><div><p class="kicker">Preview</p><h3></h3></div><button type="button" class="btn btn-secondary pv-close">Close</button></div>
      <div class="pv-tabs" role="tablist"></div><div class="pv-body"></div><div class="pv-foot"><span class="meta">Nothing is downloaded until you choose a format.</span><span class="pv-downloads"></span></div>`;
    dlg.querySelector("h3").textContent = opts.title || "Document";
    const tabs = dlg.querySelector(".pv-tabs"), body = dlg.querySelector(".pv-body");
    function pick(i) {
      [...tabs.children].forEach((t, j) => { t.setAttribute("aria-selected", String(i === j)); t.classList.toggle("on", i === j); });
      body.textContent = "";
      const v = views[i];
      if (v.kind === "html") { const f = document.createElement("iframe"); f.setAttribute("sandbox", ""); f.title = v.label; f.srcdoc = v.content; body.appendChild(f); }
      else { const pre = document.createElement("pre"); pre.textContent = v.content; body.appendChild(pre); }
    }
    views.forEach((v, i) => { const b = document.createElement("button"); b.type = "button"; b.role = "tab"; b.textContent = v.label; b.addEventListener("click", () => pick(i)); tabs.appendChild(b); });
    const dls = dlg.querySelector(".pv-downloads");
    (opts.downloads || []).forEach((d) => { const b = document.createElement("button"); b.type = "button"; b.className = "btn btn-primary"; b.textContent = d.label; b.addEventListener("click", () => d.run()); dls.appendChild(b); });
    dlg.querySelector(".pv-close").addEventListener("click", () => dlg.close());
    dlg.addEventListener("click", (e) => { if (e.target === dlg) dlg.close(); });
    document.body.appendChild(dlg);
    if (views.length) pick(0);
    dlg.showModal();
  }

  let toastTimer = null;
  function toast(message, kind) {
    let node = document.getElementById("global-status");
    if (!node) {
      node = document.createElement("div");
      node.id = "global-status";
      node.setAttribute("role", "status");
      node.setAttribute("aria-live", "polite");
      document.body.appendChild(node);
    }
    node.className = "global-status " + (kind === "error" ? "error" : "success");
    node.textContent = message;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => node.classList.add("hidden"), kind === "error" ? 8000 : 3500);
  }

  function setBusy(button, busy, label) {
    if (!button) return;
    if (busy) { button.dataset.label = button.textContent; button.disabled = true; if (label) button.textContent = label; }
    else { button.disabled = false; if (button.dataset.label) button.textContent = button.dataset.label; }
  }

  function showError(node, message) {
    node.classList.remove("empty");
    node.innerHTML = `<div class="inline-status error" role="alert">${esc(message)}</div>`;
  }

  const getQuery = (name) => new URLSearchParams(location.search).get(name);

  /* ------------------------------------------------------ shared renderers */
  function providerTable(providers) {
    const rows = Object.values(providers || {}).sort((a, b) => String(a.label).localeCompare(String(b.label))).map((p) => `
      <tr class="prov-${esc(p.status)}">
        <td><strong>${esc(p.label)}</strong></td>
        <td><span class="pill ${statusClass(p.status)}">${esc(STATUS_TEXT[p.status] || p.status)}</span></td>
        <td>${esc(p.summary)}${p.error && p.status !== "failed" ? "" : ""}</td>
        <td class="meta">${esc(fmtTime(p.observedAt || p.fetchedAt))}${p.cached ? " (cached)" : ""}</td>
      </tr>`).join("");
    return `<div class="table-wrap"><table class="provider-table"><thead><tr><th>Source</th><th>Status</th><th>Result</th><th>${"Data time"}</th></tr></thead><tbody>${rows}</tbody></table></div>`;
  }

  function list(items, cls) {
    const arr = (items || []).filter((x) => x !== null && x !== undefined && x !== "");
    return arr.length ? `<ul class="${cls || "flag-list"}">${arr.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>` : "";
  }

  function breakdown(rows) {
    if (!rows.length) return '<p class="meta">No evidence points were added.</p>';
    return `<ul class="breakdown">${rows.map((r) => `<li><span class="pts">+${esc(r.points)}</span> <span>${esc(r.text)}</span>${r.basis ? `<br><span class="meta">${esc(r.basis)}</span>` : ""}</li>`).join("")}</ul>`;
  }

  function headerBlock(inv, kindLabel) {
    const r = inv.result;
    return `
      <div class="topline">
        <div>
          <strong class="big-ip">${esc(inv.ip)}</strong>
          <div class="meta">IPv${esc(r.version)} &middot; ${esc(kindLabel)}${r.geo ? ` &middot; ${esc([r.geo.city, r.geo.country].filter(Boolean).join(", "))}` : ""}</div>
        </div>
        ${r.exposureDataStatus === "no_data" ? pill("unknown", "NO DATA") : pill(inv.severity)}
      </div>
      <p class="classification">${esc(r.classification)}</p>
      <div class="detail-grid">
        <div class="mini-card"><strong>Risk score</strong>${esc(scoreText(inv))}<br><span class="meta">internal estimate, not a verdict</span></div>
        <div class="mini-card"><strong>Confidence</strong>${esc(inv.confidence)}<br><span class="meta">how much data could be checked</span></div>
        <div class="mini-card"><strong>Priority</strong>${esc(inv.priority)}</div>
        <div class="mini-card"><strong>Recommended action</strong>${esc(r.recommendation)}</div>
      </div>`;
  }

  function renderReputation(inv) {
    const r = inv.result;
    const points = (r.contributions || []).map((c) => ({ points: c.points, text: c.reason }));
    const abuse = r.providers && r.providers.abuseipdb;
    const ab = abuse && abuse.status === "ok" ? abuse.data : null;
    return `
      ${headerBlock(inv, "Reputation analysis")}
      ${r.conflicts && r.conflicts.length ? `<div class="inline-status error"><strong>Sources disagree.</strong>${list(r.conflicts)}</div>` : ""}
      <h5 class="sub">Why this score</h5>
      ${breakdown(points)}
      ${list(r.context)}
      ${ab ? `<div class="detail-grid">
        <div class="mini-card"><strong>Network</strong>${esc([ab.isp, ab.usageType].filter(Boolean).join(" · ") || "Unknown")}${ab.domain ? `<br><span class="meta">${esc(ab.domain)}</span>` : ""}</div>
        <div class="mini-card"><strong>Reports (90 days)</strong>${esc(ab.totalReports)} from ${esc(ab.numDistinctUsers)} reporter(s)${ab.categories && ab.categories.length ? `<br><span class="meta">${esc(ab.categories.join(", "))}</span>` : ""}</div>
        ${ab.hostnames && ab.hostnames.length ? `<div class="mini-card"><strong>Hostnames</strong>${esc(ab.hostnames.join(", "))}</div>` : ""}
      </div>` : ""}
      <h5 class="sub">Sources checked</h5>
      ${providerTable(r.providers)}
      ${r.limitations && r.limitations.length ? `<h5 class="sub">Limitations</h5>${list(r.limitations)}` : ""}
      <p class="meta">Investigation ${esc(inv.id)} &middot; ${esc(fmtTime(inv.createdAt))}</p>`;
  }

  const safeUrl = (u) => (typeof u === "string" && /^https:\/\/[^\s<>"']+$/.test(u) ? u : null);

  // One CVE card: id (links to NVD), popular name if known, scores, summary, reference links.
  function cveCard(v) {
    const refs = (v.references && v.references.length ? v.references : [{ label: "NVD", url: v.url }]).map((r) => ({ label: r.label, url: safeUrl(r.url) })).filter((r) => r.url);
    return `
          <div class="vulnerability-card">
            <div class="vulnerability-meta">
              ${v.riskLevel ? `<span class="pill ${sevClass(String(v.riskLevel).toLowerCase())}">${esc(v.riskLevel)}</span>` : ""}
              <a class="pill" href="${esc(safeUrl(v.url) || "https://nvd.nist.gov/vuln/detail/" + encodeURIComponent(v.cve))}" target="_blank" rel="noopener noreferrer">${esc(v.cve)}</a>
              ${v.name ? `<span class="pill">${esc(v.name)}</span>` : ""}
              ${v.cvss !== null && v.cvss !== undefined ? `<span class="pill">CVSS ${esc(v.cvss)}</span>` : ""}
              ${v.kev ? '<span class="pill critical">CISA KEV</span>' : ""}
              ${v.epss !== null && v.epss !== undefined ? `<span class="pill">EPSS ${esc(Math.round(v.epss * 100))}%</span>` : ""}
            </div>
            <p>${esc(v.summary || "No description available.")}</p>
            <span class="meta">${v.published ? "Published " + esc(String(v.published).slice(0, 10)) + " · " : ""}${esc(v.status || "")}${v.detail === "not_fetched" ? " · details not fetched at this profile" : ""}${v.detail === "unavailable" ? " · details unavailable" : ""}</span>
            ${refs.length ? `<div class="cve-refs meta">References: ${refs.map((r) => `<a href="${esc(r.url)}" target="_blank" rel="noopener noreferrer">${esc(r.label)}</a>`).join(" · ")}</div>` : ""}
            <div class="meta"><a href="/reports.html?cve=${encodeURIComponent(v.cve)}">Create a CVE report</a></div>
            ${v.name ? '<span class="meta">Popular name from a built-in list, not from the data provider.</span>' : ""}
          </div>`;
  }

  // Threat-list / AbuseIPDB verdict that travels with an exposure analysis, so "no open ports"
  // can never be read as "not malicious".
  function reputationBanner(inv) {
    const rep = inv.result && inv.result.reputation;
    const link = `<a href="/scanner.html?ip=${encodeURIComponent(inv.ip)}">Run the full analysis again</a>`;
    if (!rep) return "";
    const reasons = (rep.reasons || []).length ? list(rep.reasons) : "";
    const checked = (rep.sources || []).map((x) => `${esc(x.label)}: ${esc(String(x.status).replace("_", " "))}`).join(" &middot; ");
    if (["critical", "high", "medium"].includes(rep.severity)) {
      return `<div class="inline-status error rep-banner"><strong>Reputation: ${esc(String(rep.severity).toUpperCase())}</strong> &mdash; ${esc(rep.classification)}.
        ${reasons}<span class="meta">Exposure only measures open ports and CVEs; a malicious host can expose nothing. ${link}</span></div>`;
    }
    if (rep.severity === "unknown") {
      return `<div class="inline-status warning rep-banner"><strong>Reputation: UNKNOWN</strong> &mdash; the threat sources could not give an answer, which does not mean the address is safe. <span class="meta">${checked} ${link}</span></div>`;
    }
    return `<div class="inline-status success rep-banner"><strong>Reputation: no malicious evidence found</strong> in the sources that answered. <span class="meta">${checked}. Absence of evidence is not proof of safety. ${link}</span></div>`;
  }

  function renderExposure(inv) {
    const r = inv.result;
    const vulns = r.vulnerabilities || [];
    return `
      ${headerBlock(inv, "Exposure analysis (passive)")}
      ${reputationBanner(inv)}
      <p class="meta">${esc(r.dataSource)}. No traffic is sent to the target; ports below are what Shodan last observed, not a live scan.</p>
      <div class="detail-grid">
        <div class="mini-card"><strong>Exposed ports</strong>${r.openPorts && r.openPorts.length ? esc(r.openPorts.join(", ")) : "None known"}</div>
        <div class="mini-card"><strong>Services</strong>${r.services && r.services.length ? r.services.map((s) => `${esc(s.port)} ${esc(s.name)}`).join("<br>") + '<br><span class="meta">inferred from port numbers</span>' : "None known"}</div>
        <div class="mini-card"><strong>Summary</strong>${esc(r.summary)}</div>
        ${r.tags && r.tags.length ? `<div class="mini-card"><strong>Shodan tags</strong>${esc(r.tags.join(", "))}</div>` : ""}
        ${r.hostnames && r.hostnames.length ? `<div class="mini-card"><strong>Hostnames</strong>${esc(r.hostnames.join(", "))}</div>` : ""}
      </div>
      <h5 class="sub">Why this score</h5>
      ${breakdown((r.findings || []).map((f) => ({ points: f.points, text: f.text, basis: f.basis })))}
      ${vulns.length ? `<h5 class="sub">Vulnerabilities (provider-indicated, unconfirmed)</h5>
        <div class="vulnerability-grid">${vulns.map(cveCard).join("")}</div>` : ""}
      <h5 class="sub">Sources checked</h5>
      ${providerTable(r.providers)}
      ${r.limitations && r.limitations.length ? `<h5 class="sub">Limitations</h5>${list(r.limitations)}` : ""}
      <p class="meta">Investigation ${esc(inv.id)} &middot; profile ${esc(r.profile)} &middot; ${esc(fmtTime(inv.createdAt))}</p>`;
  }

  function renderActive(inv) {
    const r = inv.result;
    const open = r.openPorts || [];
    const reach = r.reachability;
    const tile = (p, cls, title) => `<span class="port-tile ${cls}" title="${esc(title)}">${esc(p.port !== undefined ? p.port : p)}${p.service ? `<small>${esc(p.service)}</small>` : ""}</span>`;
    const portMap = (r.tested ? `
      <h5 class="sub">Port map</h5>
      <div class="port-map" role="img" aria-label="${esc(open.length)} open, ${esc((r.closedPorts || []).length)} refused, ${esc((r.filteredPorts || []).length)} no answer">
        ${open.map((o) => tile(o, "open", `Port ${o.port} is open (${o.service})`)).join("")}
        ${(r.closedPorts || []).map((p) => tile(p, "closed", `Port ${p}: connection refused (nothing listening)`)).join("")}
        ${(r.filteredPorts || []).map((p) => tile(p, "filtered", `Port ${p}: no answer (filtered or host silent)`)).join("")}
      </div>
      <p class="cov-legend"><span class="port-tile open">open</span> accepted a connection <span class="port-tile closed">refused</span> host answered, nothing listening <span class="port-tile filtered">no answer</span> filtered or silent</p>` : "");
    return `
      ${headerBlock(inv, "Live probe")}
      ${reach ? `<div class="reach ${reach.state === "up" ? "up" : "quiet"}"><span class="reach-dot" aria-hidden="true"></span><div><strong>${esc(reach.label)}</strong><span class="meta">${esc((reach.evidence || []).join(". "))}${reach.rttMs !== null && reach.rttMs !== undefined ? "" : ""}</span></div></div>` : ""}
      <p class="meta">Real connections were made to ${esc(inv.ip)} (${esc(r.scope)} address) from this computer at ${esc(fmtTime(r.startedAt))}. Results are live, not third-party data.</p>
      <div class="detail-grid">
        <div class="mini-card"><strong>Open</strong>${esc(open.length)} of ${esc(r.tested)} probed</div>
        <div class="mini-card"><strong>Refused</strong>${esc(r.closedCount)}<br><span class="meta">host answered, nothing listening</span></div>
        <div class="mini-card"><strong>No answer</strong>${esc(r.filteredCount)}<br><span class="meta">filtered or host silent</span></div>
        <div class="mini-card"><strong>Took</strong>${esc(r.durationMs)} ms</div>
      </div>
      <p>${esc(r.summary)}</p>
      ${portMap}
      ${open.length ? `<h5 class="sub">Open ports</h5>
        <div class="table-wrap"><table class="provider-table"><thead><tr><th>Port</th><th>Service</th><th>What it announced</th><th>Basis</th></tr></thead><tbody>
        ${open.map((o) => `<tr><td>${esc(o.port)}</td><td>${esc(o.service)}</td><td>${o.banner ? `<code>${esc(o.banner)}</code>` : '<span class="meta">nothing</span>'}</td><td class="meta">${esc(o.basis)}</td></tr>`).join("")}</tbody></table></div>` : ""}
      <h5 class="sub">Why this score</h5>
      ${breakdown((r.findings || []).map((f) => ({ points: f.points, text: f.text, basis: f.basis })))}
      ${r.limitations && r.limitations.length ? `<h5 class="sub">Limitations</h5>${list(r.limitations)}` : ""}
      <p class="meta">Investigation ${esc(inv.id)} &middot; profile ${esc(r.profile)} &middot; ${esc(fmtTime(inv.createdAt))}</p>`;
  }

  function renderInvestigation(inv) {
    if (inv.type === "active") return renderActive(inv);
    return inv.type === "exposure" ? renderExposure(inv) : renderReputation(inv);
  }

  function historyRows(items, emptyText) {
    if (!items || !items.length) return `<div class="empty-state">${esc(emptyText)}</div>`;
    return items.map((i) => `
      <div class="history-item">
        <div class="topline"><strong>${esc(i.ip)}</strong>${pill(i.severity)}</div>
        <p class="meta">${i.type === "exposure" ? "Exposure" : i.type === "active" ? "Live check" : "Reputation"} &middot; score ${esc(scoreText(i))} &middot; confidence ${esc(i.confidence)} &middot; ${esc(i.priority)}${i.legacy ? " &middot; imported" : ""}</p>
        <p class="timestamp">${esc(fmtTime(i.createdAt))}</p>
      </div>`).join("");
  }

  function bars(entries, colorize) {
    const max = Math.max(1, ...entries.map((e) => e[1]));
    return entries.map(([name, n]) => `
      <div class="bar-row"><span class="bar-label">${esc(name)}</span><div class="track"><div class="fill ${colorize ? "sev-" + sevClass(name) : ""}" style="width:${Math.round((n / max) * 100)}%"></div></div><span>${esc(n)}</span></div>`).join("");
  }

  const api_ = {
    esc, sevClass, sevLabel, pill, fmtTime, scoreText, statusClass, STATUS_TEXT, SEVERITIES,
    ApiError, api, previewDocument, pollAlerts, fmtDay, fmtClock, dayKey, ago, TZ_LABEL, loadSession, requireSession, login, loginMfa, resetPassword, can, setup, logout, initPage, renderSidebar, toast, setBusy, showError, getQuery,
    providerTable, renderActive, reputationBanner, cveCard, safeUrl, renderReputation, renderExposure, renderInvestigation, historyRows, bars, breakdown, list,
  };
  root.CS = api_;
  if (typeof module !== "undefined" && module.exports) module.exports = api_;
})(typeof window !== "undefined" ? window : globalThis);
