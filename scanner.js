(function () {
  "use strict";
  const { esc } = CS;
  const $ = (id) => document.getElementById(id);
  const RANK = { critical: 4, high: 3, medium: 2, low: 1, unknown: 0 };
  const STEP_NAMES = { live: "Live probe", rep: "Reputation", pas: "Internet exposure" };
  let busy = false;
  let parts = {};   // live / rep / pas -> { inv } | { error } | { skipped }

  /* The server decides what may be probed; this only avoids pointless calls for private addresses. */
  function isPublic(ip) {
    const v4 = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (v4) {
      const [a, b] = [Number(v4[1]), Number(v4[2])];
      if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
      if (a === 172 && b >= 16 && b <= 31) return false;
      if (a === 192 && b === 168) return false;
      if (a === 169 && b === 254) return false;
      if (a === 100 && b >= 64 && b <= 127) return false;
      return true;
    }
    const x = ip.toLowerCase();
    return !(x === "::1" || x === "::" || /^f[cde]/.test(x) || /^fe[89ab]/.test(x) || x.startsWith("::ffff:127."));
  }

  function validIp(t) {
    const v4 = t.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (v4) return v4.slice(1).every((n) => Number(n) <= 255);
    return t.includes(":") && /^[0-9a-f:.]+$/i.test(t) && t.length <= 45;
  }

  /* ------------------------------------------------------------- progress */
  function setStep(key, state, text) {
    let node = document.querySelector(`.step[data-step="${key}"]`);
    if (!node) {
      node = document.createElement("div");
      node.dataset.step = key;
      $("steps").appendChild(node);
    }
    node.className = "step " + state;
    node.innerHTML = `<span class="step-dot" aria-hidden="true"></span><span><b>${esc(STEP_NAMES[key])}</b><span class="meta">${esc(text)}</span></span>`;
  }

  /* -------------------------------------------------------------- verdict */
  function worst(list) {
    let best = null;
    for (const inv of list) { if (inv && RANK[inv.severity] !== undefined && (best === null || RANK[inv.severity] > RANK[best.severity])) best = inv; }
    return best;
  }

  function renderVerdict(target) {
    const invs = ["live", "rep", "pas"].map((k) => parts[k] && parts[k].inv).filter(Boolean);
    if (!invs.length) { $("verdict").innerHTML = ""; return; }
    const w = worst(invs);
    const sev = w ? w.severity : "unknown";
    const scores = invs.map((i) => i.score).filter((n) => typeof n === "number");
    const top = scores.length ? Math.max(...scores) : null;
    const live = parts.live && parts.live.inv ? parts.live.inv.result : null;
    const rep = parts.rep && parts.rep.inv ? parts.rep.inv : null;
    const pas = parts.pas && parts.pas.inv ? parts.pas.inv.result : null;

    const reach = live && live.reachability;
    const hostChip = reach
      ? `<div class="stat-box"><strong class="${reach.state === "up" ? "c-ok" : ""}">${reach.state === "up" ? "Up" : "No reply"}</strong><span>Host status</span></div>`
      : `<div class="stat-box"><strong>-</strong><span>Host status (not probed)</span></div>`;
    const livePorts = live ? `<div class="stat-box"><strong>${esc((live.openPorts || []).length)}</strong><span>Open ports of ${esc(live.tested)} probed</span></div>` : `<div class="stat-box"><strong>-</strong><span>Open ports (not probed)</span></div>`;
    const pasPorts = pas ? `<div class="stat-box"><strong>${esc((pas.openPorts || []).length)}</strong><span>Ports known to Shodan</span></div>` : `<div class="stat-box"><strong>-</strong><span>Ports known to Shodan</span></div>`;
    const cves = pas ? `<div class="stat-box"><strong>${esc((pas.vulnerabilities || []).length)}</strong><span>CVE references</span></div>` : `<div class="stat-box"><strong>-</strong><span>CVE references</span></div>`;
    const repScore = rep ? `<div class="stat-box"><strong>${esc(CS.scoreText(rep))}</strong><span>Reputation score</span></div>` : `<div class="stat-box"><strong>-</strong><span>Reputation score</span></div>`;

    const facts = [];
    if (reach) facts.push(`${reach.label}. ${(reach.evidence || [])[0] ? "Evidence: " + reach.evidence.join("; ") + "." : ""}`);
    if (live) facts.push(live.summary);
    if (rep) facts.push(rep.result.classification + ".");
    if (pas) facts.push(pas.classification + ".");
    const next = (live && live.recommendation) || (rep && rep.result.recommendation) || "";
    const ring = top === null ? "" : `<div class="score-ring ${esc(CS.sevClass(sev))}" style="--pct:${Math.max(0, Math.min(100, top))}"><span>${esc(top)}</span><small>of 100</small></div>`;

    $("verdict").innerHTML = `
      <article class="panel verdict ${esc(CS.sevClass(sev))}">
        <div class="verdict-main">
          ${ring}
          <div>
            <p class="meta">${esc(target)} &middot; analysed ${esc(CS.fmtTime(w ? w.createdAt : Date.now()))}</p>
            <h3>${esc(sev === "unknown" ? "Inconclusive" : CS.sevLabel(sev) + " exposure")}</h3>
            <ul class="verdict-facts">${facts.filter(Boolean).map((f) => `<li>${esc(f)}</li>`).join("")}</ul>
            ${next ? `<p><strong>Next step:</strong> ${esc(next)}</p>` : ""}
          </div>
        </div>
        <div class="stat-row verdict-stats">${hostChip}${livePorts}${pasPorts}${cves}${repScore}</div>
      </article>`;
  }

  /* --------------------------------------------------------------- one run */
  function show(part, html) { $("part-" + part).hidden = false; $("an-" + { live: "live", rep: "reputation", pas: "passive" }[part]).innerHTML = html; }
  const note = (kind, text) => `<div class="inline-status ${kind}">${esc(text)}</div>`;

  async function runPart(key, fn, target) {
    setStep(key, "running", "Working...");
    try {
      const inv = await fn();
      parts[key] = { inv };
      const failedSource = inv.result && inv.result.providers && Object.values(inv.result.providers).some((p) => p.status === "failed");
      setStep(key, failedSource ? "warn" : "done", failedSource ? "Done, but a source failed (see below)" : "Done");
      show(key, CS.renderInvestigation(inv));
    } catch (e) {
      parts[key] = { error: e.message };
      setStep(key, "fail", e.message);
      show(key, note("error", e.message));
    }
    renderVerdict(target);
  }

  async function analyse(target) {
    if (busy) return;
    const want = { rep: $("opt-rep").checked, pas: $("opt-pas").checked, live: $("opt-live").checked };
    if (!want.rep && !want.pas && !want.live) { CS.toast("Choose at least one check.", "error"); return; }
    busy = true; parts = {};
    const go = $("an-go"); CS.setBusy(go, true, "Analysing...");
    $("report").hidden = false; $("steps").innerHTML = ""; $("verdict").innerHTML = "";
    ["live", "rep", "pas"].forEach((k) => { $("part-" + k).hidden = true; });
    const pub = isPublic(target);
    const jobs = [];

    if (want.live) {
      if (pub && !$("an-auth").checked) {
        parts.live = { skipped: true };
        setStep("live", "skip", "Skipped: tick the authorization box to probe a public address");
        show("live", note("warning", "This is a public address, so the live probe needs your confirmation that you own it or have written permission to test it. Tick the authorization box and analyse again."));
      } else {
        jobs.push(runPart("live", async () => (await CS.api("/api/active-scan", { method: "POST", body: { target, profile: $("an-profile").value, authorized: $("an-auth").checked, reason: $("an-reason").value.trim() }, timeoutMs: 120000 })).investigation, target));
      }
    }
    if (want.rep) {
      if (!pub) { setStep("rep", "skip", "Skipped: private addresses have no public reputation"); show("rep", note("empty", "Reputation lists only describe public internet addresses.")); }
      else jobs.push(runPart("rep", async () => (await CS.api("/api/analyze", { method: "POST", body: { ip: target }, timeoutMs: 60000 })).investigation, target));
    }
    if (want.pas) {
      if (!pub) { setStep("pas", "skip", "Skipped: private addresses are not indexed by Shodan"); show("pas", note("empty", "Shodan only indexes public addresses. Use the live probe for this one.")); }
      else jobs.push(runPart("pas", async () => (await CS.api("/api/scan", { method: "POST", body: { target, profile: "standard" }, timeoutMs: 90000 })).investigation, target));
    }
    await Promise.all(jobs);
    busy = false; CS.setBusy(go, false);
    renderVerdict(target);
    $("report").scrollIntoView({ behavior: "smooth", block: "start" });
    refreshHistory();
  }

  /* -------------------------------------------------------------- history */
  const TYPE_LABEL = { reputation: "Reputation", exposure: "Internet exposure", active: "Live probe" };
  async function refreshHistory() {
    try {
      const data = await CS.api("/api/investigations");
      const rows = data.investigations.slice(0, 14);
      $("scan-history").innerHTML = rows.length ? rows.map((i) => `
        <div class="history-item">
          <div class="topline"><strong>${esc(i.ip)}</strong>${CS.pill(i.severity)}</div>
          <p class="meta">${esc(TYPE_LABEL[i.type] || i.type)} &middot; score ${esc(CS.scoreText(i))} &middot; ${esc(i.priority)}</p>
          <div class="topline"><span class="timestamp">${esc(CS.fmtTime(i.createdAt))}</span><button type="button" class="btn btn-secondary small-btn" data-again="${esc(i.ip)}">Analyse again</button></div>
        </div>`).join("") : '<div class="empty-state">Nothing analysed yet. Enter an address above.</div>';
    } catch (error) { $("scan-history").innerHTML = `<div class="inline-status error">${esc(error.message)}</div>`; }
  }

  async function lookupCve(id) {
    const out = $("cve-output");
    const button = $("cve-form").querySelector("button[type=submit]");
    CS.setBusy(button, true, "Looking up...");
    try {
      const d = await CS.api("/api/cve?id=" + encodeURIComponent(id));
      out.className = "output";
      let n = "";
      if (d.status === "failed") n = `<div class="inline-status error">The CVE data source could not be reached: ${esc(d.error || "unknown error")}. Name and reference links below do not depend on it.</div>`;
      else if (d.status === "no_data") n = '<div class="inline-status warning">The data source has no record of this CVE (it may be new, rejected, or mistyped). Official reference links are below.</div>';
      out.innerHTML = n + CS.cveCard({ cve: d.cve, name: d.name, cvss: d.cvss, epss: d.epss, kev: d.kev, published: d.published, summary: d.summary, references: d.references, status: "provider data, unconfirmed for any specific host" });
    } catch (error) { CS.showError(out, error.message); }
    finally { CS.setBusy(button, false); }
  }

  CS.initPage("scanner").then(() => {
    const syncLive = () => { $("live-opts").hidden = !$("opt-live").checked; };
    $("opt-live").addEventListener("change", syncLive); syncLive();
    $("an-form").addEventListener("submit", (e) => {
      e.preventDefault();
      const t = $("an-target").value.trim();
      const err = $("an-error");
      if (!t) { err.hidden = false; err.textContent = "Enter an IP address first."; return; }
      if (!validIp(t)) { err.hidden = false; err.textContent = `"${t}" is not a valid IPv4 or IPv6 address. Host names are not accepted.`; return; }
      err.hidden = true;
      analyse(t);
    });
    $("scan-history").addEventListener("click", (e) => {
      const ip = e.target.dataset && e.target.dataset.again;
      if (ip) { $("an-target").value = ip; window.scrollTo({ top: 0, behavior: "smooth" }); analyse(ip); }
    });
    $("cve-form").addEventListener("submit", (e) => {
      e.preventDefault();
      const id = $("cve-id").value.trim().toUpperCase();
      if (!/^CVE-\d{4}-\d{4,7}$/.test(id)) { CS.showError($("cve-output"), "Enter a CVE id like CVE-2021-44228."); return; }
      lookupCve(id);
    });
    refreshHistory();
    const prefill = CS.getQuery("ip");
    if (prefill) { $("an-target").value = prefill; analyse(prefill); }
  });
})();
