(function () {
  "use strict";
  const { esc, fmtTime, ago } = CS;
  const $ = (id) => document.getElementById(id);
  let who = "";

  /* Plain-language names for audit actions. Anything not listed is shown as recorded. */
  const ACT = {
    "auth.login": "signed in", "auth.logout": "signed out", "auth.password.change": "changed a password",
    "investigation.create": "analysed", "scan.passive": "looked up internet exposure for", "scan.active.start": "started a live probe of",
    "scan.active.finish": "finished a live probe of", "scan.active.refused": "was refused a live probe of", "scan.scope.change": "changed the approved scan ranges",
    "report.create": "created a report", "report.download": "downloaded a report",
    "case.create": "opened a case", "case.update": "updated a case", "case.escalate": "escalated a case", "case.report": "downloaded a case report",
    "evidence.add": "added evidence to", "evidence.download": "downloaded evidence from",
    "siem.alert.update": "updated an alert", "siem.alert.created": "raised an alert", "siem.rule.toggle": "switched a detection rule", "siem.rule.import": "imported rules",
    "siem.source.create": "added a log source", "siem.source.revoke": "revoked a log source",
    "vuln.create": "added a finding", "vuln.import": "imported findings", "vuln.update": "updated a finding", "vuln.enrich": "enriched findings", "vuln.export": "exported findings",
    "ioc.add": "added an indicator", "ioc.import": "imported indicators", "ioc.export": "exported indicators", "ioc.update": "updated an indicator", "ioc.retrohunt": "searched events for indicators",
    "hunt.search": "ran a hunt", "hunt.save": "saved a hunt", "hunt.run": "ran a saved hunt", "hunt.delete": "deleted a hunt", "hunt.tocase": "added hunt results to a case",
    "soar.run": "ran a playbook", "soar.playbook.toggle": "switched a playbook", "soar.approval.request": "requested an approval", "soar.approval.decide": "decided an approval",
    "user.create": "created a user", "user.update": "changed a user", "mfa.enable": "turned on two-step sign-in", "mfa.disable": "turned off two-step sign-in",
    "config.apikey.change": "changed an API key", "watch.refresh": "refreshed the threat feeds", "audit.export": "exported the audit log", "soc.overview.report": "downloaded the SOC overview",
  };
  const sevOf = (a) => (a.result === "failure" || a.result === "denied" ? "high" : a.severity === "warning" || a.severity === "critical" ? "medium" : "low");

  function activityRow(a) {
    const verb = ACT[a.action] || a.action;
    const res = a.resource && a.resource !== "-" ? ` <span class="act-res">${esc(a.resource)}</span>` : "";
    const failed = a.result && a.result !== "success";
    return `<li class="act ${sevOf(a)}">
      <span class="act-dot" aria-hidden="true"></span>
      <div class="act-body"><div><strong>${esc(a.user)}</strong> ${failed ? "tried to " : ""}${esc(verb)}${res}${failed ? ` <span class="pill tiny critical">${esc(a.result)}</span>` : ""}</div>
      <time class="meta" datetime="${esc(a.ts)}" title="${esc(fmtTime(a.ts))}">${esc(ago(a.ts))} &middot; ${esc(fmtTime(a.ts))}</time></div></li>`;
  }

  function kpis(d) {
    const k = [];
    k.push(["Analyses run", d.total, `${d.uniqueIps} distinct address${d.uniqueIps === 1 ? "" : "es"}`, "/scanner.html"]);
    k.push(["Addresses probed live", d.live.addressesChecked, `${d.live.up} up, ${d.live.noResponse} no reply`, "/scanner.html"]);
    k.push(["Open ports found", d.live.openPorts, "in the latest live probe of each address", "/scanner.html"]);
    k.push(["High or critical", d.bySeverity.critical + d.bySeverity.high, "analyses needing attention", null]);
    if (d.soc) {
      k.push(["Open alerts", d.soc.alertsOpen, `${d.soc.eventsLast24h} events in 24 h`, "/soc.html"]);
      k.push(["Open cases", d.soc.casesOpen, "being worked", "/cases.html"]);
    }
    if (d.intel) k.push(["Unread threat items", d.intel.unread, "from the live feeds", "/alerts.html"]);
    return k;
  }

  function week(trend) {
    const max = Math.max(1, ...trend.map((t) => t.count));
    return trend.map((t) => {
      const h = (n) => Math.round((n / max) * 100);
      return `<div class="week-col" title="${esc(t.label)}: ${t.count} analyses">
        <span class="week-n">${t.count}</span>
        <div class="week-bar"><i class="k-act" style="height:${h(t.active)}%"></i><i class="k-exp" style="height:${h(t.exposure)}%"></i><i class="k-rep" style="height:${h(t.reputation)}%"></i></div>
        <span class="week-d">${esc(t.label.split(" ")[0])}<br>${esc(t.label.split(" ").slice(1).join(" "))}</span></div>`;
    }).join("");
  }

  function sources(providers) {
    return providers.map((p) => {
      const [text, cls] = p.lastStatus === "not_called_yet" ? ["not used yet", "unknown"]
        : p.lastStatus === "failed" ? ["last call failed", "high"]
        : p.lastStatus === "ok" || p.lastStatus === "no_data" ? ["working", "low"] : [p.lastStatus || "unknown", "medium"];
      const tip = p.lastError ? `${p.lastError} (${fmtTime(p.lastErrorAt)})` : p.lastSuccessAt ? `Last success ${fmtTime(p.lastSuccessAt)}` : "No call yet";
      return `<div class="source" title="${esc(tip)}"><span>${esc(p.label)}</span><span class="pill tiny ${cls}">${esc(text)}</span></div>`;
    }).join("");
  }

  function render(d) {
    $("dash-greeting").textContent = who ? `Welcome, ${who}` : "Dashboard";
    $("dash-updated").textContent = `Updated ${fmtTime(d.serverTime)}. Every figure is counted from this installation's own records.`;
    $("metrics").innerHTML = kpis(d).map(([label, n, sub, href]) => `<${href ? `a href="${href}"` : "div"} class="metric kpi"><span class="small-label">${esc(label)}</span><strong>${esc(n)}</strong><p>${esc(sub)}</p></${href ? "a" : "div"}>`).join("");

    const state = $("dash-state");
    state.hidden = true;
    if (!d.keyConfigured) {
      state.hidden = false; state.className = "inline-status warning";
      state.innerHTML = 'No AbuseIPDB key is set, so reputation checks will report that source as not configured. Double-click <code>set-key.bat</code> in the Cyber Suite folder to add it.';
    } else if (d.total === 0) {
      state.hidden = false; state.className = "inline-status";
      state.innerHTML = 'Nothing analysed yet. <a href="/scanner.html">Analyse an address</a> and this page fills in from real results.';
    }

    $("activity").innerHTML = d.activity.length ? d.activity.map(activityRow).join("") : '<li class="empty-state">No activity recorded yet.</li>';
    $("audit-link").hidden = !CS.can("audit.read");
    $("high-list").innerHTML = (() => { const seen = new Set(); d.highPriority = d.highPriority.filter((i) => { const k = i.ip + i.type; if (seen.has(k)) return false; seen.add(k); return true; }); return d.highPriority.length; })() ? d.highPriority.slice(0, 5).map((i) => `<a class="history-item" href="/scanner.html?ip=${encodeURIComponent(i.ip)}"><div class="topline"><strong>${esc(i.ip)}</strong>${CS.pill(i.severity)}</div><p class="meta">${esc(i.priority)} &middot; ${esc(fmtTime(i.createdAt))}</p></a>`).join("") : '<div class="empty-state">Nothing high or critical.</div>';
    $("live-list").innerHTML = d.live.recent.length ? d.live.recent.map((l) => `<a class="history-item" href="/scanner.html?ip=${encodeURIComponent(l.ip)}"><div class="topline"><strong>${esc(l.ip)}</strong><span class="pill tiny ${l.state === "up" ? "low" : "unknown"}">${l.state === "up" ? "up" : "no reply"}</span></div><p class="meta">${esc(l.open)} open port${l.open === 1 ? "" : "s"} &middot; ${esc(ago(l.at))}</p></a>`).join("") : '<div class="empty-state">No live probes yet.</div>';
    $("trend").innerHTML = week(d.trend);
    const order = ["critical", "high", "medium", "low", "unknown"];
    $("severity-bars").innerHTML = d.total ? CS.bars(order.map((s) => [s, d.bySeverity[s]]), true) : '<div class="empty-state">No data yet.</div>';
    $("provider-status").innerHTML = sources(d.providers);
  }

  async function load() {
    try { render(await CS.api("/api/dashboard")); }
    catch (error) {
      const state = $("dash-state"); state.hidden = false;
      state.className = "inline-status error";
      state.textContent = "Could not load the dashboard: " + error.message;
    }
  }

  CS.initPage("dashboard").then((info) => {
    who = info.username;
    $("refresh-state").addEventListener("click", async () => { await load(); CS.toast("Dashboard refreshed."); });
    load();
    setInterval(() => { if (!document.hidden) load(); }, 30000);
  });
})();
