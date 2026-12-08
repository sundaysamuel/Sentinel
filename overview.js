(function () {
  "use strict";
  const { esc } = CS;
  const $ = (id) => document.getElementById(id);
  const nd = (v) => (v == null ? "not enough data" : v);
  CS.initPage("overview").then(async () => {
    document.getElementById("ov-preview").addEventListener("click", async () => {
      try {
        const html = await CS.api("/api/soc/overview/report", { raw: true });
        CS.previewDocument({ title: "SOC overview report", views: [{ label: "Document", kind: "html", content: html }],
          downloads: [{ label: "Download HTML", run: () => { location.href = "/api/soc/overview/report"; } }] });
      } catch (e) { CS.toast(e.message, "error"); }
    });
    try {
      const o = await CS.api("/api/soc/overview"); const a = o.alerts, c = o.cases, v = o.vulnerabilities, i = o.indicators, r = o.response, d = o.detection;
      const card = (l, val, n) => `<article class="metric panel"><span class="small-label">${esc(l)}</span><strong>${esc(val)}</strong><p>${esc(n || "")}</p></article>`;
      $("ov-metrics").innerHTML = card("Open alerts", a.open, `${a.unassignedNew} new and unassigned`) + card("Open cases", c.open, `${c.total} in total`) + card("Open P1 findings", v.openByPriority.P1, `${v.overdue} overdue`) + card("Approvals waiting", r.pendingApprovals, r.responseActionsEnabled ? "Response actions are ON" : "Response actions are off");
      const rows = [["Events in the last 24 hours", a.eventsLast24h], ["Log sources active / sending in last 15 min", `${a.sourcesActive} / ${a.sourcesSendingLast15m}`], ["Mean hours to resolve a case", nd(c.meanHoursToResolve)], ["Mean minutes from alert to case", nd(c.meanMinutesAlertToCase)], ["Open known-exploited findings", v.openKev], ["Mean days to fix a finding", nd(v.meanDaysToFix)], ["Indicators / added in 24 h", `${i.total} / ${i.addedLast24h}`], ["Indicators expiring within 7 days", i.expiringIn7Days], ["Playbooks enabled / runs recorded", `${r.playbooksEnabled} / ${r.runs}`], ["Rules enabled / total", `${d.rulesEnabled} / ${d.rulesTotal}`], ["ATT&CK techniques covered (curated subset)", `${d.attackTechniquesCovered} of ${d.attackTechniquesInSubset}`]];
      $("ov-out").innerHTML = `<table class="provider-table"><tbody>${rows.map((x) => `<tr><th>${esc(x[0])}</th><td>${esc(x[1])}</td></tr>`).join("")}</tbody></table>`;
      $("ov-notes").innerHTML = o.notes.map((n) => `<li>${esc(n)}</li>`).join("");
    } catch (e) { $("ov-out").textContent = e.message; }
  });
})();
