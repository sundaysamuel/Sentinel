(function () {
  "use strict";
  const { esc, fmtTime } = CS;
  const $ = (id) => document.getElementById(id);
  const SEV = { low: "low", medium: "medium", high: "high", critical: "critical" };
  const say = (el, kind, text) => { el.hidden = false; el.className = "inline-status " + kind; el.textContent = text; };

  async function loadStats() {
    try {
      const s = await CS.api("/api/ioc/stats");
      $("m-active").textContent = s.byStatus.active || 0;
      $("m-cap").textContent = `${s.total} stored of ${s.capacity} allowed`;
      $("m-new").textContent = s.addedLast24h;
      $("m-soon").textContent = `${s.expiringIn7Days} expire within 7 days`;
      $("m-sight").textContent = s.totalSightings;
      $("m-minconf").textContent = `Alerts need confidence of ${s.minAlertConfidence} or more`;
    } catch (e) { $("m-cap").textContent = e.message; }
  }

  function feedState(f) {
    if (f.lastStatus === "failed") return `<span class="pill high">failed</span><div class="meta">${esc(f.lastError || "")}</div>`;
    if (f.lastStatus === "ok") return `<span class="pill low">ok</span><div class="meta">${esc(f.lastCount)} read, ${esc(f.lastAdded)} new, ${esc(fmtTime(f.lastSuccess))}</div>`;
    return '<span class="pill low">never run</span>';
  }

  async function loadFeeds() {
    try {
      const d = await CS.api("/api/ioc/feeds");
      const canWrite = CS.can("ioc.write"), canManage = CS.can("feed.manage");
      const on = d.feeds.filter((f) => f.enabled).length;
      $("m-feeds").textContent = `${on} of ${d.feeds.length}`;
      const failed = d.feeds.filter((f) => f.enabled && f.lastStatus === "failed").length;
      $("m-feeds-note").textContent = failed ? `${failed} enabled feed(s) failing` : "None failing";
      $("feed-table").innerHTML = `<table class="provider-table"><thead><tr><th>Feed</th><th>Refresh</th><th>Last run</th><th></th></tr></thead><tbody>${d.feeds.map((f) => {
        const btns = [];
        if (canManage) btns.push(`<button class="btn btn-secondary" data-toggle="${esc(f.id)}" data-on="${f.enabled ? "0" : "1"}" type="button">${f.enabled ? "Disable" : "Enable"}</button>`);
        if (canWrite) btns.push(`<button class="btn btn-secondary" data-refresh="${esc(f.id)}" type="button">Refresh now</button>`);
        if (canManage && !f.builtin) btns.push(`<button class="btn btn-secondary" data-del="${esc(f.id)}" type="button">Delete</button>`);
        const key = f.kind === "misp" ? `<div class="meta">${f.keyConfigured ? "API key configured" : "No API key set on the server"}</div>` : "";
        return `<tr><td><strong>${esc(f.name)}</strong> ${f.enabled ? '<span class="pill low">on</span>' : '<span class="pill low">off</span>'}<div class="meta">${esc(f.kind)} &middot; ${esc(f.builtin ? "built-in" : "custom")} &middot; confidence ${esc(f.confidence)} &middot; expires after ${esc(f.ttlDays)} d &middot; ${esc(f.license || "licence not recorded")}</div>${key}</td>
          <td class="meta">every ${esc(f.intervalHours)} h</td><td>${feedState(f)}</td><td>${btns.join(" ")}</td></tr>`;
      }).join("")}</tbody></table>`;
    } catch (e) { $("feed-table").innerHTML = `<div class="inline-status error" role="alert">${esc(e.message)}</div>`; }
  }

  async function loadIocs() {
    const p = new URLSearchParams(); p.set("limit", "100");
    [["f-q", "q"], ["f-type", "type"], ["f-status", "status"]].forEach(([id, k]) => { const v = $(id).value.trim(); if (v) p.set(k, v); });
    try {
      const d = await CS.api("/api/ioc?" + p.toString());
      const canWrite = CS.can("ioc.write");
      $("ioc-note").textContent = `${d.total} match${d.total === 1 ? "" : "es"}${d.total > d.iocs.length ? `, showing the newest ${d.iocs.length}` : ""}.`;
      $("ioc-table").innerHTML = d.iocs.length ? `<table class="provider-table"><thead><tr><th>Indicator</th><th>Severity</th><th>Confidence</th><th>Source</th><th>Matches</th><th>Status</th></tr></thead><tbody>${d.iocs.map((r) => {
        const ctl = canWrite ? `<select data-status="${esc(r.id)}" aria-label="Status of ${esc(r.value)}">${["active", "expired", "revoked", "allowlisted"].map((s) => `<option${s === r.status ? " selected" : ""}>${s}</option>`).join("")}</select>` : esc(r.status);
        return `<tr><td><code>${esc(r.value)}</code><div class="meta">${esc(r.type)} &middot; TLP:${esc(String(r.tlp).toUpperCase())}${r.description ? " &middot; " + esc(r.description) : ""}</div>${(r.tags || []).map((t) => `<span class="pill low">${esc(t)}</span>`).join(" ")}</td>
          <td><span class="pill ${SEV[r.severity] || "low"}">${esc(r.severity)}</span></td><td>${esc(r.confidence)}</td>
          <td class="meta">${esc((r.sources || []).join(", "))}<br>first ${esc(fmtTime(r.firstSeen))}${r.expires ? "<br>expires " + esc(fmtTime(r.expires)) : ""}</td>
          <td class="meta">${esc(r.sightings)}${r.lastSighting ? "<br>last " + esc(fmtTime(r.lastSighting)) : ""}</td><td>${ctl}</td></tr>`;
      }).join("")}</tbody></table>` : '<div class="empty-state">No indicators yet. Import some, add a feed, or switch on a built-in feed.</div>';
    } catch (e) { $("ioc-table").innerHTML = `<div class="inline-status error" role="alert">${esc(e.message)}</div>`; }
  }

  CS.initPage("intel").then(() => {
    loadStats(); loadFeeds(); loadIocs();
    $("f-apply").addEventListener("click", loadIocs);
    $("lk-go").addEventListener("click", async () => {
      const v = $("lk-value").value.trim(); if (!v) return;
      try {
        const d = await CS.api("/api/ioc/lookup?value=" + encodeURIComponent(v));
        $("lk-out").textContent = d.matches.length
          ? d.matches.map((m) => `${m.type} ${m.value}: ${m.status}, confidence ${m.confidence}, severity ${m.severity}, from ${(m.sources || []).join(", ")}`).join(" | ")
          : `${d.indicator.type} ${d.indicator.value}: not in the indicator store. That is not proof it is safe; it only means none of your sources lists it.`;
      } catch (e) { $("lk-out").textContent = e.message; }
    });
    $("ioc-table").addEventListener("change", async (ev) => {
      const id = ev.target.dataset && ev.target.dataset.status; if (!id) return;
      try { await CS.api("/api/ioc/update", { method: "POST", body: { id, status: ev.target.value } }); loadStats(); loadIocs(); } catch (e) { say($("ioc-msg"), "error", e.message); loadIocs(); }
    });
    $("feed-table").addEventListener("click", async (ev) => {
      const d = ev.target.dataset || {};
      try {
        if (d.toggle) { await CS.api("/api/ioc/feeds/update", { method: "POST", body: { id: d.toggle, enabled: d.on === "1" } }); loadFeeds(); }
        else if (d.refresh) {
          say($("feed-msg"), "empty", "Refreshing... this contacts the provider and can take up to 30 seconds.");
          try { const r = await CS.api("/api/ioc/feeds/refresh", { method: "POST", body: { id: d.refresh } }); say($("feed-msg"), "success", `Loaded: ${r.result.total} read, ${r.result.added} new, ${r.result.updated} refreshed.`); }
          catch (e) { say($("feed-msg"), "error", "Refresh failed: " + e.message + " Existing indicators were not changed."); }
          loadFeeds(); loadStats(); loadIocs();
        } else if (d.del && confirm("Delete this feed? Indicators already imported stay until they expire.")) { await CS.api("/api/ioc/feeds/delete", { method: "POST", body: { id: d.del } }); loadFeeds(); }
      } catch (e) { say($("feed-msg"), "error", e.message); }
    });
    if (CS.can("feed.manage")) {
      $("feed-add").hidden = false;
      $("fd-add").addEventListener("click", async () => {
        try {
          await CS.api("/api/ioc/feeds", { method: "POST", body: { name: $("fd-name").value, kind: $("fd-kind").value, url: $("fd-url").value.trim(), confidence: Number($("fd-conf").value), ttlDays: Number($("fd-ttl").value), allowPrivate: $("fd-private").checked } });
          say($("feed-msg"), "success", "Feed added and switched off. Enable it when you are ready."); $("fd-name").value = ""; $("fd-url").value = ""; loadFeeds();
        } catch (e) { say($("feed-msg"), "error", e.message); }
      });
    }
    if (CS.can("ioc.write")) {
      $("write-section").hidden = false;
      $("im-go").addEventListener("click", async () => {
        const body = { text: $("im-text").value, confidence: Number($("im-conf").value), severity: $("im-sev").value, tlp: $("im-tlp").value, tags: $("im-tags").value.split(",").map((t) => t.trim()).filter(Boolean) };
        if ($("im-ttl").value) body.ttlDays = Number($("im-ttl").value);
        try {
          const r = await CS.api("/api/ioc/import", { method: "POST", body });
          const hunt = r.retroHunt && r.retroHunt.events ? ` ${r.retroHunt.events} recent event(s) already matched; ${r.retroHunt.alerts} alert(s) raised.` : "";
          say($("im-msg"), "success", `Read ${r.total} as ${r.format}: ${r.added} new, ${r.updated} refreshed, ${r.skipped} skipped${r.capped ? ", " + r.capped + " refused (store full)" : ""}.${hunt}`);
          $("im-text").value = ""; loadStats(); loadIocs();
        } catch (e) { say($("im-msg"), "error", e.message); }
      });
    }
  });
})();
