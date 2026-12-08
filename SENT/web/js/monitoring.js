(function () {
  "use strict";
  const { esc } = CS;
  const { fmt, place } = CyberFeeds;
  const $ = (id) => document.getElementById(id);
  const seen = new Set();
  let events = [];
  let firstLoad = true;
  let newCount = 0;
  let lastForce = 0;

  const keyOf = (i) => `${i.source}|${i.ip}`;
  const barsInto = (id, entries) => { $(id).innerHTML = entries.length ? CS.bars(entries) : '<div class="empty-state">No data</div>'; };

  function renderStream() {
    const stream = $("event-stream");
    if (!events.length) { stream.innerHTML = '<div class="empty-state">No indicators yet.</div>'; return; }
    stream.innerHTML = events.slice(0, 60).map((e) => {
      const i = e.indicator;
      return `
      <div class="event-item ${CS.sevClass(i.severity)} ${e.fresh ? "fresh" : ""}">
        <div class="event-top">
          <span class="event-title">${esc(i.label || i.detail)}</span>
          <div class="event-badges">${e.fresh ? '<span class="pill low tiny">NEW</span>' : ""}${CS.pill(i.severity)}</div>
        </div>
        <div class="event-ip">${esc(i.ip)} <a href="/scanner.html?ip=${encodeURIComponent(i.ip)}" class="event-link">analyze</a></div>
        <div class="event-desc">${esc(i.detail)}</div>
        <div class="event-meta">${esc(i.source)} &middot; ${esc(place(i))}${i.lastSeen ? ` &middot; last seen ${esc(fmt(i.lastSeen))}` : ""} &middot; ${e.fresh ? "detected " + esc(fmt(e.at)) : "baseline"}</div>
      </div>`;
    }).join("");
  }

  function render(indicators, data) {
    $("n-total").textContent = indicators.length;
    $("n-critical").textContent = indicators.filter((i) => i.severity === "critical").length;
    $("n-new").textContent = newCount;
    $("n-countries").textContent = new Set(indicators.map((i) => i.countryCode || i.country).filter(Boolean)).size;
    const geo = {};
    indicators.forEach((i) => { const k = i.country || i.countryCode; if (k) geo[k] = (geo[k] || 0) + 1; });
    barsInto("geo-list", Object.entries(geo).sort((a, b) => b[1] - a[1]).slice(0, 6));
    const bySource = {};
    indicators.forEach((i) => { bySource[i.source] = (bySource[i.source] || 0) + 1; });
    barsInto("source-list", Object.entries(bySource));
    $("source-badges").innerHTML = CyberFeeds.sourceBadges(data.sources);
  }

  async function check(force) {
    const button = $("mon-refresh");
    button.disabled = true;
    const errorBox = $("feed-error");
    try {
      const data = await CyberFeeds.load(force);
      const indicators = data.indicators || [];
      const now = new Date().toISOString();
      const fresh = indicators.filter((i) => !seen.has(keyOf(i)));
      fresh.forEach((i) => seen.add(keyOf(i)));
      if (firstLoad) {
        const baseline = [...fresh].sort((a, b) => String(b.lastSeen || "").localeCompare(String(a.lastSeen || ""))).slice(0, 40);
        events = baseline.map((i) => ({ indicator: i, fresh: false, at: now }));
        firstLoad = false;
      } else if (fresh.length) {
        newCount += fresh.length;
        events = [...fresh.map((i) => ({ indicator: i, fresh: true, at: now })), ...events.map((e) => ({ ...e, fresh: false }))].slice(0, 200);
      }
      const problems = CyberFeeds.sourceProblems(data.sources);
      errorBox.hidden = !problems.length;
      errorBox.textContent = problems.join(" | ");
      const allDown = problems.length >= 3;
      $("live-dot").className = "live-dot" + (allDown ? " error" : "");
      $("live-label").textContent = allDown ? "Feeds unavailable" : `MONITORING - last check ${CS.fmtClock()}${problems.length ? " (partial)" : ""}`;
      render(indicators, data);
      renderStream();
    } catch (error) {
      $("live-dot").className = "live-dot error";
      $("live-label").textContent = "Feed unavailable";
      errorBox.hidden = false;
      errorBox.textContent = error.message;
    } finally {
      button.disabled = false;
    }
  }

  CS.initPage("monitoring").then(() => {
    $("mon-refresh").addEventListener("click", () => {
      const force = Date.now() - lastForce > 60000;   // avoid hammering the feeds
      if (force) lastForce = Date.now();
      check(force);
    });
    check(false);
    setInterval(() => check(false), 60000);
  });
})();
