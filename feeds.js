/* Cyber Suite - shared helpers for the live Threat Intelligence and Monitoring pages. */
(function (root) {
  "use strict";
  const { esc } = root.CS || { esc: (v) => String(v) };
  const colors = { critical: "#ef4444", high: "#f97316", medium: "#eab308", low: "#22c55e" };

  async function load(force) {
    return root.CS.api("/api/feeds" + (force ? "?refresh=1" : ""), { timeoutMs: 90000 });
  }

  const fmt = (ts) => root.CS.fmtTime(ts);
  const place = (i) => [i.city, i.country || i.countryCode].filter(Boolean).join(", ") || "Unknown location";

  // Every source is shown with its real status; nothing is hidden when a feed fails.
  function sourceBadges(sources) {
    const names = { feodo: "Feodo Tracker", emergingthreats: "Emerging Threats", abuseblacklist: "AbuseIPDB blacklist", geo: "Map locations" };
    return Object.entries(names).map(([key, label]) => {
      const s = (sources || {})[key] || { status: "failed", error: "no data" };
      let dot = "#22c55e", text = ` &middot; ${esc(s.count)}`, title = `${s.count} indicators`;
      if (s.status === "failed") { dot = "#ef4444"; text = " &middot; unavailable"; title = s.error || "unavailable"; }
      else if (s.note) { dot = "#eab308"; text += " &middot; via mirror"; title = s.note; }
      else if (s.status === "not_configured") { dot = "#94a3b8"; text = " &middot; not configured"; title = "Add an AbuseIPDB key to config.json to enable this feed"; }
      return `<span class="source-badge" title="${esc(title)}"><i style="background:${dot}"></i>${esc(label)}${text}</span>`;
    }).join("");
  }

  function sourceProblems(sources) {
    return Object.values(sources || {}).filter((s) => s.status === "failed").map((s) => `${s.label || "Source"}: ${s.error || "unavailable"}`);
  }
  function sourceNotes(sources) {
    return Object.values(sources || {}).filter((s) => s.status !== "failed" && s.note).map((s) => `${s.label || "Source"}: ${s.note}`);
  }

  /* ------------------------------------------------ Nigeria state map (pure) */
  const RANK = { critical: 3, high: 2, medium: 1, low: 0 };
  const isNigerian = (i) => String(i.countryCode || "").toUpperCase() === "NG" || String(i.country || "").toLowerCase() === "nigeria";

  function inRing(lon, lat, ring) {
    let inside = false;
    for (let i = 0, j = ring.length - 1; i < ring.length; j = i++) {
      const xi = ring[i][0], yi = ring[i][1], xj = ring[j][0], yj = ring[j][1];
      if ((yi > lat) !== (yj > lat) && lon < ((xj - xi) * (lat - yi)) / (yj - yi) + xi) inside = !inside;
    }
    return inside;
  }
  const polysOf = (g) => (g.type === "Polygon" ? [g.coordinates] : g.type === "MultiPolygon" ? g.coordinates : []);
  // Index of the feature (state) whose polygon contains the point, or -1. Handles holes.
  function locate(features, lat, lon) {
    for (let f = 0; f < features.length; f++) {
      for (const poly of polysOf(features[f].geometry)) {
        if (!inRing(lon, lat, poly[0])) continue;
        let hole = false;
        for (let r = 1; r < poly.length; r++) if (inRing(lon, lat, poly[r])) { hole = true; break; }
        if (!hole) return f;
      }
    }
    return -1;
  }

  // Two kinds of evidence per state, never mixed up:
  //   addresses: malicious IPs whose provider coordinates fall inside the state polygon (exact coordinates only)
  //   incidents: watch items whose text names the state (inferred; has item.state)
  // Anything that cannot be placed is counted separately, never put somewhere.
  function aggregateByState(features, indicators, incidents) {
    const by = new Map(features.map((f) => [f.properties.name, { name: f.properties.name, code: f.properties.code, addresses: [], incidents: [], worst: "low" }]));
    let noCoords = 0, outside = 0, noState = 0;
    for (const ind of indicators) {
      if (typeof ind.lat !== "number" || typeof ind.lon !== "number") { noCoords++; continue; }
      const idx = locate(features, ind.lat, ind.lon);
      if (idx < 0) { outside++; continue; }
      const g = by.get(features[idx].properties.name);
      g.addresses.push(ind);
      if ((RANK[ind.severity] || 0) > (RANK[g.worst] || 0)) g.worst = ind.severity;
    }
    for (const it of incidents) {
      const g = it.state ? by.get(it.state) : null;
      if (!g) { noState++; continue; }
      g.incidents.push(it);
      if ((RANK[it.severity] || 0) > (RANK[g.worst] || 0)) g.worst = it.severity;
    }
    const groups = [...by.values()].map((g) => ({ ...g, total: g.addresses.length + g.incidents.length }));
    groups.sort((a, b) => b.total - a.total || a.name.localeCompare(b.name));
    return { groups, noCoords, outside, noState };
  }
  const NIGERIA_BOUNDS = [[3.9, 2.4], [14.1, 14.9]];

  const api = { isNigerian, locate, aggregateByState, NIGERIA_BOUNDS, colors, load, fmt, place, sourceBadges, sourceProblems, sourceNotes };
  root.CyberFeeds = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof window !== "undefined" ? window : globalThis);
