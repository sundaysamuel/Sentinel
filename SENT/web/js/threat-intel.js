(function () {
  "use strict";
  const { esc } = CS;
  const { fmt, place } = CyberFeeds;
  const W = CyberWatch;
  const $ = (id) => document.getElementById(id);

  let map = null, stateLayer = null, dotLayer = null, tiles = null, timer = null;
  let states = [];            // bundled Nigeria state features (offline)
  let addresses = [];         // Nigerian malicious addresses from the live feeds
  let incidents = [];         // Nigeria watch items
  let kev = [];
  let agg = null;
  let selected = null;        // selected state name, or null
  let tab = "incidents";
  let sector = "all";
  let advShown = 24;

  const SEV = { critical: "#d92d20", high: "#ea6c0a", medium: "#d4a900", low: "#2e9d68" };
  const isDark = () => document.documentElement.getAttribute("data-theme") === "dark";
  const RAMPS = {
    light: { zero: "#e8edf5", steps: ["#fde8d0", "#f9c48a", "#f1913e", "#d9620a", "#a8420a"], line: "#a3afc4", sel: "#2740d8" },
    dark: { zero: "#15213b", steps: ["#3a2f3d", "#6b3a2c", "#a4491f", "#e0621f", "#ff8a3d"], line: "#3b4f6b", sel: "#8da0ff" },
  };
  const ramp = () => (isDark() ? RAMPS.dark : RAMPS.light);
  const bucket = (n, max) => (n <= 0 ? -1 : Math.min(4, Math.floor((n / max) * 5 - 1e-9)));
  let centers = new Map(), badgeLayer = null;

  /* ------------------------------------------------------------------ map */
  async function initMap() {
    const node = $("threat-map");
    if (typeof L === "undefined") { node.textContent = "The map library did not load. Everything is still listed below."; return; }
    node.textContent = "";
    map = L.map(node, { minZoom: 5, maxZoom: 9, zoomSnap: 0.25, zoomControl: false, attributionControl: true, maxBoundsViscosity: 0.8 });
    L.control.zoom({ position: "topright" }).addTo(map);
    const Reset = L.Control.extend({ options: { position: "topright" }, onAdd() {
      const b = L.DomUtil.create("button", "map-reset"); b.type = "button"; b.textContent = "Reset view"; b.title = "Fit Nigeria in view";
      L.DomEvent.on(b, "click", (e) => { L.DomEvent.stop(e); map.fitBounds(CyberFeeds.NIGERIA_BOUNDS); });
      return b;
    } });
    map.addControl(new Reset());
    map.fitBounds(CyberFeeds.NIGERIA_BOUNDS);
    map.setMaxBounds([[0, -1], [17, 18]]);
    map.attributionControl.addAttribution("State outlines: Natural Earth (public domain)");
    dotLayer = L.layerGroup().addTo(map);
    badgeLayer = L.layerGroup().addTo(map);
    try {
      const res = await fetch("/vendor/world/nigeria-states.geojson", { credentials: "same-origin" });
      if (!res.ok) throw new Error("HTTP " + res.status);
      states = (await res.json()).features;
      states.forEach((f) => { try { centers.set(f.properties.name, L.geoJSON(f).getBounds().getCenter()); } catch (e) { /* skip */ } });
    } catch (e) {
      states = [];
      $("map-note").textContent = "State outlines could not be loaded (" + e.message + "). Data is still listed.";
    }
    new MutationObserver(() => renderMap()).observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
  }

  function setTiles(on) {
    if (!map) return;
    if (on && !tiles) tiles = L.tileLayer("https://tile.openstreetmap.org/{z}/{x}/{y}.png", { attribution: "&copy; OpenStreetMap contributors", maxZoom: 9, opacity: 0.55, referrerPolicy: "origin" });
    if (tiles) { if (on) tiles.addTo(map).bringToBack(); else map.removeLayer(tiles); }
  }

  const fillFor = (g, max) => { const r = ramp(); const k = bucket(g.total, max); return k < 0 ? r.zero : r.steps[k]; };

  function renderLegend(max) {
    const r = ramp();
    $("map-legend").innerHTML = `<span class="lg"><i style="background:${r.zero}"></i>none</span><span class="lg">1</span>` + r.steps.map((c) => `<span class="lg"><i style="background:${c}"></i></span>`).join("") + `<span class="lg">${Math.max(1, max)}+</span><span class="lg lg-dot"><i class="dotkey"></i>malicious address</span>`;
  }

  function renderMap() {
    if (!states.length) return;
    agg = CyberFeeds.aggregateByState(states, addresses, incidents);
    const byName = new Map(agg.groups.map((g) => [g.name, g]));
    const max = Math.max(1, ...agg.groups.map((g) => g.total));
    const r = ramp();
    if (map) {
      if (stateLayer) map.removeLayer(stateLayer);
      dotLayer.clearLayers(); badgeLayer.clearLayers();
      stateLayer = L.geoJSON({ type: "FeatureCollection", features: states }, {
        style: (f) => {
          const g = byName.get(f.properties.name); const on = selected === f.properties.name;
          return { color: on ? r.sel : r.line, weight: on ? 3 : 0.9, fillColor: fillFor(g, max), fillOpacity: 1 };
        },
        onEachFeature: (f, lyr) => {
          const g = byName.get(f.properties.name);
          lyr.bindTooltip(`<div class="st-tip"><strong>${esc(f.properties.name)}</strong><span>${g.addresses.length} malicious address${g.addresses.length === 1 ? "" : "es"}</span><span>${g.incidents.length} incident${g.incidents.length === 1 ? "" : "s"}</span><em>Click to filter the lists</em></div>`, { sticky: true, className: "st-tooltip", direction: "top", opacity: 1 });
          lyr.on("mouseover", () => { if (selected !== f.properties.name) lyr.setStyle({ weight: 2, color: r.sel }); lyr.bringToFront(); });
          lyr.on("mouseout", () => { if (selected !== f.properties.name) lyr.setStyle({ weight: 0.9, color: r.line }); });
          lyr.on("click", () => selectState(f.properties.name));
        },
      }).addTo(map);
      stateLayer.bringToBack();
      // count badges on the states that have activity
      agg.groups.filter((g) => g.total).forEach((g) => {
        const c = centers.get(g.name); if (!c) return;
        L.marker(c, { interactive: false, keyboard: false, icon: L.divIcon({ className: "st-badge-wrap", html: `<span class="st-badge sev-${esc(g.worst)}">${g.total}</span>`, iconSize: [26, 26], iconAnchor: [13, 13] }) }).addTo(badgeLayer);
      });
      addresses.filter((a) => typeof a.lat === "number" && typeof a.lon === "number").forEach((a) => {
        const sev = SEV[a.severity] ? a.severity : "low";
        L.marker([a.lat, a.lon], { icon: L.divIcon({ className: "mk-wrap", html: `<span class="mk mk-${sev}${sev === "critical" || sev === "high" ? " pulse" : ""}"><i></i></span>`, iconSize: [22, 22], iconAnchor: [11, 11] }), keyboard: false })
          .bindTooltip(`<div class="st-tip"><strong>${esc(a.ip)}</strong><span>${esc(a.severity)} &middot; ${esc(a.source)}</span></div>`, { className: "st-tooltip", direction: "top", opacity: 1 }).addTo(dotLayer);
      });
    }
    renderLegend(max);
    const active = agg.groups.filter((g) => g.total).length;
    $("map-overlay").innerHTML = `<strong>${addresses.length}</strong> address${addresses.length === 1 ? "" : "es"} &middot; <strong>${incidents.length}</strong> incident${incidents.length === 1 ? "" : "s"} &middot; <strong>${active}</strong> state${active === 1 ? "" : "s"}`;
    const notes = [];
    if (agg.noCoords) notes.push(`${agg.noCoords} address${agg.noCoords === 1 ? "" : "es"} without coordinates`);
    if (agg.outside) notes.push(`${agg.outside} outside the state outlines`);
    if (agg.noState) notes.push(`${agg.noState} incident${agg.noState === 1 ? "" : "s"} name no state`);
    $("map-note").textContent = "Shading = malicious addresses (placed by IP geolocation, can be off by tens of km) + incidents that name the state in their text. " + (notes.length ? "Not on the map: " + notes.join("; ") + "." : "");
    renderStateList(max);
  }

  function renderStateList(max) {
    const rows = agg.groups.filter((g) => g.total).slice(0, 10);
    $("state-list").innerHTML = rows.length ? rows.map((g) => `
      <button type="button" class="bar-row country-row${selected === g.name ? " active" : ""}" data-state="${esc(g.name)}">
        <span class="bar-label">${esc(g.name)}</span>
        <span class="bar"><span class="fill sev-${esc(g.worst)}" style="width:${Math.round((g.total / max) * 100)}%"></span></span>
        <span class="bar-value">${g.total}</span>
      </button>`).join("")
      : '<div class="empty-state">No state-level activity yet. That reflects what these public sources report, not proof that nothing is happening.</div>';
  }

  function selectState(name) {
    selected = selected === name ? null : name;
    const chip = $("state-chip");
    chip.hidden = selected === null;
    chip.innerHTML = selected ? `Showing ${esc(selected)} <button type="button" aria-label="Clear state filter" id="clear-state">&times;</button>` : "";
    renderMap(); renderTabs();
  }

  /* ----------------------------------------------------------------- tabs */
  function renderStats() {
    $("s-addr").textContent = addresses.length;
    $("s-inc").textContent = incidents.length;
    $("s-kev").textContent = kev.length;
    $("s-states").textContent = agg ? agg.groups.filter((g) => g.total).length : "-";
  }

  function renderTabs() {
    const wantState = (x) => selected === null || x.state === selected;
    const q = ($("adv-q").value || "").trim().toLowerCase();
    const kind = $("adv-kind").value, asev = $("adv-sev").value, scope = $("adv-scope").value;
    const advPool = incidents.concat(kev);
    const adv = advPool.filter((i) => wantState(i) && (sector === "all" || i.sector === sector) && (kind === "all" || i.kind === kind) && (asev === "all" || i.severity === asev) && (scope === "all" || i.scope === scope)
      && (!q || [i.title, i.summary, i.cve, i.source, i.state].some((v) => String(v || "").toLowerCase().includes(q))));
    adv.sort((a, b) => String(b.published || b.detected || "").localeCompare(String(a.published || a.detected || "")));
    $("adv-count").textContent = `${Math.min(advShown, adv.length)} of ${adv.length} advisories` + (selected ? ` for ${selected}` : "") + ", newest first.";
    $("watch-list").innerHTML = adv.length ? adv.slice(0, advShown).map(W.advisoryCard).join("")
      : `<div class="empty-state">${selected ? `No advisories name ${esc(selected)}.` : "Nothing matches these filters yet."} The first collection runs shortly after the server starts; open Alerts and use More &gt; Check for new items now.</div>`;
    $("adv-more").hidden = adv.length <= advShown;
    const sev = $("filter-sev").value, src = $("filter-src").value;
    const pool = selected === null ? addresses : ((agg && agg.groups.find((g) => g.name === selected)) || { addresses: [] }).addresses;
    const list = pool.filter((i) => (sev === "all" || i.severity === sev) && (src === "all" || i.source === src)).slice(0, 60);
    $("intel-cards").innerHTML = list.length ? list.map((i) => `
      <div class="intel-card ${CS.sevClass(i.severity)}">
        <div class="card-top"><div><div class="card-ip">${esc(i.ip)}</div><div class="card-meta">IPv${esc(i.version)} &middot; ${esc(place(i))}${i.port ? ` &middot; port ${esc(i.port)}` : ""}</div></div>${CS.pill(i.severity)}</div>
        <div class="card-body">${esc(i.detail)}${i.asn ? `<br>${esc(i.asn)}` : ""}</div>
        <div class="card-foot"><div><span class="tag">${esc(i.source)}</span> ${i.lastSeen ? `<span class="tag">last seen ${esc(fmt(i.lastSeen))}</span>` : ""}</div>
          <a class="btn btn-secondary small-btn" href="/scanner.html?ip=${encodeURIComponent(i.ip)}">Analyze</a></div>
      </div>`).join("")
      : `<div class="empty-state">${selected ? `No malicious addresses are located in ${esc(selected)}.` : "No malicious addresses are located in Nigeria right now."} That describes these three public lists, not whether Nigerian networks are clean.</div>`;
    $("kev-list").innerHTML = kev.length ? W.groupedList(kev, {}) : '<div class="empty-state">No recently exploited vulnerabilities collected yet.</div>';
    document.querySelectorAll("[data-tab]").forEach((b) => { const on = b.dataset.tab === tab; b.classList.toggle("active", on); b.setAttribute("aria-selected", String(on)); });
    ["incidents", "addresses", "vulns"].forEach((t) => { $("tab-" + t).hidden = t !== tab; });
  }

  /* ----------------------------------------------------------------- data */
  function setLive(ok, text) { $("live-dot").className = "live-dot" + (ok ? "" : " error"); $("live-label").textContent = text; }

  async function loadFeeds(force) {
    const button = $("intel-refresh"); button.disabled = true;
    const errorBox = $("feed-error");
    try {
      const data = await CyberFeeds.load(force);
      addresses = (data.indicators || []).filter(CyberFeeds.isNigerian);
      $("source-badges").innerHTML = CyberFeeds.sourceBadges(data.sources);
      const problems = CyberFeeds.sourceProblems(data.sources), notes = CyberFeeds.sourceNotes(data.sources);
      errorBox.hidden = !problems.length && !notes.length;
      errorBox.className = "inline-status " + (problems.length ? "error" : "warning");
      errorBox.textContent = problems.concat(notes).join(" | ");
      const allDown = problems.length >= 3;
      setLive(!allDown, allDown ? "Feeds unavailable" : `LIVE - updated ${fmt(data.fetchedAt)}${problems.length ? " (partial)" : ""}`);
    } catch (error) {
      setLive(false, "Feed unavailable"); errorBox.hidden = false; errorBox.textContent = error.message;
    } finally { button.disabled = false; }
    refreshAll();
  }

  async function loadWatch() {
    try {
      const [ng, k] = await Promise.all([CS.api("/api/watch?scope=nigeria&limit=400"), CS.api("/api/watch?kind=kev&limit=40")]);
      incidents = ng.items.filter((i) => i.kind !== "ioc");   // addresses come from the live feeds with real coordinates
      kev = k.items;
      $("watch-sources").innerHTML = W.sourceBadges(ng.summary.sources);
      const problems = W.sourceProblems(ng.summary.sources);
      $("watch-error").hidden = !problems.length;
      $("watch-error").textContent = problems.length ? `${problems.length} source${problems.length === 1 ? "" : "s"} could not be read: ${problems.join(" | ")}` : "";
    } catch (error) {
      $("watch-list").innerHTML = `<div class="inline-status error" role="alert">${esc(error.message)}</div>`;
    }
    refreshAll();
  }

  function refreshAll() { renderMap(); renderStats(); renderTabs(); }

  CS.initPage("threat-intel").then(() => {
    const sel = $("filter-sector");
    Object.entries(W.SECTORS).forEach(([k, v]) => { const o = document.createElement("option"); o.value = k; o.textContent = v; sel.appendChild(o); });
    sel.addEventListener("change", () => { sector = sel.value; advShown = 24; renderTabs(); });
    document.querySelectorAll("[data-tab]").forEach((b) => b.addEventListener("click", () => { tab = b.dataset.tab; renderTabs(); }));
    ["adv-kind", "adv-sev", "adv-scope"].forEach((id) => $(id).addEventListener("change", () => { advShown = 24; renderTabs(); }));
    $("adv-q").addEventListener("input", () => { advShown = 24; renderTabs(); });
    $("adv-more").addEventListener("click", () => { advShown += 24; renderTabs(); });
    $("watch-list").addEventListener("click", (e) => { const b = e.target.closest("[data-more]"); if (b) { const c = b.closest(".adv"); c.classList.toggle("open"); b.textContent = c.classList.contains("open") ? "Show less" : "Show more"; } });
    $("filter-sev").addEventListener("change", renderTabs); $("filter-src").addEventListener("change", renderTabs);
    $("intel-refresh").addEventListener("click", () => { clearInterval(timer); loadFeeds(true); timer = setInterval(() => loadFeeds(false), 120000); });
    $("map-tiles").addEventListener("change", (e) => setTiles(e.target.checked));
    document.addEventListener("click", (e) => {
      if (e.target.closest("#clear-state")) { selectState(selected); return; }
      const row = e.target.closest(".country-row");
      if (row) { e.preventDefault(); selectState(row.dataset.state); }
    });
    initMap().then(() => { loadFeeds(false); loadWatch(); });
    timer = setInterval(() => loadFeeds(false), 120000);
    setInterval(loadWatch, 120000);
  });
})();
