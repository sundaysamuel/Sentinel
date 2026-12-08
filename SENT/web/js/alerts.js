(function () {
  "use strict";
  const { esc } = CS;
  const W = CyberWatch;
  const $ = (id) => document.getElementById(id);
  let scope = "all";

  function fillSelect(id, map) {
    const sel = $(id);
    Object.entries(map).forEach(([k, v]) => { const o = document.createElement("option"); o.value = k; o.textContent = v; sel.appendChild(o); });
  }

  function query() {
    const p = new URLSearchParams({ limit: "200" });
    if (scope !== "all") p.set("scope", scope);
    if ($("f-sector").value !== "all") p.set("sector", $("f-sector").value);
    if ($("f-kind").value !== "all") p.set("kind", $("f-kind").value);
    if ($("f-unread").checked) p.set("unread", "1");
    return p.toString();
  }

  function renderStatus(summary) {
    $("n-unread").textContent = summary.unread ? `(${summary.unread})` : "";
    $("n-nigeria").textContent = summary.nigeria || "";
    $("n-global").textContent = summary.total - summary.nigeria || "";
    $("n-all").textContent = summary.total || "";
    $("source-badges").innerHTML = W.sourceBadges(summary.sources);
    $("live-label").textContent = summary.lastRun ? `Last check ${CS.fmtTime(summary.lastRun)}. Checks repeat every ${summary.intervalMinutes} minutes.` : "The first check has not finished yet.";
    // A failed source is never hidden: one line here, full reasons under "Sources".
    const problems = W.sourceProblems(summary.sources);
    const box = $("watch-error");
    box.hidden = !problems.length;
    box.textContent = problems.length ? `${problems.length} source${problems.length === 1 ? "" : "s"} could not be read: ${problems.join(" | ")}` : "";
  }

  async function load() {
    try {
      const open = new Set([...document.querySelectorAll("#alert-list details[open]")].map((d) => d.dataset.id));
      const data = await CS.api("/api/watch?" + query());
      renderStatus(data.summary);
      CS.pollAlerts();
      $("alert-list").innerHTML = data.items.length
        ? W.groupedList(data.items, { withRead: true })
        : '<div class="empty-state">Nothing here. If the server just started, the first check finishes within about a minute (More &gt; Check for new items now).</div>';
      open.forEach((id) => { const d = document.querySelector(`#alert-list details[data-id="${CSS.escape(id)}"]`); if (d) d.open = true; });
    } catch (error) {
      $("alert-list").innerHTML = `<div class="inline-status error" role="alert">${esc(error.message)}</div>`;
    }
  }

  CS.initPage("alerts").then(() => {
    fillSelect("f-sector", W.SECTORS); fillSelect("f-kind", W.KINDS);
    ["f-sector", "f-kind", "f-unread"].forEach((id) => $(id).addEventListener("change", load));
    document.querySelectorAll(".seg button").forEach((b) => b.addEventListener("click", () => {
      scope = b.dataset.scope;
      document.querySelectorAll(".seg button").forEach((x) => { x.classList.toggle("active", x === b); x.setAttribute("aria-pressed", String(x === b)); });
      load();
    }));
    $("mark-all").addEventListener("click", async () => { await CS.api("/api/watch/read", { method: "POST", body: { all: true } }); load(); });
    $("check-now").addEventListener("click", async () => {
      const b = $("check-now"); document.querySelector("details.menu").open = false; CS.setBusy(b, true, "Checking...");
      try { await CS.api("/api/watch/refresh", { method: "POST", timeoutMs: 180000 }); } catch (e) { CS.toast(e.message, "error"); }
      CS.setBusy(b, false); load();
    });
    // Opening an unread row counts as reading it.
    $("alert-list").addEventListener("toggle", async (e) => {
      const d = e.target;
      if (!d.matches || !d.matches("details.alert-row") || !d.open || d.dataset.unread !== "1") return;
      d.dataset.unread = "0"; d.classList.remove("unread");
      try { await CS.api("/api/watch/read", { method: "POST", body: { id: d.dataset.id } }); CS.pollAlerts(); } catch (err) { /* stays unread on the server */ }
    }, true);
    $("alert-list").addEventListener("click", async (e) => {
      const btn = e.target.closest(".mark-read");
      if (!btn) return;
      await CS.api("/api/watch/read", { method: "POST", body: { id: btn.dataset.id } });
      load();
    });
    const notify = $("enable-notify");
    if (typeof Notification === "undefined") { notify.hidden = true; }
    else {
      const sync = () => { if (Notification.permission === "granted") { notify.textContent = "Desktop notifications are on"; notify.disabled = true; } else if (Notification.permission === "denied") { notify.textContent = "Notifications are blocked in the browser"; notify.disabled = true; } };
      sync();
      notify.addEventListener("click", async () => { await Notification.requestPermission(); sync(); });
    }
    load();
    setInterval(load, 60000);
  });
})();
