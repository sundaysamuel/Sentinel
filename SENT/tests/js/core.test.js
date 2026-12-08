// node --test tests/js
const test = require("node:test");
const assert = require("node:assert/strict");
const CS = require("../../web/js/core.js");
globalThis.CS = CS;
const Feeds = require("../../web/js/feeds.js");
const Pdf = require("../../web/js/pdf.js");

const HOSTILE = `<img src=x onerror=alert(1)>"'><script>alert(2)</script>`;

test("esc neutralises HTML metacharacters", () => {
  assert.equal(CS.esc(HOSTILE).includes("<"), false);
  assert.equal(CS.esc(`a&b"c'd`), "a&amp;b&quot;c&#39;d");
  assert.equal(CS.esc(null), "");
  assert.equal(CS.esc(undefined), "");
  assert.equal(CS.esc(0), "0");
});

test("unknown severities never get a 'safe' class", () => {
  assert.equal(CS.sevClass("low"), "low");
  assert.equal(CS.sevClass("<script>"), "unknown");
  assert.equal(CS.sevClass(undefined), "unknown");
  assert.match(CS.pill("whatever"), /pill unknown/);
});

test("score text shows n/a when there is no score (never 0)", () => {
  assert.equal(CS.scoreText({ score: null }), "n/a");
  assert.equal(CS.scoreText({}), "n/a");
  assert.equal(CS.scoreText({ score: 0 }), "0/100");
});

const provider = (over) => Object.assign({ provider: "abuseipdb", label: "AbuseIPDB", status: "ok", verdict: "n/a", summary: "ok", fetchedAt: "2026-10-14T10:00:00Z", cached: false, data: {} }, over);
const baseRep = (over) => Object.assign({
  id: "INV-1", type: "reputation", ip: "1.2.3.4", severity: "unknown", score: null, confidence: "none", priority: "Needs retry", createdAt: "2026-10-14T10:00:00Z",
  result: { version: 4, classification: "Inconclusive - provider data unavailable", recommendation: "Retry.", contributions: [], context: [], conflicts: [], limitations: [], providers: { abuseipdb: provider({ status: "failed", summary: "Lookup failed: rate limit" }) }, geo: null },
}, over);

test("failed provider is rendered as FAILED and unknown, not as clean", () => {
  const html = CS.renderReputation(baseRep());
  assert.match(html, /FAILED/);
  assert.match(html, /pill unknown/);
  assert.match(html, /n\/a/);
  assert.doesNotMatch(html, /No malicious evidence/);
});

test("hostile provider data is escaped everywhere in reputation output", () => {
  const inv = baseRep({ ip: HOSTILE });
  inv.result.classification = HOSTILE;
  inv.result.recommendation = HOSTILE;
  inv.result.context = [HOSTILE];
  inv.result.conflicts = [HOSTILE];
  inv.result.limitations = [HOSTILE];
  inv.result.contributions = [{ points: HOSTILE, reason: HOSTILE }];
  inv.result.geo = { city: HOSTILE, country: HOSTILE };
  inv.result.providers = { x: provider({ label: HOSTILE, summary: HOSTILE, status: HOSTILE, data: { isp: HOSTILE } }) };
  const html = CS.renderReputation(inv);
  assert.equal(/<img|<script/i.test(html), false, "raw tag leaked into HTML");
});

test("hostile data is escaped in exposure output (CVE links, services, tags)", () => {
  const inv = {
    id: "INV-2", type: "exposure", ip: "1.2.3.4", severity: "high", score: 50, confidence: "medium", priority: "P2", createdAt: HOSTILE,
    result: { version: 4, profile: HOSTILE, classification: HOSTILE, recommendation: HOSTILE, summary: HOSTILE, dataSource: HOSTILE,
      findings: [{ points: 5, text: HOSTILE, basis: HOSTILE }], limitations: [HOSTILE], openPorts: [HOSTILE], services: [{ port: HOSTILE, name: HOSTILE }],
      hostnames: [HOSTILE], tags: [HOSTILE], providers: {},
      vulnerabilities: [{ cve: HOSTILE, url: `javascript:"onmouseover="alert(1)`, cvss: HOSTILE, riskLevel: HOSTILE, summary: HOSTILE, status: HOSTILE, published: HOSTILE, kev: true, epss: 0.5 }] },
  };
  const html = CS.renderExposure(inv);
  assert.equal(/<img|<script/i.test(html), false);
  assert.equal(/onmouseover="alert/.test(html), false, "attribute breakout");
});

test("history rows escape and label legacy imports", () => {
  const html = CS.historyRows([{ ip: HOSTILE, type: "reputation", severity: "<b>", score: 1, confidence: "x", priority: "y", createdAt: "z", legacy: true }], "none");
  assert.equal(/<b>|<img|<script/.test(html), false);
  assert.match(html, /imported/);
  assert.match(CS.historyRows([], "Nothing here"), /Nothing here/);
});

test("bars scale to the largest value and tolerate empty data", () => {
  assert.match(CS.bars([["a", 10], ["b", 5]]), /width:100%/);
  assert.match(CS.bars([["a", 10], ["b", 5]]), /width:50%/);
  assert.match(CS.bars([["a", 0]]), /width:0%/);
  assert.equal(CS.bars([]), "");
});

test("feed source badges show failed and unconfigured sources honestly", () => {
  const html = Feeds.sourceBadges({ feodo: { status: "ok", count: 12 }, emergingthreats: { status: "failed", error: "down" }, abuseblacklist: { status: "not_configured" } });
  assert.match(html, /Feodo Tracker.*12/);
  assert.match(html, /Emerging Threats.*unavailable/);
  assert.match(html, /not configured/);
  assert.match(html, /Map locations.*unavailable/);
  assert.deepEqual(Feeds.sourceProblems({ a: { status: "failed", label: "A", error: "x" }, b: { status: "ok" } }), ["A: x"]);
});

/* ---------------------------------------------------------------- PDF */
test("ascii() makes any text PDF-safe", () => {
  assert.equal(Pdf.ascii("café — “quoted” · •"), 'cafe - "quoted" - -');
  assert.equal(Pdf.ascii("中"), "?");
  assert.equal(Pdf.ascii("a\r\nb\tc"), "a b c");
  assert.equal(Pdf.ascii(null), "");
});

test("wrap never exceeds the width and keeps all words", () => {
  const text = "The quick brown fox jumps over the lazy dog ".repeat(10);
  const lines = Pdf.wrap(text, 10, false, 200);
  for (const l of lines) assert.ok(Pdf.textWidth(l, 10, false) <= 200.01, l);
  assert.equal(lines.join(" ").replace(/\s+/g, " ").trim(), text.replace(/\s+/g, " ").trim());
});

test("wrap splits an unbreakable long token", () => {
  const lines = Pdf.wrap("A".repeat(300), 10, false, 100);
  assert.ok(lines.length > 3);
  for (const l of lines) assert.ok(Pdf.textWidth(l, 10, false) <= 100.01);
});

const model = (n) => ({
  reportId: "CS-20261014-abc123", generatedAt: "2026-10-14T10:00:00Z", tool: "Cyber Suite 2.0.0", ip: "8.8.4.4",
  overall: { severity: "high", confidence: "high" }, errors: ["AbuseIPDB: failed"], nextSteps: ["Do this", "Do that"], disclaimer: "Estimates only.",
  reputation: { id: "INV-1", severity: "high", score: 70, confidence: "high", priority: "P2", createdAt: "2026-10-14T10:00:00Z",
    result: { classification: "Significant", recommendation: "Act.", contributions: Array.from({ length: n }, (_, i) => ({ points: 5, reason: "Reason number " + i + " " + "word ".repeat(30) })), context: [], conflicts: ["conflict"], limitations: ["lim"],
      providers: { a: { label: "AbuseIPDB", status: "ok", summary: "Score 87%", fetchedAt: "2026-10-14T10:00:00Z" } } } },
  exposure: null,
});

test("PDF is structurally valid: header, xref offsets, trailer", () => {
  const bytes = Pdf.buildReportPdf(model(5));
  const text = Buffer.from(bytes).toString("latin1");
  assert.ok(text.startsWith("%PDF-1.4"));
  assert.ok(text.trimEnd().endsWith("%%EOF"));
  const start = Number(/startxref\n(\d+)/.exec(text)[1]);
  assert.ok(text.slice(start).startsWith("xref"));
  const entries = [...text.slice(start).matchAll(/(\d{10}) 00000 n /g)].map((m) => Number(m[1]));
  entries.forEach((off, i) => assert.ok(text.slice(off).startsWith(`${i + 1} 0 obj`), `object ${i + 1} offset`));
  for (const m of text.matchAll(/<< \/Length (\d+) >>\nstream\n/g)) {
    const from = m.index + m[0].length;
    assert.equal(text.slice(from + Number(m[1]), from + Number(m[1]) + 10), "\nendstream", "stream length is exact");
  }
});

test("long reports paginate and every page has a footer", () => {
  const pages = Pdf.layoutReport(model(120));
  assert.ok(pages.length >= 3, "pages: " + pages.length);
  const text = Buffer.from(Pdf.buildReportPdf(model(120))).toString("latin1");
  assert.equal((text.match(/\/Type \/Page /g) || []).length, pages.length);
  assert.ok(text.includes(`Page ${pages.length} of ${pages.length}`));
});

test("PDF with hostile text stays valid (parentheses and backslashes escaped)", () => {
  const m = model(1); m.reputation.result.classification = "evil ) Tj ET (\\ injected";
  const text = Buffer.from(Pdf.buildReportPdf(m)).toString("latin1");
  assert.ok(text.includes("evil \\) Tj ET \\(\\\\ injected"));
});

test("no text is positioned off the page", () => {
  for (const ops of Pdf.layoutReport(model(150))) {
    for (const op of ops) {
      const m = /([\d.]+) ([\d.]+) Td/.exec(op);
      if (m) { assert.ok(Number(m[1]) >= 0 && Number(m[1]) < 596); assert.ok(Number(m[2]) > 10 && Number(m[2]) < 842); }
    }
  }
});

test("cveCard shows the popular name, escapes text and drops unsafe links", () => {
  const html = CS.cveCard({ cve: "CVE-2021-44228", name: "Log4Shell <b>", cvss: 10, kev: true, summary: "<img src=x onerror=1>",
    references: [{ label: "NVD", url: "https://nvd.nist.gov/vuln/detail/CVE-2021-44228" }, { label: "bad", url: "javascript:alert(1)" }, { label: "plain", url: "http://x.example" }] });
  assert.ok(html.includes("Log4Shell &lt;b&gt;"));
  assert.ok(!html.includes("<img"));
  assert.ok(html.includes("https://nvd.nist.gov/vuln/detail/CVE-2021-44228"));
  assert.ok(!html.includes("javascript:") && !html.includes("http://x.example"));
  assert.ok(html.includes("CISA KEV"));
});

test("CVE report PDF is valid and carries name, scores, references and hosts", () => {
  const m = { kind: "cve", reportId: "CS-20261016-abc", generatedAt: "2026-10-16T01:00:00Z", tool: "Cyber Suite", ip: "CVE-2021-44228",
    overall: { severity: "critical", confidence: "medium" }, errors: [], nextSteps: ["Patch"], disclaimer: "Verify.", reputation: null, exposure: null,
    cve: { id: "CVE-2021-44228", name: "Log4Shell (Apache Log4j2)", cvss: 10, epss: 0.97, kev: true, published: "2021-12-10T10:15:00", summary: "JNDI RCE",
      references: [{ label: "NVD", url: "https://nvd.nist.gov/vuln/detail/CVE-2021-44228" }], affectedHosts: [{ ip: "8.8.4.4", analysedAt: "2026-10-15T10:00:00Z", severity: "high" }] } };
  const text = Buffer.from(Pdf.buildReportPdf(m)).toString("latin1");
  assert.ok(text.startsWith("%PDF-1.4") && text.trimEnd().endsWith("%%EOF"));
  for (const needle of ["CVE report", "Log4Shell", "97%", "nvd.nist.gov", "8.8.4.4", "known to be exploited"]) assert.ok(text.includes(needle), needle);
  const start = Number(/startxref\n(\d+)/.exec(text)[1]);
  [...text.slice(start).matchAll(/(\d{10}) 00000 n /g)].map((x) => Number(x[1])).forEach((off, i) => assert.ok(text.slice(off).startsWith(`${i + 1} 0 obj`)));
});

/* ---------------------------------------------------------------- Nigeria state map */
const sq = (x0, y0, x1, y1) => [[x0, y0], [x1, y0], [x1, y1], [x0, y1], [x0, y0]];
const STATES = [
  { properties: { name: "Alpha", code: "NG-AL" }, geometry: { type: "Polygon", coordinates: [sq(0, 0, 10, 10)] } },
  { properties: { name: "Beta", code: "NG-BE" }, geometry: { type: "MultiPolygon", coordinates: [[sq(20, 0, 40, 20), sq(25, 5, 35, 15)]] } },
  { properties: { name: "Gamma", code: "NG-GA" }, geometry: { type: "Polygon", coordinates: [sq(50, 0, 60, 10)] } },
];
test("locate handles Polygon, MultiPolygon, holes and outside", () => {
  assert.equal(Feeds.locate(STATES, 5, 5), 0);
  assert.equal(Feeds.locate(STATES, 10, 22), 1);
  assert.equal(Feeds.locate(STATES, 10, 30), -1, "inside the hole");
  assert.equal(Feeds.locate(STATES, 5, 45), -1, "outside everything");
});
test("isNigerian by code or country name", () => {
  assert.deepEqual([{ countryCode: "NG" }, { country: "Nigeria" }, { countryCode: "US" }, {}].map(Feeds.isNigerian), [true, true, false, false]);
});
test("aggregateByState: addresses by polygon, incidents by named state, unplaced counted honestly", () => {
  const inds = [
    { ip: "1", lat: 5, lon: 5, severity: "high" }, { ip: "2", lat: 6, lon: 6, severity: "critical" },
    { ip: "3", lat: 10, lon: 22, severity: "low" }, { ip: "4", severity: "high" }, { ip: "5", lat: -40, lon: -40, severity: "high" },
  ];
  const inc = [{ id: "a", state: "Alpha", severity: "high" }, { id: "b", state: "Gamma", severity: "medium" }, { id: "c", state: null, severity: "high" }, { id: "d", state: "Nowhere", severity: "high" }];
  const agg = Feeds.aggregateByState(STATES, inds, inc);
  assert.equal(agg.groups.length, 3, "every state is listed, even with no activity");
  assert.equal(agg.groups[0].name, "Alpha"); assert.equal(agg.groups[0].total, 3); assert.equal(agg.groups[0].worst, "critical");
  assert.equal(agg.groups.find((g) => g.name === "Gamma").incidents.length, 1);
  assert.equal(agg.groups.find((g) => g.name === "Beta").addresses.length, 1);
  assert.equal(agg.noCoords, 1); assert.equal(agg.outside, 1); assert.equal(agg.noState, 2);
});
test("bundled Nigeria outlines: 36 states + FCT and real places land in the right state", () => {
  const fs = require("fs"), path = require("path");
  const f = JSON.parse(fs.readFileSync(path.join(__dirname, "../../web/vendor/world/nigeria-states.geojson"), "utf8")).features;
  assert.equal(f.length, 37);
  const at = (lat, lon) => { const i = Feeds.locate(f, lat, lon); return i < 0 ? null : f[i].properties.name; };
  assert.equal(at(6.52, 3.37), "Lagos"); assert.equal(at(9.07, 7.40), "FCT (Abuja)"); assert.equal(at(12.0, 8.52), "Kano");
  assert.equal(at(4.82, 7.03), "Rivers"); assert.equal(at(7.38, 3.94), "Oyo"); assert.equal(at(11.85, 13.15), "Borno");
  assert.equal(at(48.8, 2.3), null, "Paris is not in Nigeria");
});

test("Watch cards escape hostile text and refuse javascript: links", () => {
  const Watch = require("../../web/js/watch.js");
  const html = Watch.itemCard({ id: "x", kind: "news", scope: "nigeria", sector: "banking", severity: "high", title: HOSTILE, summary: HOSTILE, source: HOSTILE, link: "javascript:alert(1)", read: false }, { withRead: true });
  assert.equal(html.includes("<img"), false); assert.equal(html.includes("<script"), false);
  assert.equal(html.includes("javascript:"), false);
  assert.ok(html.includes("sector (inferred)")); assert.ok(html.includes("mark-read"));
  const cve = Watch.itemCard({ id: "k", kind: "kev", scope: "global", severity: "critical", title: "t", cve: "CVE-2026-1001", read: true });
  assert.ok(cve.includes("/reports.html?cve=CVE-2026-1001"));
});

test("Watch source badges never show a failed source as healthy", () => {
  const Watch = require("../../web/js/watch.js");
  const html = Watch.sourceBadges({ a: { label: "A", status: "ok", count: 3 }, b: { label: "B", status: "failed", error: "HTTP 503" } });
  assert.ok(html.includes("A") && html.includes("unavailable"));
  assert.deepEqual(Watch.sourceProblems({ b: { label: "B", status: "failed", error: "HTTP 503" } }), ["B: HTTP 503"]);
});
