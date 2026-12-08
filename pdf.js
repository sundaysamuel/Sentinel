/* Cyber Suite - minimal PDF writer for investigation reports.
 *
 * Builds a valid multi-page A4 PDF in the browser from the report JSON the
 * server produced. No libraries. Features: text wrapping using real Helvetica
 * metrics, automatic pagination, headings, bullet lists, tables with wrapped
 * cells, coloured severity labels and "Page n of N" footers.
 *
 * Everything is forced to ASCII (Helvetica standard 14 fonts are WinAnsi), which
 * also keeps string length == byte length so xref offsets are exact.
 */
(function (root) {
  "use strict";

  // Helvetica advance widths (1/1000 em) for ASCII 32..126, from the standard AFM.
  const W_REG = [278,278,355,556,556,889,667,191,333,333,389,584,278,333,278,278,556,556,556,556,556,556,556,556,556,556,278,278,584,584,584,556,1015,667,667,722,722,667,611,778,722,278,500,667,556,833,722,778,667,778,722,667,611,722,667,944,667,667,611,278,278,278,469,556,333,556,556,500,556,556,278,556,556,222,222,500,222,833,556,556,556,556,333,500,278,556,500,722,500,500,500,334,260,334,584];
  const W_BOLD = [278,333,474,556,556,889,722,238,333,333,389,584,278,333,278,278,556,556,556,556,556,556,556,556,556,556,333,333,584,584,584,611,975,722,722,722,722,667,611,778,722,278,556,722,611,833,722,778,667,778,722,667,611,722,667,944,667,667,611,333,278,333,584,556,333,556,611,556,611,556,333,611,611,278,278,556,278,889,611,611,611,611,389,556,333,611,556,778,556,556,500,389,280,389,584];

  const PAGE = { w: 595.28, h: 841.89, margin: 48, top: 56, bottom: 56 };
  const COLORS = {
    text: [0.07, 0.12, 0.18], muted: [0.38, 0.44, 0.52], accent: [0.05, 0.45, 0.42], line: [0.82, 0.86, 0.9],
    critical: [0.75, 0.1, 0.1], high: [0.85, 0.4, 0.05], medium: [0.65, 0.5, 0.0], low: [0.12, 0.5, 0.25], unknown: [0.4, 0.45, 0.5],
  };

  const MAP = { "–": "-", "—": "-", "−": "-", "·": "-", "•": "-", "‘": "'", "’": "'", "“": '"', "”": '"', "…": "...", " ": " ", "×": "x" };
  function ascii(value) {
    let s = String(value === null || value === undefined ? "" : value);
    s = s.replace(/[–—−·•‘’“”… ×]/g, (c) => MAP[c]);
    s = s.normalize("NFKD").replace(/[̀-ͯ]/g, "");
    s = s.replace(/[\r\n\t]+/g, " ");
    return s.replace(/[^\x20-\x7e]/g, "?");
  }

  function textWidth(text, size, bold) {
    const table = bold ? W_BOLD : W_REG;
    let total = 0;
    for (let i = 0; i < text.length; i++) {
      const code = text.charCodeAt(i);
      total += code >= 32 && code <= 126 ? table[code - 32] : 556;
    }
    return (total * size) / 1000;
  }

  // Greedy word wrap; words longer than the line are split character-wise.
  function wrap(text, size, bold, maxWidth) {
    const words = ascii(text).split(" ").filter((w) => w.length);
    const lines = [];
    let line = "";
    const push = () => { if (line) lines.push(line); line = ""; };
    for (let word of words) {
      while (textWidth(word, size, bold) > maxWidth) {
        let cut = word.length - 1;
        while (cut > 1 && textWidth(word.slice(0, cut), size, bold) > maxWidth) cut--;
        if (line) push();
        lines.push(word.slice(0, cut));
        word = word.slice(cut);
      }
      const candidate = line ? line + " " + word : word;
      if (textWidth(candidate, size, bold) <= maxWidth) line = candidate;
      else { push(); line = word; }
    }
    push();
    return lines.length ? lines : [""];
  }

  const esc = (s) => s.replace(/\\/g, "\\\\").replace(/\(/g, "\\(").replace(/\)/g, "\\)");
  const num = (n) => (Math.round(n * 100) / 100).toString();
  const rgb = (c) => `${num(c[0])} ${num(c[1])} ${num(c[2])}`;

  /* ----------------------------------------------------------- layout engine */
  class Doc {
    constructor() {
      this.pages = [];
      this.newPage();
    }
    newPage() {
      this.ops = [];
      this.pages.push(this.ops);
      this.y = PAGE.h - PAGE.top;
    }
    ensure(height) { if (this.y - height < PAGE.bottom) this.newPage(); }
    text(x, y, str, size, bold, color) {
      this.ops.push(`BT /${bold ? "F2" : "F1"} ${num(size)} Tf ${rgb(color || COLORS.text)} rg ${num(x)} ${num(y)} Td (${esc(str)}) Tj ET`);
    }
    rect(x, y, w, h, color) { this.ops.push(`${rgb(color)} rg ${num(x)} ${num(y)} ${num(w)} ${num(h)} re f`); }
    hline(y, color) { this.ops.push(`${rgb(color || COLORS.line)} RG 0.6 w ${num(PAGE.margin)} ${num(y)} m ${num(PAGE.w - PAGE.margin)} ${num(y)} l S`); }

    paragraph(str, o = {}) {
      const size = o.size || 10, bold = !!o.bold, indent = o.indent || 0, lead = size * 1.35;
      const lines = wrap(str, size, bold, PAGE.w - 2 * PAGE.margin - indent);
      for (const line of lines) {
        this.ensure(lead);
        this.y -= lead;
        this.text(PAGE.margin + indent, this.y, line, size, bold, o.color);
      }
      this.y -= o.after === undefined ? 3 : o.after;
    }
    heading(str) {
      this.ensure(34);
      this.y -= 14;
      this.text(PAGE.margin, this.y - 12, ascii(str), 13, true, COLORS.accent);
      this.y -= 18;
      this.hline(this.y + 2);
      this.y -= 4;
    }
    subheading(str) { this.ensure(24); this.y -= 6; this.paragraph(str, { size: 10.5, bold: true, after: 1 }); }
    bullet(str, o = {}) {
      const size = o.size || 9.5, lead = size * 1.35, indent = 12;
      const lines = wrap(str, size, false, PAGE.w - 2 * PAGE.margin - indent);
      lines.forEach((line, i) => {
        this.ensure(lead);
        this.y -= lead;
        if (i === 0) this.text(PAGE.margin + 2, this.y, "-", size, false, COLORS.muted);
        this.text(PAGE.margin + indent, this.y, line, size, false, o.color);
      });
      this.y -= 1.5;
    }
    table(headers, rows, widths) {
      const size = 8.5, lead = 11, pad = 4;
      const total = PAGE.w - 2 * PAGE.margin;
      const cols = widths.map((w) => w * total);
      const drawRow = (cells, bold, fill) => {
        const wrapped = cells.map((c, i) => wrap(c, size, bold, cols[i] - 2 * pad));
        const h = Math.max(...wrapped.map((l) => l.length)) * lead + 2 * pad - 2;
        this.ensure(h + 2);
        const top = this.y;
        if (fill) this.rect(PAGE.margin, top - h, total, h, fill);
        let x = PAGE.margin;
        wrapped.forEach((lines, i) => {
          lines.forEach((l, k) => this.text(x + pad, top - pad - lead * (k + 1) + 3, l, size, bold));
          x += cols[i];
        });
        this.y = top - h;
        this.hline(this.y);
      };
      drawRow(headers, true, [0.93, 0.95, 0.97]);
      rows.forEach((r) => drawRow(r, false, null));
      this.y -= 6;
    }
    severityLine(label, sev, tail) {
      const size = 10.5;
      this.ensure(18);
      this.y -= 15;
      const color = COLORS[sev] || COLORS.unknown;
      const labelText = ascii(label);
      this.text(PAGE.margin, this.y, labelText, size, true);
      const x = PAGE.margin + textWidth(labelText, size, true) + 6;
      const sevText = ascii(String(sev || "unknown").toUpperCase());
      const w = textWidth(sevText, size, true) + 10;
      this.rect(x - 3, this.y - 3, w, size + 4, [color[0] * 0.15 + 0.85, color[1] * 0.15 + 0.85, color[2] * 0.15 + 0.85]);
      this.text(x + 2, this.y, sevText, size, true, color);
      if (tail) this.text(x + w + 6, this.y, ascii(tail), size - 1, false, COLORS.muted);
      this.y -= 4;
    }
  }

  const sevOf = (s) => (["critical", "high", "medium", "low"].includes(s) ? s : "unknown");
  const dt = (t) => (t ? String(t).replace("T", " ").replace(/\.\d+Z?$/, "Z") : "n/a");

  function providerRows(providers) {
    return Object.values(providers || {}).sort((a, b) => String(a.label).localeCompare(String(b.label))).map((p) => [
      p.label, String(p.status).replace("_", " "), p.summary || "", dt(p.observedAt || p.fetchedAt) + (p.cached ? " (cached)" : ""),
    ]);
  }

  function addInvestigation(doc, title, inv, isExposure) {
    const r = inv.result;
    doc.heading(title);
    doc.severityLine("Severity:", inv.severity, `score ${inv.score === null || inv.score === undefined ? "n/a" : inv.score + "/100"} (internal estimate)  |  confidence ${inv.confidence}  |  ${inv.priority}`);
    doc.paragraph(r.classification, { bold: true, size: 10.5 });
    doc.paragraph(r.recommendation, { size: 9.5, color: COLORS.muted });
    doc.paragraph(`Investigation ${inv.id}, run ${dt(inv.createdAt)}`, { size: 8, color: COLORS.muted });
    doc.subheading("Why this score");
    if (isExposure) {
      (r.findings || []).forEach((f) => doc.bullet(`+${f.points}: ${f.text} (${f.basis})`));
      if (!(r.findings || []).length) doc.bullet("No exposure findings were added to the score.");
      if ((r.services || []).length) {
        doc.subheading("Exposed ports (inferred services)");
        doc.paragraph((r.services || []).map((s) => `${s.port} ${s.name}`).join(", "), { size: 9.5 });
      }
      if ((r.vulnerabilities || []).length) {
        doc.subheading("Vulnerabilities (provider-indicated, unconfirmed)");
        doc.table(["CVE", "CVSS", "KEV", "Published", "Summary"],
          r.vulnerabilities.map((v) => [v.cve + (v.name ? " (" + v.name + ")" : ""), v.cvss === null || v.cvss === undefined ? "n/a" : String(v.cvss), v.kev ? "yes" : "no", v.published ? String(v.published).slice(0, 10) : "n/a", v.summary || ""]),
          [0.22, 0.08, 0.07, 0.13, 0.50]);
      }
    } else {
      (r.contributions || []).forEach((c) => doc.bullet(`+${c.points}: ${c.reason}`));
      if (!(r.contributions || []).length) doc.bullet("No evidence points were added to the score.");
      (r.context || []).forEach((c) => doc.bullet(c, { color: COLORS.muted }));
      (r.conflicts || []).forEach((c) => doc.bullet("CONFLICT: " + c, { color: COLORS.high }));
    }
    doc.subheading("Sources checked");
    doc.table(["Source", "Status", "Result", "Data time"], providerRows(r.providers), [0.17, 0.12, 0.47, 0.24]);
    if ((r.limitations || []).length) {
      doc.subheading("Limitations");
      r.limitations.forEach((l) => doc.bullet(l));
    }
  }

  function addCve(doc, model) {
    const c = model.cve || {};
    doc.heading("Vulnerability");
    if (c.name) doc.paragraph(`Popular name: ${c.name} (from a built-in list, not the data provider)`, { size: 10, bold: true });
    doc.table(["Field", "Value"], [
      ["CVSS", c.cvss === null || c.cvss === undefined ? "n/a" : String(c.cvss)],
      ["EPSS (estimated chance of exploitation)", c.epss === null || c.epss === undefined ? "n/a" : Math.round(c.epss * 100) + "%"],
      ["CISA KEV (known exploited)", c.kev ? "YES - known to be exploited in the wild" : "not listed"],
      ["Published", c.published ? String(c.published).slice(0, 10) : "n/a"],
      ["Summary", c.summary || "n/a"],
    ].concat(c.kevRequiredAction ? [["Note", c.kevRequiredAction]] : []), [0.3, 0.7]);
    doc.heading("References");
    (c.references || []).forEach((r) => doc.bullet(`${r.label}: ${r.url}`));
    doc.heading("Analysed hosts associated with this CVE");
    if (!(c.affectedHosts || []).length) doc.bullet("None among your stored exposure results.");
    (c.affectedHosts || []).forEach((h) => doc.bullet(`${h.ip} (analysed ${dt(h.analysedAt)}, severity ${h.severity})`));
  }

  function layoutReport(model) {
    const doc = new Doc();
    doc.rect(0, PAGE.h - 40, PAGE.w, 40, [0.04, 0.09, 0.14]);
    doc.text(PAGE.margin, PAGE.h - 26, "CYBER SUITE", 14, true, [0.3, 0.89, 0.77]);
    const tag = model.kind === "cve" ? "CVE report" : "Investigation report";
    doc.text(PAGE.w - PAGE.margin - textWidth(tag, 10, false), PAGE.h - 25, tag, 10, false, [0.8, 0.85, 0.9]);
    doc.y = PAGE.h - 70;
    const isCve = model.kind === "cve";
    doc.paragraph(isCve ? model.ip : `Address ${model.ip}`, { size: 18, bold: true, after: 4 });
    doc.paragraph(`Report ${model.reportId}  |  generated ${dt(model.generatedAt)}  |  ${model.tool}`, { size: 8.5, color: COLORS.muted });
    doc.severityLine("Overall:", model.overall.severity, `confidence ${model.overall.confidence}`);
    if (isCve) addCve(doc, model);
    if (model.reputation) addInvestigation(doc, "Reputation analysis", model.reputation, false);
    if (model.exposure) addInvestigation(doc, "Exposure analysis (passive)", model.exposure, true);
    if ((model.errors || []).length) {
      doc.heading("Provider errors");
      model.errors.forEach((e) => doc.bullet(e, { color: COLORS.high }));
    }
    doc.heading("Next steps");
    (model.nextSteps || []).forEach((n) => doc.bullet(n));
    doc.y -= 8;
    doc.paragraph(model.disclaimer || "", { size: 8, color: COLORS.muted });
    return doc.pages;
  }

  function buildReportPdf(model) {
    const pages = layoutReport(model);
    const total = pages.length;
    pages.forEach((ops, i) => {
      const label = ascii(`Page ${i + 1} of ${total}`);
      ops.push(`BT /F1 8 Tf ${rgb(COLORS.muted)} rg ${num(PAGE.w - PAGE.margin - textWidth(label, 8, false))} 28 Td (${esc(label)}) Tj ET`);
      ops.push(`BT /F1 8 Tf ${rgb(COLORS.muted)} rg ${num(PAGE.margin)} 28 Td (${esc(ascii(model.reportId + "  |  " + model.ip))}) Tj ET`);
    });

    const objects = [];            // index 0 -> object 1
    const add = (body) => { objects.push(body); return objects.length; };
    const catalogId = add("");     // placeholders filled below
    const pagesId = add("");
    const f1 = add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>");
    const f2 = add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>");
    const infoId = add(`<< /Title (${esc(ascii("Cyber Suite report " + model.reportId))}) /Producer (Cyber Suite) /Creator (Cyber Suite) >>`);
    const pageIds = [];
    pages.forEach((ops) => {
      const stream = ops.join("\n");
      const contentId = add(`<< /Length ${stream.length} >>\nstream\n${stream}\nendstream`);
      const pageId = add(`<< /Type /Page /Parent ${pagesId} 0 R /MediaBox [0 0 ${num(PAGE.w)} ${num(PAGE.h)}] /Resources << /Font << /F1 ${f1} 0 R /F2 ${f2} 0 R >> >> /Contents ${contentId} 0 R >>`);
      pageIds.push(pageId);
    });
    objects[catalogId - 1] = `<< /Type /Catalog /Pages ${pagesId} 0 R >>`;
    objects[pagesId - 1] = `<< /Type /Pages /Kids [${pageIds.map((id) => id + " 0 R").join(" ")}] /Count ${pageIds.length} >>`;

    let out = "%PDF-1.4\n";
    const offsets = [];
    objects.forEach((body, i) => { offsets.push(out.length); out += `${i + 1} 0 obj\n${body}\nendobj\n`; });
    const xref = out.length;
    out += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
    offsets.forEach((o) => { out += String(o).padStart(10, "0") + " 00000 n \n"; });
    out += `trailer\n<< /Size ${objects.length + 1} /Root ${catalogId} 0 R /Info ${infoId} 0 R >>\nstartxref\n${xref}\n%%EOF\n`;

    const bytes = new Uint8Array(out.length);
    for (let i = 0; i < out.length; i++) bytes[i] = out.charCodeAt(i) & 0xff;
    return bytes;
  }

  const api = { buildReportPdf, layoutReport, wrap, textWidth, ascii };
  root.CSPdf = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof window !== "undefined" ? window : globalThis);
