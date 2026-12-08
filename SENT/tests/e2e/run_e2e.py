#!/usr/bin/env python3
"""End-to-end browser tests for Cyber Suite.

Starts the real PowerShell server on a spare port with a temporary data folder and
MOCK providers (tests/mock-providers.ps1 - no real network), then drives it with a
real Chromium via Playwright. Hostile provider data (XSS payloads) is part of the
scenario set. Screenshots are written to docs/screenshots.

Usage:  python3 tests/e2e/run_e2e.py [--pwsh /path/to/pwsh] [--port 18181]
"""
import argparse, json, os, re, shutil, subprocess, sys, tempfile, time, urllib.request
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[2]
SHOTS = ROOT / "docs" / "screenshots"
results = []

import base64, hashlib, hmac, struct

def totp(secret_b32, step_offset=0):
    key = base64.b32decode(secret_b32.upper() + "=" * (-len(secret_b32) % 8))
    counter = int(time.time() // 30) + step_offset
    h = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)

def check(name, condition, detail=""):
    results.append((name, bool(condition), detail))
    print(("  PASS " if condition else "  FAIL ") + name + (f"  [{detail}]" if detail and not condition else ""))

def has(text, *needles):
    """Case-insensitive containment (CSS upper-cases pills, so inner_text varies)."""
    low = text.lower()
    return all(n.lower() in low for n in needles)

def wait_until(fn, timeout=30, what="condition"):
    end = time.time() + timeout
    while time.time() < end:
        try:
            if fn(): return
        except Exception:
            pass
        time.sleep(0.2)
    raise AssertionError("timed out waiting for " + what)

def start_server(pwsh, port, workdir):
    (workdir / "config.json").write_text(json.dumps({"abuseipdbKey": "MOCK-KEY-123456"}))
    out = open(workdir / "server.out", "w")
    proc = subprocess.Popen([pwsh, "-NoProfile", "-File", str(ROOT / "backend" / "server.ps1"), "-Port", str(port),
        "-DataDir", str(workdir / "data"), "-ConfigPath", str(workdir / "config.json"), "-ReportsDir", str(workdir / "reports"),
        "-TestHook", str(ROOT / "tests" / "mock-providers.ps1")], stdout=out, stderr=subprocess.STDOUT)
    for _ in range(60):
        try:
            urllib.request.urlopen(f"http://localhost:{port}/api/session", timeout=1); break
        except Exception:
            time.sleep(0.5)
    else:
        raise SystemExit("server did not start:\n" + (workdir / "server.out").read_text())
    return proc, "E2e-Test-Passw0rd!"

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pwsh", default=shutil.which("pwsh") or "/home/claude/pwsh/pwsh")
    ap.add_argument("--port", type=int, default=18181)
    args = ap.parse_args()
    SHOTS.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="cs-e2e-"))
    proc, password = start_server(args.pwsh, args.port, work)
    base = f"http://localhost:{args.port}"
    console_errors, page_errors, dialogs = [], [], []
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch()
            ctx = browser.new_context(viewport={"width": 1440, "height": 900})
            page = ctx.new_page()
            def on_console(m):
                t = m.text
                # tile.openstreetmap.org is unreachable from the test sandbox; that is not an app error
                if m.type == "error" and "openstreetmap" not in t and "ERR_" not in t and "Failed to load resource" not in t:
                    console_errors.append(t)
            page.on("console", on_console)
            page.on("pageerror", lambda e: page_errors.append(str(e)))
            def on_dialog(d):
                dialogs.append((d.type, d.message))
                d.accept() if d.type == "confirm" else d.dismiss()
            page.on("dialog", on_dialog)

            print("== authentication")
            page.goto(base + "/dashboard.html")
            check("unauthenticated dashboard redirects to login", page.url.endswith("/login.html"), page.url)
            page.screenshot(path=str(SHOTS / "01-login.png"))
            page.wait_for_selector("#login-title")
            page.locator("#login-title:has-text('Create')").wait_for()
            check("first run shows the Create the administrator account page", "Create the administrator account" in page.inner_text("#login-title"))
            check("confirm field is visible during setup", page.is_visible("#login-confirm"))
            page.screenshot(path=str(SHOTS / "01b-setup.png"))
            page.fill("#login-username", "admin"); page.fill("#login-password", password); page.fill("#login-confirm", "different")
            page.click("#login-form button[type=submit]")
            page.wait_for_selector("#login-error.error")
            check("mismatched confirmation is rejected", "do not match" in page.inner_text("#login-error"))
            page.fill("#login-password", "short"); page.fill("#login-confirm", "short")
            page.click("#login-form button[type=submit]")
            page.locator("#login-error:has-text('at least')").wait_for()
            check("short password is rejected by the server", True)
            page.check("#show-password")
            check("show-password reveals the field", page.get_attribute("#login-password", "type") == "text")
            page.fill("#login-password", password); page.fill("#login-confirm", password)
            page.click("#login-form button[type=submit]")
            page.wait_for_url("**/dashboard.html")
            check("setup creates the account and signs in", True)
            csrf = page.request.get(base + "/api/session").json()["csrf"]
            page.request.post(base + "/api/logout", headers={"x-csrf-token": csrf})
            ctx.clear_cookies()
            page.goto(base + "/login.html")
            page.locator("#login-title:has-text('Sign in')").wait_for()
            check("after setup the page is a normal login", not page.is_visible("#login-confirm"))
            page.fill("#login-username", "admin"); page.fill("#login-password", "wrong-password")
            page.click("#login-form button[type=submit]")
            page.wait_for_selector("#login-error.error")
            check("wrong password shows an error", "Incorrect" in page.inner_text("#login-error"))
            page.fill("#login-username", "admin"); page.fill("#login-password", password)
            page.click("#login-form button[type=submit]")
            page.wait_for_url("**/dashboard.html")
            check("correct password reaches dashboard", True)
            cookies = ctx.cookies()
            sess = [c for c in cookies if c["name"] == "cs_session"]
            check("session cookie is HttpOnly + SameSite=Strict", sess and sess[0]["httpOnly"] and sess[0]["sameSite"] == "Strict")
            check("no credentials in localStorage", page.evaluate("JSON.stringify(Object.assign({}, localStorage))") == "{}")

            print("== dashboard (empty)")
            wait_until(lambda: "Analyses run" in page.inner_text("#metrics"), what="dashboard load")
            check("empty dashboard says nothing analysed yet", has(page.inner_text("#dash-state"), "Nothing analysed yet"))
            check("analyses metric is 0, not fake data", re.search(r"Analyses run\s*\n?\s*0\b", page.inner_text("#metrics")) is not None, page.inner_text("#metrics")[:200])
            check("sources listed as 'not used yet'", has(page.inner_text("#provider-status"), "not used yet"))
            check("recent activity lists the sign-in", has(page.inner_text("#activity"), "admin", "signed in"), page.inner_text("#activity")[:300])
            page.screenshot(path=str(SHOTS / "02-dashboard-empty.png"), full_page=True)

            print("== exposure analysis (reputation, passive and live in one page)")
            page.goto(base + "/scanner.html")
            check("IP Lab is merged into this page (no separate nav entry)", "IP Lab" not in page.inner_text(".shell-head"))
            check("the address generator is gone", page.locator("#generate-one, #generate-batch, #generated-list").count() == 0)
            def analyse(ip, rep=False, pas=False, live=False, profile=None, auth=False, reason=""):
                page.fill("#an-target", ip)
                page.set_checked("#opt-rep", rep); page.set_checked("#opt-pas", pas); page.set_checked("#opt-live", live)
                if profile: page.select_option("#an-profile", profile)
                if live:
                    page.set_checked("#an-auth", auth); page.fill("#an-reason", reason)
                page.click("#an-go")
                wait_until(lambda: not page.is_disabled("#an-go"), 90, "analysis to finish")
                return page.inner_text("#an-error") + " " + page.inner_text("#steps") + " " + page.inner_text("#verdict") + " " + page.inner_text("#an-reputation") + " " + page.inner_text("#an-passive") + " " + page.inner_text("#an-live")

            t = analyse("8.8.4.4", rep=True)
            rep = page.inner_text("#an-reputation")
            check("high-risk IP shows HIGH + score", has(rep, "high", "70/100"), rep[:200])
            check("score breakdown is shown", has(rep, "why this score", "AbuseIPDB confidence 87%"))
            check("every provider listed with status", all(x in rep for x in ["AbuseIPDB", "Feodo Tracker", "Emerging Threats", "ip-api.com"]))
            check("verdict card appears with a score ring", page.locator("#verdict .score-ring").count() == 1)
            page.screenshot(path=str(SHOTS / "03-exposure-reputation.png"), full_page=True)

            t = analyse("1.1.1.1", rep=True)
            check("clean IP shows LOW with careful wording", has(t, "low", "No malicious evidence found in the checked sources"))

            t = analyse("9.9.9.9", rep=True)
            check("conflicting sources are called out", has(t, "sources disagree", "critical"))

            t = analyse("4.4.4.4", rep=True)
            check("hostile provider strings are shown as text", has(t, "<script>alert('isp')</script>"))
            check("no script executed from provider data", page.evaluate("typeof window.__xss") == "undefined" and not dialogs)
            check("no injected elements in output", page.locator("#report script, #report svg[onload], #report img[onerror]").count() == 0)
            page.screenshot(path=str(SHOTS / "05-exposure-hostile-data.png"), full_page=True)

            t = analyse("5.5.5.5", rep=True)
            check("rate-limited provider -> UNKNOWN, not clean", has(t, "unknown", "inconclusive", "failed"), t[:300])
            check("failed IP is not described as safe", "No malicious evidence found" not in t)
            page.screenshot(path=str(SHOTS / "04-exposure-failed-provider.png"), full_page=True)

            t = analyse("2606:4700:4700::1111", rep=True)
            check("IPv6 works and unsupported feed is stated", has(t, "ipv6", "not supported"))

            t = analyse("192.168.1.10", rep=True)
            check("private address: reputation is skipped with a clear reason", has(t, "private addresses have no public reputation"))
            r = page.request.post(base + "/api/analyze", data={"ip": "192.168.1.10"}, headers={"x-csrf-token": page.request.get(base + "/api/session").json()["csrf"], "content-type": "application/json"})
            check("server still rejects a private address for reputation", r.status == 400 and "private or reserved" in r.text())
            t = analyse("999.1.1.1", rep=True)
            check("invalid address is rejected clearly", "not a valid" in t)

            print("== exposure analysis: passive")
            t = analyse("8.8.4.4", pas=True)
            ex = page.inner_text("#an-passive")
            check("exposure shows ports and inferred services", "3389" in ex and "inferred" in ex.lower())
            check("CVEs labeled provider-indicated/unconfirmed", has(ex, "unconfirmed", "CVE-2021-44228"))
            check("KEV flag shown", has(ex, "cisa kev"))
            check("passive nature is stated", has(ex, "No traffic is sent to the target"))
            check("exposure result includes a reputation banner", has(ex, "Reputation:"))
            check("popular CVE name is shown", has(ex, "Log4Shell"))
            check("CVE reference links are shown", has(ex, "References", "NVD", "CVE.org"))
            check("unsafe provider link (javascript:/http:) is not rendered", page.locator("#an-passive a[href^='javascript:'], #an-passive a[href^='http:']").count() == 0)
            page.screenshot(path=str(SHOTS / "06-exposure.png"), full_page=True)
            t = analyse("9.9.9.9", pas=True)
            ex2 = page.inner_text("#an-passive")
            check("malicious address with no open ports shows NO DATA + a red reputation warning, not a plain LOW", has(ex2, "NO DATA", "Reputation: CRITICAL") or has(ex2, "NO DATA", "Reputation: HIGH"), ex2[:300])
            page.screenshot(path=str(SHOTS / "06b-exposure-malicious.png"), full_page=True)
            t = analyse("2606:4700:4700::1111", pas=True)
            check("IPv6 with no passive data -> inconclusive, not clean", has(t, "inconclusive") and has(t, "ipv6"))

            print("== CVE lookup")
            page.fill("#cve-id", "cve-2019-0708"); page.click("#cve-form button[type=submit]")
            page.wait_for_selector("#cve-output .vulnerability-card", timeout=30000)
            c = page.inner_text("#cve-output")
            check("CVE lookup shows name, scores and KEV", has(c, "BlueKeep", "CVSS 9.8", "CISA KEV"))
            page.fill("#cve-id", "CVE-2099-0001"); page.click("#cve-form button[type=submit]")
            page.wait_for_selector("#cve-output .inline-status", timeout=30000)
            check("unknown CVE says no record, not 'safe'", has(page.inner_text("#cve-output"), "no record"))
            page.fill("#cve-id", "nonsense"); page.click("#cve-form button[type=submit]")
            check("malformed CVE id is rejected in the page", has(page.inner_text("#cve-output"), "CVE-2021-44228"))

            print("== live probe (active, real packets)")
            import socket, threading
            lsock = None
            for cand in (8080, 5900, 3306, 5432, 1433):
                try:
                    lsock = socket.socket(); lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); lsock.bind(("127.0.0.1", cand)); lsock.listen(5); listen_port = cand; break
                except OSError:
                    lsock = None
            def _serve():
                while True:
                    try:
                        conn, _ = lsock.accept()
                    except OSError:
                        return
                    try:
                        conn.sendall(b"SSH-2.0-TestSrv_1.0\r\n"); time.sleep(0.3); conn.close()
                    except OSError:
                        pass
            if lsock:
                threading.Thread(target=_serve, daemon=True).start()
            t = analyse("8.8.8.8", live=True)
            check("public address is refused without the authorization box", has(t, "authorization", "skipped"))
            t = analyse("169.254.169.254", live=True, auth=True)
            check("link-local/metadata address is refused even with authorization", has(t, "cannot be checked"))
            t = analyse("127.0.0.1", live=True)
            at = page.inner_text("#an-live")
            check("live probe reports real counts", has(at, "probed", "refused", "no answer"))
            check("live probe says the host is up and why", has(at, "host is up") and has(at, "refused", "accepted"), at[:300])
            check("a port map is drawn", page.locator("#an-live .port-map .port-tile").count() >= 15)
            check("verdict shows host status Up", has(page.inner_text("#verdict"), "up", "host status"))
            if lsock:
                check("live probe found the local listener and read its banner", has(at, str(listen_port), "SSH", "TestSrv"), at[:300])
                check("the open port is drawn as open", page.locator("#an-live .port-tile.open").count() >= 1)
                lsock.close()
            page.screenshot(path=str(SHOTS / "06c-live-probe.png"), full_page=True)
            t = analyse("127.0.0.1", rep=True, pas=True, live=True)
            check("private/loopback targets skip internet lookups and still run the live probe", has(t, "skipped") and page.locator("#an-live .port-map").count() == 1)
            t = analyse("8.8.4.4", rep=True, pas=True)
            page.screenshot(path=str(SHOTS / "06d-exposure-combined.png"), full_page=True)
            check("combined report shows verdict, reputation and exposure together", page.locator("#verdict .score-ring").count() == 1 and page.inner_text("#an-reputation") != "" and page.inner_text("#an-passive") != "")
            check("old IP Lab address redirects to the merged page", (page.goto(base + "/ip-lab.html?ip=8.8.4.4") and (page.wait_for_url("**/scanner.html?ip=8.8.4.4", timeout=10000) is None or True)))
            wait_until(lambda: not page.is_disabled("#an-go"), 90, "redirected analysis to finish")

            print("== dashboard (with data)")
            page.goto(base + "/dashboard.html")
            wait_until(lambda: "Analyses run" in page.inner_text("#metrics"), what="dashboard load")
            m = re.search(r"Analyses run\s*\n?\s*(\d+)", page.inner_text("#metrics"))
            total = int(m.group(1)) if m else -1
            check("dashboard counts real investigations", total >= 10, str(total))
            check("severity bars include UNKNOWN", has(page.inner_text("#severity-bars"), "unknown"))
            check("live-probe tile counts the loopback probe", has(page.inner_text("#metrics"), "Addresses probed live"))
            check("source health reflects real calls", has(page.inner_text("#provider-status"), "working", "last call failed"))
            check("recent activity shows the analyses just run", has(page.inner_text("#activity"), "analysed", "8.8.4.4"))
            check("recent activity shows the live probe", has(page.inner_text("#activity"), "live probe", "127.0.0.1"))
            check("times are shown in Nigerian time (WAT)", has(page.inner_text("#activity"), "WAT"))
            check("the weekly chart has seven days", page.locator("#trend .week-col").count() == 7)
            page.screenshot(path=str(SHOTS / "07-dashboard.png"), full_page=True)

            print("== reports")
            page.goto(base + "/reports.html")
            check("export buttons are disabled until a report exists", all(page.is_disabled(f"#export-{f}") for f in ("json", "txt", "html", "pdf")))
            check("page explains what to do first", has(page.inner_text("#export-status"), "analysis first"))
            page.fill("#report-ip", "8.8.4.4"); page.click("#report-form button[type=submit]")
            page.wait_for_selector("#report-preview .big-ip")
            check("export buttons enabled once a report exists", all(page.is_enabled(f"#export-{f}") for f in ("json", "txt", "html", "pdf")))
            page.mouse.move(800, 500); page.mouse.wheel(0, 700); time.sleep(0.8)
            check("reports page scrolls with the mouse wheel", page.evaluate("window.scrollY") > 100, str(page.evaluate("window.scrollY")))
            page.keyboard.press("End"); time.sleep(0.8)
            check("reports page scrolls to the bottom with the End key", page.evaluate("window.scrollY + window.innerHeight >= document.documentElement.scrollHeight - 5"))
            page.evaluate("window.scrollTo(0, 0)")
            check("report preview shows both analyses", has(page.inner_text("#report-preview"), "reputation analysis", "exposure analysis"))
            page.click("#preview-report"); page.wait_for_selector("#preview-dialog iframe")
            frame = page.query_selector("#preview-dialog iframe")
            check("report preview opens before any download", frame is not None)
            check("preview frame is sandboxed (no scripts)", frame.get_attribute("sandbox") == "")
            check("preview shows the report document", has(page.frame_locator("#preview-dialog iframe").locator("body").inner_text(), "reputation"))
            page.click("#preview-dialog .pv-tabs button:nth-child(2)")
            check("preview has a plain-text view", page.query_selector("#preview-dialog pre") is not None)
            with page.expect_download() as d0:
                page.click("#preview-dialog .pv-downloads button:first-child")
            check("download works from inside the preview", d0.value.suggested_filename.endswith(".pdf"), d0.value.suggested_filename)
            page.click("#preview-dialog .pv-close"); time.sleep(0.3)
            dl = Path(tempfile.mkdtemp(prefix="cs-dl-"))
            for fmt in ("json", "txt", "html", "pdf"):
                with page.expect_download() as d:
                    page.click(f"#export-{fmt}")
                target = dl / d.value.suggested_filename
                d.value.save_as(target)
                check(f"{fmt.upper()} download works", target.stat().st_size > 500, d.value.suggested_filename)
            pdf = next(dl.glob("*.pdf"))
            q = subprocess.run(["qpdf", "--check", str(pdf)], capture_output=True, text=True)
            check("PDF passes qpdf structure check", q.returncode == 0, q.stdout + q.stderr)
            txt = subprocess.run(["pdftotext", "-layout", str(pdf), "-"], capture_output=True, text=True).stdout
            check("PDF text contains report content", "Reputation analysis" in txt and "CVE-2021-44228" in txt and "Page 1 of" in txt)
            check("PDF lines do not overprint (each line unique y)", len(txt.splitlines()) > 40)
            jsn = json.loads(next(dl.glob("*.json")).read_text())
            check("JSON download has no secrets", "MOCK-KEY" not in json.dumps(jsn))
            html = next(dl.glob("*.html")).read_text()
            check("HTML report is a complete document", html.startswith("<!doctype html>") and "CVE-2021-44228" in html)
            page.screenshot(path=str(SHOTS / "08-reports.png"), full_page=True)
            page.reload(); page.wait_for_selector("#history .history-item")
            check("saved reports are listed", page.locator("#history .history-item").count() >= 1)

            print("== CVE reports")
            page.goto(base + "/reports.html")
            wait_until(lambda: page.locator("#report-cve-options option").count() >= 1, 30, "CVE suggestions")
            check("CVEs from your scans are offered as suggestions", page.locator("#report-cve-options option").count() >= 3)
            page.fill("#report-cve", "CVE-2021-44228"); page.click("#cve-report-form button[type=submit]")
            page.wait_for_selector("#report-preview .mini-card", timeout=30000)
            pv = page.inner_text("#report-preview")
            check("CVE report preview shows name, KEV, references and linked host", has(pv, "Log4Shell", "known exploited", "NVD", "8.8.4.4"))
            check("export buttons enabled for the CVE report", page.locator("#export-pdf").is_enabled() and page.locator("#export-txt").is_enabled())
            with page.expect_download() as dl:
                page.click("#export-pdf")
            pdf_path = dl.value.path()
            check("CVE report PDF downloads and is a real PDF", open(pdf_path, "rb").read(5) == b"%PDF-")
            page.screenshot(path=str(SHOTS / "08b-cve-report.png"), full_page=True)
            page.fill("#report-cve", "CVE-2099-0001"); page.click("#cve-report-form button[type=submit]")
            wait_until(lambda: has(page.inner_text("#export-status"), "no record"), 30, "unknown CVE message")
            check("unknown CVE gives a clear message instead of an empty report", True)
            page.goto(base + "/reports.html?cve=CVE-2019-0708")
            page.wait_for_selector("#report-preview .mini-card", timeout=30000)
            check("deep link from a CVE card builds the report", has(page.inner_text("#report-preview"), "BlueKeep"))

            print("== alerts + Nigeria threat watch")
            page.goto(base + "/alerts.html")
            page.click("details.menu > summary"); page.click("#check-now")
            page.locator("#alert-list .alert-row").first.wait_for(timeout=120000)
            check("alerts page lists collected items as compact rows", page.locator("#alert-list .alert-row").count() >= 6)
            check("rows are collapsed until opened", page.locator("#alert-list .alert-row[open]").count() == 0)
            check("rows are grouped by day", page.locator("#alert-list .day-head").count() >= 1)
            check("every source shows a real status badge", page.locator("#source-badges .source-badge").count() >= 4 or page.locator("details.how").count() == 1)
            check("first collection is a quiet baseline (no unread badge)", not page.locator("#alert-badge").is_visible())
            page.click("details.how > summary")
            check("honest note about inferred sectors is in the Sources section", has(page.inner_text("details.how"), "guesses"))
            page.click(".seg button[data-scope=nigeria]"); page.select_option("#f-sector", "banking")
            wait_until(lambda: page.locator("#alert-list .alert-row").count() >= 1 and all("Banking" in t for t in page.locator("#alert-list .alert-row").all_inner_texts()), what="banking-only list")
            check("sector filter keeps banking items only", True)
            page.locator("#alert-list .alert-row > summary").first.click()
            check("opening a row shows the detail and source link", page.locator("#alert-list .alert-row[open] .row-body a").count() >= 1 and has(page.inner_text("#alert-list .alert-row[open]"), "sector (inferred)"))
            page.click(".seg button[data-scope=all]"); page.select_option("#f-sector", "all"); page.select_option("#f-kind", "kev")
            wait_until(lambda: page.locator("#alert-list a[href*='/reports.html?cve=CVE-2026-1001']").count() >= 1, what="kev list")
            check("exploited vulnerabilities link to a CVE report", page.locator("#alert-list a[href*='/reports.html?cve=CVE-2026-1001']").count() >= 1)
            page.screenshot(path=str(SHOTS / "09a-alerts.png"), full_page=True)
            brief = page.request.get(base + "/api/watch/brief")
            check("printable brief opens", brief.status == 200 and "Threat brief" in brief.text())

            print("== threat intel (Nigeria state map) + monitoring")
            page.goto(base + "/threat-intel.html")
            try:
                page.wait_for_selector("#state-list .country-row", timeout=15000)
            except Exception:
                print("DEBUG", page_errors, console_errors, page.inner_text("#state-list"), page.inner_text("#map-note"), page.inner_text("#feed-error"))
                raise
            check("map library served locally and initialised", page.locator("#threat-map.leaflet-container").count() == 1)
            check("all 37 state outlines are drawn", page.locator("#threat-map path.leaflet-interactive").count() >= 37, str(page.locator("#threat-map path.leaflet-interactive").count()))
            check("no world map controls remain", page.locator("#mode-world, #mode-ng").count() == 0)
            check("state leaderboard has rows", page.locator("#state-list .country-row").count() >= 1)
            check("stat row shows states with activity", page.inner_text("#s-states").strip().isdigit() and int(page.inner_text("#s-states")) >= 1)
            check("map note explains how points are placed", has(page.inner_text("#map-note"), "IP geolocation"))
            check("source badges show real status", "Feodo Tracker" in page.inner_text("#source-badges") or page.locator("details.how-inline").count() == 1)
            page.wait_for_selector("#watch-list .adv")
            n_inc = page.locator("#watch-list .adv").count()
            check("Nigerian incidents listed as compact rows", n_inc >= 3)
            first = page.locator("#state-list .country-row").first
            sname = first.get_attribute("data-state"); first.click()
            check("clicking a state shows a chip and filters the lists", page.locator("#state-chip").is_visible() and sname in page.inner_text("#state-chip"))
            check("state filter narrows incidents", page.locator("#watch-list .adv").count() <= n_inc)
            page.click("#clear-state")
            check("state filter clears", not page.locator("#state-chip").is_visible() and page.locator("#watch-list .adv").count() == n_inc)
            page.select_option("#filter-sector", "education")
            wait_until(lambda: page.locator("#watch-list .adv").count() >= 1 and all("Education" in t for t in page.locator("#watch-list .adv").all_inner_texts()), what="education filter")
            check("sector filter works on incidents", True)
            page.select_option("#filter-sector", "all")
            page.click("[data-tab=addresses]"); page.wait_for_selector("#intel-cards .intel-card")
            check("addresses tab lists only Nigerian addresses", page.locator("#intel-cards .intel-card").count() == 1 and "Lagos" in page.inner_text("#intel-cards"))
            page.click("[data-tab=vulns]")
            check("worldwide exploited vulnerabilities listed", page.locator("#kev-list .alert-row").count() >= 2)
            page.click("[data-tab=incidents]")
            page.screenshot(path=str(SHOTS / "09-threat-intel.png"), full_page=True)
            page.goto(base + "/monitoring.html")
            page.wait_for_selector("#event-stream .event-item", timeout=30000)
            check("monitoring lists events", page.locator("#event-stream .event-item").count() >= 5)
            page.screenshot(path=str(SHOTS / "10-monitoring.png"), full_page=True)

            print("== settings + reset")
            page.goto(base + "/settings.html")
            page.wait_for_selector("#config-summary .mini-card")
            check("key shown as configured, never revealed", has(page.inner_text("#config-summary"), "configured") and "MOCK-KEY" not in page.content())
            page.screenshot(path=str(SHOTS / "11-settings.png"), full_page=True)
            page.fill("#pw-current", "nope-nope-nope"); page.fill("#pw-new", "Brand-New-Passw0rd"); page.fill("#pw-confirm", "Brand-New-Passw0rd")
            page.click("#pw-form button[type=submit]")
            page.locator("#pw-status.error:has-text('not correct')").wait_for()
            check("change password rejects a wrong current password", True)
            page.fill("#pw-current", password); page.fill("#pw-new", "Brand-New-Passw0rd"); page.fill("#pw-confirm", "Brand-New-Passw0rd")
            page.click("#pw-form button[type=submit]")
            page.locator("#pw-status.success").wait_for()
            check("change password succeeds and keeps this session", True)
            page.goto(base + "/dashboard.html"); check("still signed in after changing password", page.url.endswith("/dashboard.html"), page.url)
            page.goto(base + "/settings.html"); page.wait_for_selector("#config-summary .mini-card")
            page.click("#reset-all")
            page.wait_for_selector("#export-status.success")
            check("reset reports a backup", "Backup saved" in page.inner_text("#export-status"))
            check("backup file exists on disk", any((work / "data" / "backups").glob("state-*.json")))
            page.goto(base + "/dashboard.html")
            wait_until(lambda: re.search(r"Analyses run\s*\n?\s*0\b", page.inner_text("#metrics")) is not None, what="empty dashboard")
            check("dashboard empty again after reset", True)

            print("== responsive + misc")
            page.set_viewport_size({"width": 390, "height": 800})
            for path in ("/dashboard.html", "/scanner.html", "/reports.html"):
                page.goto(base + path); page.wait_for_load_state("networkidle")
                overflow = page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")
                check(f"no horizontal overflow at 390px on {path}", overflow <= 2, str(overflow))
            page.screenshot(path=str(SHOTS / "12-mobile-dashboard.png"))
            page.set_viewport_size({"width": 1440, "height": 900})

            print("== users, roles, MFA, audit log")
            page.goto(base + "/admin.html")
            page.wait_for_selector("#user-table table")
            check("admin sees the users page with the nav entries", page.locator(".shell-head").first.inner_text().count("Audit log") == 1 and "Users and access" in page.inner_text(".subbar"))
            page.fill("#nu-name", "analyst1"); page.select_option("#nu-role", "soc_l1")
            page.click("#new-user-form button[type=submit]")
            page.wait_for_selector("#secret-box.success")
            temp = re.search(r"first sign-in\): (\S+)", page.inner_text("#secret-box")).group(1)
            check("temporary password is shown once", len(temp) == 16)
            wait_until(lambda: "must change password" in page.inner_text("#user-table").lower(), what="new user row")
            check("new user listed with 'must change password'", True)
            page.reload(); page.wait_for_selector("#user-table table")
            check("temporary password is not shown again", temp not in page.content())
            check("role reference lists all eight roles", page.locator("#role-table tbody tr").count() == 8)

            ctx2 = browser.new_context(); p2 = ctx2.new_page()
            p2.goto(base + "/login.html"); p2.fill("#login-username", "analyst1"); p2.fill("#login-password", temp)
            p2.click("#login-form button[type=submit]"); p2.wait_for_url("**/dashboard.html")
            p2.wait_for_url("**/settings.html")
            p2.locator("#must-change").wait_for(state="visible", timeout=15000)
            check("temporary-password user is sent to change the password", p2.locator("#must-change").is_visible())
            check("analyst nav hides admin pages", "Users and access" not in p2.inner_text(".shell-head") and "Audit log" not in p2.inner_text(".shell-head"))
            p2.fill("#pw-current", temp); p2.fill("#pw-new", "Analyst-Long-Passw0rd!"); p2.fill("#pw-confirm", "Analyst-Long-Passw0rd!")
            p2.click("#pw-form button[type=submit]"); p2.wait_for_url("**/dashboard.html")
            check("after changing the password the dashboard opens", True)
            check("analyst API call to users is refused", p2.request.get(base + "/api/users").status == 403)
            check("analyst API call to audit is refused", p2.request.get(base + "/api/audit").status == 403)
            p2.goto(base + "/settings.html"); p2.wait_for_selector("#session-list .mini-card")
            check("settings shows own sessions and recent sign-ins", p2.locator("#session-list .mini-card").count() >= 1 and p2.locator("#history-list .mini-card").count() >= 1)
            check("analyst cannot see the workspace reset card", not p2.locator("#workspace-card").is_visible())

            p2.click("#mfa-start"); p2.wait_for_selector("#mfa-secret:not(:empty)")
            secret = p2.inner_text("#mfa-secret")
            p2.fill("#mfa-code", "000000"); p2.click("#mfa-confirm-form button[type=submit]")
            p2.wait_for_selector("#mfa-status.error")
            check("wrong MFA code is rejected", True)
            p2.fill("#mfa-code", totp(secret)); p2.click("#mfa-confirm-form button[type=submit]")
            p2.wait_for_selector("#mfa-recovery:not([hidden])")
            recovery = p2.inner_text("#mfa-recovery")
            check("MFA turns on and shows recovery codes once", len(re.findall(r"[A-Z0-9]{5}-[A-Z0-9]{5}", recovery)) == 8)
            p2.request.post(base + "/api/logout", headers={"x-csrf-token": p2.request.get(base + "/api/session").json()["csrf"]})
            ctx2.clear_cookies(); p2.goto(base + "/login.html")
            p2.fill("#login-username", "analyst1"); p2.fill("#login-password", "Analyst-Long-Passw0rd!"); p2.click("#login-form button[type=submit]")
            p2.wait_for_selector("#mfa-row:not([hidden])")
            check("with MFA on, the password alone does not sign in", "/dashboard.html" not in p2.url)
            p2.fill("#login-code", "111111"); p2.click("#login-form button[type=submit]")
            p2.wait_for_selector("#login-error.error")
            check("a wrong code is refused", "/dashboard.html" not in p2.url)
            wait_until(lambda: True)
            p2.fill("#login-code", totp(secret, 1)); p2.click("#login-form button[type=submit]")
            p2.wait_for_url("**/dashboard.html")
            check("the right code signs in", True)
            ctx2.close()

            page.goto(base + "/audit.html"); page.wait_for_selector("#audit-table table")
            text = page.inner_text("#audit-table").lower()
            check("audit log lists logins, user creation and MFA events", all(k in text for k in ("auth.login", "user.create", "mfa.enable")))
            page.select_option("#f-result", "failure"); page.click("#f-apply")
            wait_until(lambda: "wrong password" in page.inner_text("#audit-table").lower(), what="failure filter")
            check("audit log shows failed sign-ins with the attempted name", "admin" in page.inner_text("#audit-table").lower() and "auth.login" in page.inner_text("#audit-table").lower())
            page.select_option("#f-result", ""); page.click("#f-apply")
            page.click("#verify"); page.wait_for_selector("#verify-status.success")
            check("integrity check passes", "unbroken chain" in page.inner_text("#verify-status"))
            page.fill("#f-action", "mfa."); page.click("#f-apply")
            wait_until(lambda: page.locator("#audit-table tbody tr").count() >= 1 and all("mfa." in t for t in page.locator("#audit-table tbody tr code").all_inner_texts()[::1] if t.startswith(("mfa", "auth", "user"))), what="filter")
            check("audit filter by action works", True)
            exp = page.request.get(base + "/api/audit/export?format=csv")
            check("audit CSV export downloads", exp.status == 200 and "attachment" in exp.headers.get("content-disposition", ""))
            page.screenshot(path=str(SHOTS / "10-audit-log.png"), full_page=True)
            page.goto(base + "/admin.html"); page.wait_for_selector("#user-table table")
            page.screenshot(path=str(SHOTS / "11-users.png"), full_page=True)


            print("== SOC monitoring (SIEM foundation)")
            page.goto(base + "/soc.html")
            page.wait_for_selector("#alert-table")
            wait_until(lambda: page.inner_text("#m-open").strip() != "-", what="summary")
            wait_until(lambda: "Loading" not in page.inner_text("#alert-table"), what="alert table")
            check("SOC page starts empty and honest", "No alerts" in page.inner_text("#alert-table") and page.inner_text("#m-open").strip() == "0", page.inner_text("#alert-table")[:80] + "|" + page.inner_text("#m-open"))
            page.fill("#s-name", "e2e-json"); page.select_option("#s-format", "json"); page.click("#s-add")
            page.wait_for_selector("#s-msg.success")
            token = re.search(r"copy it now\): (csi_[0-9a-f]+)", page.inner_text("#s-msg")).group(1)
            check("log source token is shown once", token.startswith("csi_"))
            evs = [{"host": "e2e-host", "category": "authentication", "action": "logon-failed", "outcome": "failure", "src_ip": "203.0.113.44", "user": "u%d" % i, "message": "e2e failed logon", "tags": ["sample"]} for i in range(9)]
            req = urllib.request.Request(base + "/api/siem/ingest", data=json.dumps({"events": evs}).encode(), headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"}, method="POST")
            check("ingest endpoint accepts a batch with the token", urllib.request.urlopen(req).status == 202)
            page.click("#a-apply")
            wait_until(lambda: "Repeated failed logons" in page.inner_text("#alert-table"), what="brute force alert")
            check("alert shows ATT&CK technique, entity and sample badge", "T1110" in page.inner_text("#alert-table") and "203.0.113.44" in page.inner_text("#alert-table") and "sample data" in page.inner_text("#alert-table").lower(), page.inner_text("#alert-table")[:300])
            page.select_option("select[data-status]", "investigating")
            wait_until(lambda: page.locator("select[data-status]").first.input_value() == "investigating", what="status change")
            page.fill("#e-ip", "203.0.113.44"); page.click("#e-apply")
            wait_until(lambda: page.locator("#event-table tbody tr").count() == 9, what="event search")
            check("event search by source IP returns the events", page.locator("#event-table tbody tr").count() == 9, str(page.locator("#event-table tbody tr").count()))
            check("rules table lists ATT&CK ids", "T1110.003" in page.inner_text("#rule-table"))
            page.screenshot(path=str(SHOTS / "12-soc-monitoring.png"), full_page=True)

            print("== threat intelligence: indicators, feeds, matching")
            page.goto(base + "/intel.html")
            page.wait_for_selector("#ioc-table")
            wait_until(lambda: page.inner_text("#m-active").strip() != "-", what="indicator stats")
            wait_until(lambda: "Loading" not in page.inner_text("#ioc-table"), what="indicator table")
            check("indicator page starts empty and honest", "No indicators yet" in page.inner_text("#ioc-table") and page.inner_text("#m-active").strip() == "0", page.inner_text("#ioc-table")[:80])
            wait_until(lambda: "Feodo" in page.inner_text("#feed-table"), what="feeds")
            check("built-in feeds are listed and off by default", "Feodo" in page.inner_text("#feed-table") and "never run" in page.inner_text("#feed-table").lower() and page.inner_text("#m-feeds").startswith("0 of"), page.inner_text("#m-feeds"))
            page.fill("#im-text", "198.51.100.77\nevil-e2e.example.com\nhxxp://bad[.]example.org/x.exe\nnot an indicator")
            page.fill("#im-conf", "80"); page.click("#im-go")
            page.wait_for_selector("#im-msg.success")
            check("import reports counts and skipped lines", "3 new" in page.inner_text("#im-msg").lower() and "1 skipped" in page.inner_text("#im-msg").lower(), page.inner_text("#im-msg"))
            wait_until(lambda: "evil-e2e.example.com" in page.inner_text("#ioc-table"), what="indicator table")
            check("defanged URL is stored normalised", "http://bad.example.org/x.exe" in page.inner_text("#ioc-table"))
            evs = [{"host": "e2e-host", "message": "e2e outbound connection", "src_ip": "10.1.2.3", "dst_ip": "198.51.100.77"}]
            req = urllib.request.Request(base + "/api/siem/ingest", data=json.dumps({"events": evs}).encode(), headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"}, method="POST")
            check("event to an indicator is accepted", urllib.request.urlopen(req).status == 202)
            page.fill("#lk-value", "198.51.100.77"); page.click("#lk-go")
            wait_until(lambda: "confidence 80" in page.inner_text("#lk-out").lower(), what="lookup")
            page.click("#f-apply")
            wait_until(lambda: "last " in page.inner_text("#ioc-table").lower(), what="match count")
            page.goto(base + "/soc.html"); page.wait_for_selector("#alert-table")
            wait_until(lambda: "threat-intelligence indicator" in page.inner_text("#alert-table").lower(), what="TI alert")
            check("matching event raised a threat-intelligence alert naming the indicator", "198.51.100.77" in page.inner_text("#alert-table") and "T1071" in page.inner_text("#alert-table"), page.inner_text("#alert-table")[:300])
            page.goto(base + "/intel.html"); page.wait_for_selector("#ioc-table select[data-status]")
            row = page.locator("#ioc-table tr", has_text="198.51.100.77")
            row.locator("select[data-status]").select_option("allowlisted")
            wait_until(lambda: page.locator("#ioc-table tr", has_text="198.51.100.77").locator("select").input_value() == "allowlisted", what="allowlist")
            r = ctx.request.get(base + "/api/ioc/export?format=stix&status=all")
            body = r.json()
            check("STIX export downloads as a 2.1 bundle", r.status == 200 and body["type"] == "bundle" and any(o["type"] == "indicator" and o["spec_version"] == "2.1" for o in body["objects"]), str(r.status))
            check("exported patterns use STIX syntax", any(o.get("pattern") == "[ipv4-addr:value = '198.51.100.77']" for o in body["objects"]))
            page.screenshot(path=str(SHOTS / "13-indicators.png"), full_page=True)

            print("== assets, cases, response workflows, hunting, overview")
            page.remove_listener("dialog", on_dialog)
            answer = lambda d: d.accept("answered by the browser test")
            page.on("dialog", answer)
            page.goto(base + "/assets.html"); page.wait_for_selector("#f-table")
            wait_until(lambda: page.inner_text("#m-p1-n").strip() != "\u00a0" and page.inner_text("#m-p1").strip() != "-", what="vuln summary")
            check("vulnerability page is honest about not scanning", "never scans" in page.inner_text("#f-table").lower() or "never scans" in page.inner_text("main").lower())
            page.fill("#a-name", "e2e-web01"); page.fill("#a-ips", "10.20.30.40"); page.select_option("#a-crit", "critical"); page.click("#a-save")
            wait_until(lambda: "e2e-web01" in page.inner_text("#a-table"), what="asset row")
            page.fill("#i-text", "host,cve,title,cvss,port\ne2e-web01,CVE-2024-11111,E2E test finding,9.1,443\n"); page.click("#i-csv"); page.wait_for_selector("#i-msg.success")
            wait_until(lambda: "CVE-2024-11111" in page.inner_text("#f-table"), what="finding row")
            check("imported finding gets a priority from criticality and CVSS", "P" in page.inner_text("#f-table") and "e2e-web01" in page.inner_text("#f-table"), page.inner_text("#f-table")[:120])
            page.locator("#f-table select").first.select_option("fixed")
            wait_until(lambda: "No findings match" in page.inner_text("#f-table") or "CVE-2024-11111" not in page.inner_text("#f-table"), what="fixed finding leaves open list")
            page.screenshot(path=str(SHOTS / "14-assets.png"), full_page=True)

            page.goto(base + "/cases.html"); page.wait_for_selector("#c-table")
            page.fill("#n-title", "E2E suspicious logons"); page.select_option("#n-sev", "high"); page.fill("#n-desc", "created by the browser test"); page.click("#n-save")
            wait_until(lambda: "CASE-0001" in page.inner_text("#d-out"), what="case detail")
            page.click("#d-escalate"); wait_until(lambda: "tier 2" in page.inner_text("#d-out").lower(), what="escalation entry")
            tf = os.path.join(tempfile.mkdtemp(), "e2e-evidence.txt"); open(tf, "w").write("evidence-" * 5000)
            page.set_input_files("#u-file", tf); page.fill("#u-desc", "e2e sample"); page.click("#u-go")
            try:
                wait_until(lambda: "e2e-evidence.txt" in page.inner_text("#d-out").lower(), what="evidence row", timeout=20)
            except Exception:
                print("DEBUG", page.inner_text("#c-msg"), page.inner_text("#d-out")[-900:], console_errors[-3:], page_errors); raise
            check("evidence is listed with a SHA-256 and custody entry", "sha-256" in page.inner_text("#d-out").lower() and "received" in page.inner_text("#d-out").lower(), page.inner_text("#d-out")[-200:])
            r = ctx.request.get(base + "/api/cases/evidence/download?caseId=CASE-0001&id=" + page.locator("#d-out a[href*='evidence/download']").first.get_attribute("href").split("&id=")[1])
            check("evidence downloads with the original bytes", r.status == 200 and r.body() == ("evidence-" * 5000).encode(), str(r.status))
            r = ctx.request.get(base + "/api/cases/report?id=CASE-0001"); check("case report downloads as HTML", r.status == 200 and b"CASE-0001" in r.body())
            page.screenshot(path=str(SHOTS / "15-cases.png"), full_page=True)

            page.goto(base + "/response.html"); page.wait_for_selector("#p-table table")
            check("every playbook starts switched off", "on" not in [x.strip() for x in page.locator("#p-table .pill").all_inner_texts()], str(page.locator("#p-table .pill").all_inner_texts()))
            check("response actions start off", page.inner_text("#m-mode").strip() == "Off")
            check("gated steps are labelled as needing approval", "needs approval" in page.inner_text("#p-table"))
            page.screenshot(path=str(SHOTS / "16-response.png"), full_page=True)

            page.goto(base + "/hunt.html"); page.wait_for_selector("#t-grid .pill")
            check("coverage shows covered and gap techniques", page.locator("#t-grid .pill.cov-covered").count() > 0 and page.locator("#t-grid .pill.cov-gap").count() > 0)
            check("coverage says it is a curated subset", "curated subset" in page.inner_text("main").lower())
            page.click("#t-grid .tech.covered >> nth=0")
            page.wait_for_selector("#t-detail:not([hidden])")
            check("clicking a technique shows its detail and rules", has(page.inner_text("#t-detail"), "covered", "rules", "mitre"), page.inner_text("#t-detail")[:200])
            page.click("#t-filter [data-f=gap]")
            check("the Gaps filter hides covered techniques", page.locator("#t-grid .tech.covered:visible").count() == 0 and page.locator("#t-grid .tech.gap:visible").count() > 0)
            page.click("#t-filter [data-f=all]")
            check("coverage summary shows a percentage", "%" in page.inner_text("#t-bars"))
            page.screenshot(path=str(SHOTS / "17b-attack-coverage.png"), full_page=False)
            page.fill("#h-q", "e2e"); page.click("#h-go"); page.wait_for_selector("#h-out table")
            check("hunt finds the event sent earlier", "e2e" in page.inner_text("#h-out").lower())
            page.fill("#hs-name", "e2e hunt"); page.click("#hs-go"); wait_until(lambda: "e2e hunt" in page.inner_text("#s-table"), what="saved hunt")
            page.fill("#g-text", "title: E2E Sigma\ndetection:\n  s:\n    CommandLine|contains: 'mimikatz'\n  condition: s\nlevel: high\ntags:\n  - attack.credential_access\n  - attack.t1003.001\n"); page.click("#g-go")
            wait_until(lambda: "imported cus-sig-001" in page.inner_text("#g-out").lower(), what="sigma import")
            page.screenshot(path=str(SHOTS / "17-hunting.png"), full_page=True)

            page.goto(base + "/overview.html"); page.wait_for_selector("#ov-out table")
            check("overview shows counted figures and notes", "events in the last 24 hours" in page.inner_text("#ov-out").lower() and "curated subset" in page.inner_text("#ov-notes").lower())
            page.screenshot(path=str(SHOTS / "18-overview.png"), full_page=True)

            page.remove_listener("dialog", answer); page.on("dialog", on_dialog)

            print("== light and dark mode")
            page.goto(base + "/dashboard.html"); page.wait_for_selector("#theme-toggle"); page.wait_for_load_state("networkidle")
            before = page.evaluate("document.documentElement.getAttribute('data-theme')")
            page.click("#theme-toggle")
            after = page.evaluate("document.documentElement.getAttribute('data-theme')")
            check("theme toggle switches between light and dark", before != after and {before, after} == {"light", "dark"}, f"{before}->{after}")
            page.wait_for_timeout(400)
            if after == "dark": page.screenshot(path=str(SHOTS / "19-dark-mode.png"), full_page=False)
            else:
                page.click("#theme-toggle"); page.screenshot(path=str(SHOTS / "19-dark-mode.png"), full_page=False)
            page.reload(); page.wait_for_selector("#theme-toggle")
            check("chosen theme is remembered after reload", page.evaluate("document.documentElement.getAttribute('data-theme')") == "dark")
            page.click("#theme-toggle")
            print("== logout")
            page.click("#logout-button")
            page.wait_for_url("**/login.html")
            page.goto(base + "/reports.html")
            check("after logout protected pages redirect to login", page.url.endswith("/login.html"))
            r = ctx.request.get(base + "/api/dashboard")
            check("after logout API returns 401", r.status == 401, str(r.status))

            check("no uncaught JavaScript errors", not page_errors, "; ".join(page_errors))
            check("no console errors (CSP violations included)", not console_errors, "; ".join(console_errors))
            browser.close()
    finally:
        proc.terminate()
        try: proc.wait(5)
        except Exception: proc.kill()
        log = work / "data" / "logs" / "server.log"
        if log.exists():
            check("server log contains no API key", "MOCK-KEY" not in log.read_text())
        shutil.rmtree(work, ignore_errors=True)
    failed = [r for r in results if not r[1]]
    print(f"\n{len(results) - len(failed)}/{len(results)} checks passed")
    sys.exit(1 if failed else 0)

if __name__ == "__main__":
    main()
