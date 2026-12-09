"""Drive the local app over HTTP with temporary accounts and an isolated SQLite DB."""
import argparse
import hashlib
import http.cookiejar
import json
import os
import re
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from uuid import uuid4
from html import unescape
from html.parser import HTMLParser


class Page(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.tags = []
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        self.tags.append(dict(attrs))

    def value(self, name):
        return next(tag["value"] for tag in self.tags if tag.get("name") == name)


class Browser:
    def __init__(self, origin):
        self.origin = origin
        self.http = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
        )

    def request(self, path, fields=None, expected=200, headers=None):
        data = None if fields is None else urllib.parse.urlencode(fields).encode()
        req = urllib.request.Request(
            self.origin + path, data, {"Origin": self.origin, **(headers or {})}
        )
        try:
            response = self.http.open(req, timeout=10)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            body = response.read().decode()
            assert response.status == expected, (path, response.status, body[:150])
            if expected == 200:
                assert response.headers["Referrer-Policy"] == "same-origin"
            return urllib.parse.urlsplit(response.url).path, body


def run(binary, state, output=None, rounds_dir=None):
    env = dict(os.environ, RUSTSCOPE_STATE=str(state), RUSTSCOPE_PORT="0", RUSTSCOPE_DEMO="1")
    key = state / "rustscope.sqlite.key"
    key.write_bytes(os.urandom(32))
    key.chmod(0o600)
    with sqlite3.connect(state / "rustscope.sqlite") as old_db:
        old_db.executescript(Path("migrations/0001_storage.sql").read_text())
    old_db.close()
    accounts = {
        name: subprocess.check_output([binary, "account", name], env=env, text=True).strip()
        for name in ("owner", "auditor", "reader")
    }
    server = subprocess.Popen([binary], env=env, stdout=subprocess.PIPE, text=True)
    try:
        line = server.stdout.readline()
        assert line.startswith("RustScope http://127.0.0.1:"), line
        origin = line.split()[1]
        guest = Browser(origin)
        _, missing = guest.request("/missing-page", expected=404)
        assert "Page not found" in missing and 'href="/">Back to Projects' in missing
        _, unauthorized = guest.request("/catalog", expected=401)
        assert "Sign in required" in unauthorized and 'href="/login">Back to Sign In' in unauthorized
        _, unavailable = guest.request("/projects", expected=405)
        assert "Action unavailable" in unavailable and 'href="/">Back to Projects' in unavailable
        _, malformed = guest.request("/projects", {}, 415, {"Content-Type": "application/json"})
        assert "Open the form and submit it" in malformed and 'href="/">Back to Projects' in malformed
        localhost = Browser(origin.replace("127.0.0.1", "localhost"))
        _, login_html = localhost.request("/login")
        assert 'href="/register"' in login_html
        assert '<html lang="en">' in login_html and "<h1>Sign in</h1>" in login_html
        _, registration = localhost.request("/register?lang=th", headers={"Cookie": "rustscope_lang=th"})
        assert '<html lang="en">' in registration and "<h1>Create account</h1>" in registration
        _, registration_error = localhost.request("/register", {}, 400)
        assert "Enter a valid username" in registration_error
        visitor = Browser(origin)
        _, registration_html = visitor.request("/register")
        assert 'name="confirm_password"' in registration_html
        password = " a local demo password "
        registration = dict(user="registered", password=password, confirm_password=password)
        visitor.request("/register", registration, 403, {"Origin": "https://example.invalid"})
        visitor.request("/register", dict(registration, user="../owner"), 400)
        visitor.request("/register", dict(registration, confirm_password="different"), 400)
        visitor.request("/register", dict(registration, password="short", confirm_password="short"), 400)
        path, home_html = visitor.request("/register", registration)
        assert path == "/"
        Page(home_html).value("csrf")
        visitor.request("/register", dict(registration, user="owner"), 409)
        visitor.request("/register", registration, 409)
        fresh = Browser(origin)
        fresh.request("/login", dict(user="registered", password=password.strip()), 403)
        _, home_html = fresh.request("/login", dict(user="registered", password=password))
        logout_token = Page(home_html).value("csrf")
        fresh.request("/logout", {"csrf": "invalid"}, 403)
        fresh.request("/logout", {"csrf": logout_token})
        assert fresh.request("/")[0] == "/login"
        credentials = {"user": "owner", "password": accounts["owner"]}
        localhost.request("/login", credentials, 403, {"Origin": origin})
        localhost.request("/login", credentials, 403, {"Origin": "null"})
        _, body = localhost.request("/login", credentials)
        Page(body).value("csrf")
        Browser(origin).request("/login", expected=403, headers={"Host": "example.invalid"})
        clients = {}
        tokens = {}
        for name, password in accounts.items():
            clients[name] = Browser(origin)
            _, body = clients[name].request("/login", {"user": name, "password": password})
            tokens[name] = Page(body).value("csrf")
        owner, auditor, reader = (clients[k] for k in ("owner", "auditor", "reader"))
        csrf = tokens["owner"]
        _, home_html = owner.request("/")
        assert 'href="/sample-report.pdf"' in home_html
        assert 'name="mode"' not in home_html
        assert home_html.index('name="base"') < home_html.index('name="name"')
        with Browser(origin).http.open(origin + "/sample-report.pdf") as sample:
            assert sample.headers.get_content_type() == "application/pdf"
            assert sample.read() == Path("examples/reports/fixed.pdf").read_bytes()
        assert '<h1 class="dashboard-heading">Projects</h1>' in home_html
        _, catalog = owner.request("/catalog")
        assert 'data-id="A01-01" data-name="Access matrix"' in catalog
        assert 'data-id="A10-06" data-name="Resource cleanup"' in catalog
        live = dict(csrf=csrf, name="Authorized website", upgrade="on")
        _, error_form = owner.request("/projects", live, expected=400)
        assert "Enter a scope URL" in error_form
        assert Page(error_form).value("name") == live["name"]
        _, error_form = owner.request("/projects", dict(live, base="https://example.invalid/app?q=1"), expected=400)
        assert "Use an HTTP or HTTPS URL" in error_form
        live_path, live_page = owner.request("/projects", dict(live, base="https://example.invalid/app"))
        assert "/verify" in live_page and 'name="target"' not in live_page
        assert "Confirm Site Control" in live_page and "Project Scope" in live_page
        assert live_path.startswith("/p/")
        owner.request(live_path + "/scan", dict(csrf=csrf, target="https://example.invalid/app"), 403)
        owner.request("/projects", dict(live, base="https://example.invalid/app", days=31), 400)
        assert "https://example.invalid/app/rustscope-verification.txt" in live_page
        assert "http://example.invalid/" not in live_page
        _, error_form = owner.request("/projects", dict(live, base="http://example.invalid:8080/app"), expected=400)
        assert "port 80" in error_form
        _, paired_page = owner.request("/projects", dict(live, base="http://example.invalid/app"))
        assert "http://example.invalid/app/rustscope-verification.txt" in paired_page
        assert "Publish the same verification file at the equivalent HTTPS URL" in paired_page
        owner.request(live_path + "/member", dict(csrf=csrf, user="reader", role="viewer"))
        for route in ("/", live_path):
            _, member_page = reader.request(route)
            assert "https://example.invalid" in member_page
            assert "https://example.invalid/app" not in member_page
            assert 'data-copy=' not in member_page
        assert "Live Assessment" in live_page and "Header Review" in live_page
        assert "Publish the verification file" in live_page and "Check DNS TXT" not in live_page
        _, dns_page = owner.request(live_path + "?section=verification&method=dns")
        assert "_rustscope.example.invalid." in dns_page and "Check DNS TXT" in dns_page
        assert "Publish the verification file" not in dns_page
        evidence_path = live_path + "/evidence"
        _, evidence_form = owner.request(evidence_path)
        assert "Review Headers" in evidence_form and "Find response headers in Firefox" in evidence_form
        assert "Paste response headers captured from this project URL." in evidence_form
        assert "7 rules are available" in evidence_form
        reader.request(evidence_path, expected=403)
        root_path, _ = owner.request("/projects", dict(live, name="Root URL", base="https://demo.com"))
        root_evidence = root_path + "/evidence"
        _, root_form = owner.request(root_evidence)
        for html, target in ((root_form, "https://demo.com"), (evidence_form, "https://example.invalid/app")):
            assert "Project URL" in html and "Captured response URL" not in html
            assert 'name="url"' not in html and 'name="status"' in html
            display = next(tag for tag in Page(html).tags if tag.get("id") == "project-url")
            assert "readonly" in display and "name" not in display
            assert unescape(re.search(r'id="project-url"[^>]*>([^<]*)', html)[1]) == target
        assert "select the original request when reviewing the original URL" in root_form
        header_history = "?section=header-history"
        assert "Header Review History" in live_page
        _, empty = owner.request(root_path + header_history)
        assert "No header reviews yet" in empty
        assert "Header Review History" not in member_page
        reader.request(live_path + header_history, expected=403)
        auditor.request(root_path + header_history, expected=403)
        root_input = dict(csrf=csrf, status=200, headers="")
        root_report, incomplete = owner.request(root_evidence, root_input)
        assert re.fullmatch(re.escape(root_evidence) + r"/\d+", root_report)
        assert "<h1 id=\"header-report-title\">Response Header Report</h1>" in incomplete
        assert f"https://demo.com (path/{hashlib.sha256(b'/').hexdigest()})" in incomplete
        for status in ("", "99", "600", "invalid"):
            _, rejected = owner.request(root_evidence, dict(root_input, status=status), 400)
            assert "Enter an HTTP status from 100 to 599" in rejected
            assert 'id="header-report-title"' not in rejected
        owner.request(root_evidence, {key: value for key, value in root_input.items() if key != "status"}, 400)
        assert owner.request(root_report)[0] == root_report
        _, persisted = owner.request(root_path + header_history)
        assert persisted.count(f'href="{root_report}"') == 1
        assert "6 Insufficient evidence" in persisted and "UTC" in persisted
        forged_url = "http://user:REMOVE_ME_URL@other.example/private?secret=REMOVE_ME_URL"
        newer_report, ignored_url = owner.request(root_evidence, dict(
            root_input, status=201, url=forged_url, project_url=forged_url,
        ))
        assert f"https://demo.com (path/{hashlib.sha256(b'/').hexdigest()})" in ignored_url
        assert "other.example" not in ignored_url and "REMOVE_ME_URL" not in ignored_url
        _, newest_first = owner.request(root_path + header_history)
        assert newest_first.index(newer_report) < newest_first.index(root_report)
        assert 'data-label="HTTP status">201<' in newest_first
        owner.request(evidence_path + "/" + root_report.rsplit("/", 1)[-1], expected=403)
        auditor.request(root_report, expected=403)
        _, root_history = owner.request(root_path + "?section=history")
        assert "No scans yet" in root_history and root_report not in root_history
        assert "0 of 7 rules evaluated" in incomplete and "6 checks need more evidence" in incomplete
        incomplete_tags = Page(incomplete).tags
        assert {tag["data-summary-outcome"]: tag["data-count"]
                for tag in incomplete_tags if "data-summary-outcome" in tag} == {
            "Finding": "0", "Passed": "0", "Insufficient": "6", "Na": "1",
        }
        assert [tag["data-outcome"] for tag in incomplete_tags
                if tag.get("class") == "header-group-name"] == ["Insufficient", "Na"]
        assert incomplete.index('data-rule="A02-05"') < incomplete.index('data-rule="A02-01"')
        assert "What to collect next" in incomplete
        supplied = dict(
            csrf=csrf,
            status=200, complete="on", download="on", session_cookies="sid", sensitivity="yes",
            headers="\n".join((
                "CoNtEnT-tYpE: text/html",
                "Strict-Transport-Security: max-age=60",
                "X-Content-Type-Options: nosniff",
                "Content-Security-Policy: default-src https:; frame-ancestors 'none'",
                "X-Frame-Options: ALLOW-FROM invalid",
                "Set-Cookie: sid=REMOVE_ME_COOKIE; Secure; HttpOnly; SameSite=Lax",
                "sEt-CoOkIe: plain=REMOVE_ME_SECOND; Expires=Wed, 21 Oct 2030 07:28:00 GMT",
                "Referrer-Policy: unsafe-url, strict-origin",
                "Cache-Control: public",
                "Authorization: Basic REMOVE_ME_CREDENTIAL",
            )),
        )
        saved_report, imported = owner.request(evidence_path, supplied)
        assert "User-provided evidence" in imported and "Print / Save PDF" in imported
        assert "7 of 7 rules evaluated" in imported
        for rule in ("A02-01", "A02-02", "X02-01", "A02-05", "X07-01", "X02-02", "A02-06"):
            assert f'data-rule="{rule}"' in imported
        report_text = re.sub(r"<[^>]+>", "", imported)
        assert "HSTS max-age is 60 seconds" in report_text
        assert "Set-Cookie #2" in report_text and "Expires=" not in report_text
        assert "REMOVE_ME" not in imported and "https://example.invalid/app" not in imported
        assert f"https://example.invalid (path/{hashlib.sha256(b'/app').hexdigest()})" in imported
        owner.request(evidence_path, dict(supplied, csrf="wrong"), 403)
        owner.request(evidence_path, dict(supplied, headers="a" * 16385), 400)
        _, bad_import = owner.request(evidence_path, dict(supplied, headers="Set-Cookie: sid=REMOVE_ME\n folded"), 400)
        assert "REMOVE_ME" not in bad_import
        recovered = Page(bad_import)
        assert 'name="url"' not in bad_import
        assert recovered.value("status") == "200" and recovered.value("session_cookies") == "sid"
        assert 'value="yes" selected' in bad_import
        assert 'href="' + evidence_path + '" aria-current="page"' in bad_import
        reader.request(saved_report, expected=403)
        _, header_rows = owner.request(live_path + header_history)
        assert header_rows.count(f'href="{saved_report}"') == 1
        assert root_report not in header_rows
        _, still_unverified = owner.request(live_path)
        assert "Site Control Pending" in still_unverified
        assert 'name="target"' not in still_unverified
        owner.request(live_path + "/scan", dict(csrf=csrf, target="https://example.invalid/app"), 403)
        loopback, _ = owner.request("/projects", dict(live, base="http://127.0.0.1", upgrade=""))
        _, verify_error = owner.request(loopback + "/verify", {"csrf": csrf}, expected=422)
        assert "public IPv4 address" in verify_error
        _, dns_error = owner.request(loopback + "/verify", {"csrf": csrf, "method": "dns"}, expected=422)
        assert "DNS TXT verification requires a domain name" in dns_error
        assert "http://127.0.0.1/rustscope-verification.txt" in verify_error
        project, body = owner.request("/projects", dict(csrf=csrf, mode="demo", name="Acceptance", days=1))
        assert 'href="/catalog"' in body and 'class="catalog-entry"' not in body
        assert 'name="fixture"' not in body and 'name="target"' not in body
        assert "Scan history" in body
        auditor.request(project, expected=403)
        owner.request(project + "/member", dict(csrf="bad", user="reader", role="viewer"), 403)
        for user, role in (("reader", "viewer"), ("auditor", "reviewer")):
            owner.request(project + "/member", dict(csrf=csrf, user=user, role=role))
        _, viewer_page = reader.request(project)
        assert "Scan history" in viewer_page and 'name="target"' not in viewer_page
        db = sqlite3.connect(state / "rustscope.sqlite")
        saved_payloads = db.execute("SELECT data FROM header_reviews ORDER BY id").fetchall()
        assert len(saved_payloads) == 3
        for (data,) in saved_payloads:
            assert set(json.loads(data)) == {"target", "status", "assessed_at", "observations"}
            assert "REMOVE_ME" not in data and "CoNtEnT-tYpE" not in data
        assert all(b"REMOVE_ME" not in file.read_bytes() for file in state.glob("rustscope.sqlite*"))
        # Exercise the real form after verification without contacting an external site.
        live_id = live_path.rsplit("/", 1)[-1]
        db.execute("UPDATE projects SET data=json_set(data, '$.verified', json('true')) WHERE id=?",
                   (live_id,))
        db.commit()
        _, verified_page = owner.request(live_path)
        verified_form = Page(verified_page)
        assert verified_form.value("target") == "https://example.invalid/app"
        assert "Run Assessment" in verified_page
        live_scan = dict(csrf=csrf, release="v1", request_id=verified_form.value("request_id"), preview="on")
        owner.request(live_path + "/scan", dict(live_scan, target="https://example.invalid/outside"), 400)
        _, live_preview = owner.request(live_path + "/scan", dict(live_scan, target=verified_form.value("target")))
        assert "Assessment readiness" in live_preview and "Cargo.lock was not supplied" in live_preview
        _, invalid_live = owner.request(live_path + "/scan", dict(live_scan,
            target=verified_form.value("target"), environment="invalid", lock="DO_NOT_ECHO"), 400)
        assert "DO_NOT_ECHO" not in invalid_live and Page(invalid_live).value("release") == "v1"
        _, retained = owner.request(live_path + "/scan", dict(
            live_scan, target=verified_form.value("target"), environment="staging",
            lock='version = 3', sri="on", hsts_min="300",
        ))
        assert Page(retained).value("release") == "v1"
        assert Page(retained).value("request_id") == live_scan["request_id"]
        assert ">version = 3</textarea>" in retained and 'value="staging" selected' in retained
        assert 'name="sri" type="checkbox" checked' in retained
        assert Page(retained).value("hsts_min") == "300"
        assert not db.execute("SELECT 1 FROM scans WHERE project=?", (live_id,)).fetchone()
        _, restricted = reader.request(live_path + "?section=members")
        assert 'id="members"' not in restricted and 'id="history"' in restricted
        db.execute("UPDATE projects SET data=json_set(data, '$.expires', 1) WHERE id=?", (live_id,))
        db.commit()
        owner.request(live_path + "/scan", dict(live_scan, target=verified_form.value("target")), 403)
        _, expired = owner.request(live_path)
        assert "Scope expired" in expired and 'name="target"' not in expired
        assert "Header Review" in expired
        reports = {}
        for fixture, change in (("issue", "New"), ("forbidden", "NotComparable"),
                                ("persistent", "Persistent"), ("fixed", "VerifiedFixed")):
            fields = dict(csrf=csrf, release=fixture, target="https://fixture.invalid/login",
                          fixture=fixture, sri="on", download="on", hsts_min=3600,
                          expected_form="login", request_id=uuid4().hex)
            if fixture == "issue":
                too_large = "é" * 131072 + "a"
                _, error = owner.request(project + "/scan", dict(fields, lock=too_large), 400)
                assert "Cargo.lock exceeds 262,144 bytes" in error and too_large not in error
                _, preview = owner.request(project + "/scan", dict(fields, preview="on"))
                assert "A04-02" in preview and "A03-01" in preview
                assert db.execute("select count(*) from scans").fetchone() == (0,)
                # Hold the first claim in this temporary DB so the HTTP waiting state is observable.
                db.execute("""CREATE TRIGGER hold_claim BEFORE UPDATE OF status ON scans
                              WHEN NEW.status = 'running' BEGIN SELECT RAISE(IGNORE); END""")
            path, body = owner.request(project + "/scan", fields)
            if fixture == "issue":
                assert 'data-status="queued"' in body and 'http-equiv="refresh"' in body
                db.execute("DROP TRIGGER hold_claim")
            same, _ = owner.request(project + "/scan", fields)
            assert path == same, "retry created a new scan"
            for _ in range(160):
                tags = Page(body).tags
                if any(t.get("data-rule") == "A04-02" and t.get("data-change") == change for t in tags):
                    break
                time.sleep(0.05)
                _, body = owner.request(path)
            else:
                raise AssertionError(f"expected A04-02 {change} for {fixture}")
            assert "SIMULATED_SECRET" not in body and "@media print" in body
            assert "Extensions" in body and "/ 60 standard rules" in body
            assert body.index('id="results"') < body.index('id="compare"')
            if fixture == "issue":
                assert "How to verify the fix" in body and "Form action:" in body
            assert len([tag for tag in tags if "data-category" in tag]) == 10
            rule = None
            for tag in tags:
                rule = tag.get("data-rule", rule)
                if rule == "X03-01" and tag.get("data-outcome") == "Insufficient":
                    break
            else:
                raise AssertionError(f"expected X03-01 insufficient evidence for {fixture}")
            if fixture == "forbidden":
                assert "403" in body
                _, full_report = owner.request(path + "?view=full&show=findings")
                assert 'href="' + path + '?show=findings#results">Back to Report' in full_report
                assert "Assessment report" in full_report
                assert "Incomplete evidence from HTTP response 403" in full_report
                assert "Not comparable" in full_report
                assert 'data-outcome="Insufficient"' in full_report
                assert "OWASP Top 10:2025 coverage" in full_report
                assert '<html lang="en">' in full_report
                assert any(t.get("data-rule") == "A04-02" and t.get("data-change") == change
                           for t in Page(full_report).tags)
            reports[fixture] = path
            print(f"{fixture:12} A04-02 {change}")
        sid = path.split("/")[-1]
        other, _ = reader.request("/projects", dict(csrf=tokens["reader"], mode="demo", name="Private", days=1))
        owner.request(other, expected=403)
        owner.request(other + "/s/" + sid, expected=403)
        reader.request(other + "/s/" + sid, expected=403)
        data_before = db.execute("select data from scans where id=?", (sid,)).fetchone()
        review = dict(rule="A01-01", decision="Passed", rationale="Release evidence meets the criteria",
                      evidence=json.dumps(dict(case_id="ACL-01", commit="abc1234", environment="test",
                                               expected="deny", actual="deny", timestamp=int(time.time()))))
        reader.request(path + "/review", dict(csrf=tokens["reader"], **review), 403)
        _, body = auditor.request(path + "/review", dict(csrf=tokens["auditor"], **review))
        assert "ACL-01" in body and "auditor" in body and "abc1234" in body
        _, review_report = owner.request(path)
        assert "Release evidence meets the criteria" in review_report
        assert any(
            t.get("value") == review["rationale"] for t in Page(review_report).tags
        )
        assert data_before == db.execute("select data from scans where id=?", (sid,)).fetchone()
        assert db.execute("select count(*) from scans").fetchone() == (4,)
        assert "SIMULATED_SECRET" not in "\n".join(db.iterdump())
        db.close()
        def export_report(path):
            _, html = reader.request(path + "?view=full")
            # Saved HTML is shared independently of the viewer's account session.
            html = re.sub(r'<header class="banner">.*?</header>', '', html, count=1, flags=re.S)
            assert tokens["reader"] not in html
            return html

        if rounds_dir:
            rounds_dir.mkdir(parents=True, exist_ok=True)
            for fixture, path_to_round in reports.items():
                html = export_report(path_to_round)
                (rounds_dir / f"{fixture}.html").write_text(html, encoding="utf-8")
        if output:
            # Export the viewer's read-only report so the demo never saves a session token.
            output.write_text(export_report(path))
        # Emulate a database created before English became the default.
        with sqlite3.connect(state / "rustscope.sqlite") as legacy:
            project_id = project.rsplit("/", 1)[-1]
            forbidden_id = reports["forbidden"].rsplit("/", 1)[-1]
            project_name = "เว็บไซต์ตัวอย่าง"
            legacy.execute("UPDATE projects SET data=json_set(data, '$.name', ?) WHERE id=?",
                           (project_name, project_id))
            legacy.execute("""UPDATE scans SET data=json_set(data, '$.results',
                           json(replace(json_extract(data, '$.results'), ?, ?))) WHERE id=?""",
                           ("Incomplete evidence from HTTP response 403",
                            "ไม่มีหลักฐานครบถ้วนจากคำตอบ HTTP 403", forbidden_id))
            legacy.execute("UPDATE reviews SET data=json_set(data, '$.rationale', ?) WHERE scan=?",
                           ("หลักฐานของรุ่นนี้ตรงตามเกณฑ์", sid))
            legacy.commit()

            def records():
                return tuple(legacy.execute("SELECT data FROM " + table + " ORDER BY rowid").fetchall()
                             for table in ("projects", "scans", "reviews"))

            originals = records()
            assert any("ไม่มีหลักฐานครบถ้วน" in row[0] for row in originals[1])
            _, historical_scan = reader.request(reports["forbidden"])
            _, historical_review = reader.request(path)
            assert project_name in historical_scan
            assert "Incomplete evidence from HTTP response 403" in historical_scan
            assert "Release evidence meets the criteria" in historical_review
            assert records() == originals
        print("Passed scope isolation, CSRF, retry, secret redaction, and append-only review checks.")
    finally:
        server.terminate()
        server.wait(timeout=10)

    # Reopen the existing demo project with the test flag disabled.
    del env["RUSTSCOPE_DEMO"]
    server = subprocess.Popen([binary], env=env, stdout=subprocess.PIPE, text=True)
    try:
        line = server.stdout.readline()
        assert line.startswith("RustScope http://127.0.0.1:"), line
        owner = Browser(line.split()[1])
        _, home = owner.request("/login", credentials)
        assert 'name="mode"' not in home
        csrf = Page(home).value("csrf")
        owner.request("/projects", dict(csrf=csrf, mode="demo", name="Disabled"), 403)
        owner.request(project + "/scan", dict(fields, csrf=csrf), 403)
        _, old_report = owner.request(reports["fixed"] + "?view=full")
        assert 'data-change="VerifiedFixed"' in old_report
        _, restored = owner.request(saved_report)
        assert "User-provided evidence" in restored and "7 of 7 rules evaluated" in restored
        _, restored_history = owner.request(live_path + header_history)
        assert restored_history.count(f'href="{saved_report}"') == 1
        _, separate_history = owner.request(project + header_history)
        assert "No header reviews yet" in separate_history and reports["fixed"] not in separate_history
    finally:
        server.terminate()
        server.wait(timeout=10)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, help="save the synthetic English print view as HTML")
    parser.add_argument("--rounds-dir", type=Path, help="export all four synthetic English reports as HTML")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="rustscope-demo-") as temp:
        run(Path("target/debug/rustscope").resolve(), Path(temp), args.report, args.rounds_dir)
