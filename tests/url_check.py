"""Exercise the HTTPS command against an isolated local server."""

import json
import os
import socket
import ssl
import sqlite3
import subprocess
import tempfile
import threading
import urllib.request
from contextlib import closing
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path


class Website(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        self.server.visits.append(self.path)
        status, headers = self.server.response
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(b"secret_body")


class FixtureServer(HTTPServer):
    def get_request(self):
        socket, address = self.socket.accept()
        self.connections += 1
        try:
            return self.tls.wrap_socket(socket, server_side=True), address
        except OSError:
            socket.close()
            raise


def capture(command, env):
    run = subprocess.run(command, capture_output=True, timeout=15, env=env, check=True)
    return json.loads(run.stdout), run.stdout + run.stderr


def test_response_context(server, command, env, redirect_report):
    context = redirect_report["source"]["context"]
    assert (context["status"], context["kind"]) == (302, "redirect")
    assert context["certificate"]["advisory"] == "expiring_soon"
    assert context["certificate"]["days_remaining"] in (28, 29)
    text = b""
    for status, media, kind, media_kind in (
        (200, "Text/HTML; charset=UTF-8", "html", "html"),
        (200, "application/problem+json", "json", "json"),
        (401, "text/html", "error", "html"),
        (500, "application/json", "error", "json"),
    ):
        server.response = (status, [("Content-Type", media)])
        requests = len(server.visits)
        report, output = capture(command, env)
        text += output
        context = report["source"]["context"]
        assert (context["status"], context["kind"], context["media_kind"]) == (status, kind, media_kind), context
        assert len(server.visits) == requests + 1
    return text


def decision(report, rule, verdict, reason):
    key = f"{rule}/{report['source']['endpoint']}"
    item = {c["id"]: c for c in report["checks"]}[key]
    assert (item["rule_id"], item["verdict"], item["reason"]) == (rule, verdict, reason), item
    return item


def test_policy_facts(server, command, env, rejected):
    gap = "insufficient_evidence"
    decision(rejected, "A04-URL", "fail", "https_certificate_rejected")
    decision(rejected, "A02-02", gap, "no_https_response")
    decision(rejected, "A07-URL", gap, "no_https_response")
    for age, verdict, reason in ((31536000, "pass", "policy_satisfied"),
                                 (31535999, "fail", "policy_violation")):
        server.response = (200, [("Strict-Transport-Security", f"max-age={age}")])
        report, _ = capture(command, env)
        item = decision(report, "A02-02", verdict, reason)
        assert item["observed"]["max_age_seconds"] == age
    assert rejected["source"]["policies"]["hsts"]["state"] == "unavailable"
    for suffix, state in (
        ("bad directive", "malformed"),
        ("includeSubDomains; INCLUDESUBDOMAINS", "conflicting"),
        ('ext="x" "y"', "malformed"),
        (r'includeSubDomains; ext="policy_secret \"; max-age=0, more"; preload', "observed"),
    ):
        server.response = (200, [("Strict-Transport-Security", f"max-age=31536000; {suffix}")])
        report, output = capture(command, env)
        policy = report["source"]["policies"]["hsts"]
        assert policy["state"] == state and b"policy_secret" not in output
        if state == "observed":
            decision(report, "A02-02", "pass", "policy_satisfied")
            assert policy["facts"] == {"max_age_seconds": 31536000, "include_subdomains": True, "preload": True}
        else:
            item = decision(report, "A02-02", "fail", "policy_violation")
            assert item["observed"]["malformed_header"] and "duplicates" in item["fix"]
    assert rejected["source"]["policies"]["cookies"]["state"] == "unavailable"
    server.response = (200, [
        ("Content-Security-Policy-Report-Only", "default-src 'self'; report-uri /policy_secret"),
        ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
        ("Strict-Transport-Security", "max-age=60"),
        ("Set-Cookie", "first_secret=cookie_value; Secure; HttpOnly"),
        ("Set-Cookie", "second_secret=cookie_value; SameSite=None"),
        ("X-Frame-Options", "DENY"),
        ("X-Content-Type-Options", "nosniff"),
        ("Permissions-Policy", "geolocation=()"),
        ("Referrer-Policy", "no-referrer"),
        ("Cache-Control", "max-age=60, private, must-revalidate"),
    ])
    report, text = capture(command, env)
    decision(report, "A07-URL", "fail", "visible_cookie_missing_secure")
    policies = report["source"]["policies"]
    assert policies["csp"]["state"] == "report_only"
    assert policies["hsts"]["state"] == "conflicting"
    assert policies["cookies"]["facts"]["secure_count"] == 1
    assert policies["cookies"]["facts"]["same_site_none_without_secure_count"] == 1
    assert policies["framing"]["facts"]["x_frame_options"] == "deny"
    assert policies["nosniff"]["facts"]["nosniff"] is True
    assert policies["permissions_policy"]["facts"]["present"] is True
    assert policies["referrer_policy"]["facts"]["policy"] == "no-referrer"
    assert policies["cache_control"]["facts"]["max_age_seconds"] == 60
    server.response = (200, [
        ("Set-Cookie", "unreadable_secret=\xff; Secure"),
        ("Set-Cookie", "first_secret=cookie_value; Path=/, second_secret=cookie_value; Secure"),
    ])
    report, output = capture(command, env)
    text += output
    assert report["source"]["policies"]["cookies"]["state"] == "malformed"
    assert report["source"]["policies"]["cookies"]["facts"]["unreadable_count"] == 2
    assert report["source"]["policies"]["cookies"]["facts"]["secure_count"] == 0
    server.response = (200, [])
    report, output = capture(command, env)
    assert report["source"]["policies"]["cookies"]["state"] == "absent"
    assert report["source"]["policies"]["hsts"]["state"] == "absent"
    assert next(c for c in report["checks"] if c["rule_id"] == "A07-URL")["verdict"] == "insufficient_evidence"
    item = decision(report, "A02-02", "fail", "policy_violation")
    assert item["observed"]["header_present"] is False
    decision(report, "A07-URL", gap, "no_set_cookie_in_response")
    return text + output


def view(binary, env, target=None):
    child = subprocess.Popen([binary, "viz", "--no-open", "--port", "0"], env=env,
                             text=True, stdout=subprocess.PIPE)
    try:
        address = child.stdout.readline().strip()
        if target:
            request = urllib.request.Request(address + "action",
                json.dumps({"action":"check", "url":target}).encode(),
                {"Content-Type":"application/json", "Origin":address.rsplit("/", 2)[0]})
            with urllib.request.urlopen(request, timeout=10) as response:
                return json.load(response)
        with urllib.request.urlopen(address + "data", timeout=5) as response:
            data = json.load(response)
        with urllib.request.urlopen(address + "history/" + data["history"][0]["id"], timeout=5) as response:
            assert json.load(response)["result"]["checks"]
        return data
    finally:
        child.terminate()
        child.wait(timeout=5)


def exercise(folder):
    binary = Path(__file__).resolve().parents[1] / "target/debug/rustscope"
    if os.name == "nt":
        binary = binary.with_suffix(".exe")
    key, cert = make_certificate(folder, 29)
    next_key, next_cert = make_certificate(folder, 31)
    state = folder / "state"
    env = dict(os.environ, RUSTSCOPE_STATE=str(state), RUSTSCOPE_TEST_CA_PEM=str(cert))
    # Leave the TLS handshake pending until the client's 15-second deadline.
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        target = f"https://127.0.0.1:{listener.getsockname()[1]}/"
        result = subprocess.run([binary, "check", target, "--format", "json"],
                                capture_output=True, timeout=25, env=env)
        assert result.returncode == 2 and not result.stdout, result
        assert b"HTTPS request timed out" in result.stderr, result.stderr
        assert b"https_certificate_rejected" not in result.stderr
    run_checks(key, cert, next_key, next_cert, state, env, binary)


def make_certificate(folder, days):
    key, cert = folder / f"key-{days}.pem", folder / f"cert-{days}.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", key, "-out", cert, "-days", str(days), "-subj", "/CN=localhost",
                    "-addext", "subjectAltName=IP:127.0.0.1",
                    "-addext", "basicConstraints=critical,CA:FALSE"],
                   check=True, capture_output=True)
    return key, cert


def run_checks(key, cert, next_key, next_cert, state, env, binary):
    with FixtureServer(("127.0.0.1", 0), Website) as server:
        server.visits = []
        server.connections = 0
        server.response = (302, [
            ("Location", "/never_follow_secret"),
            ("Strict-Transport-Security", "max-age=60"),
            ("Set-Cookie", "private_name=private_value; Secure; HttpOnly; SameSite=Lax"),
            ("X-Private", "sensitive_metadata"),
        ])
        server.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.tls.load_cert_chain(cert, key)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        url = f"https://127.0.0.1:{server.server_port}/private_path?private_query"
        command = [binary, "check", url, "--format", "json"]
        checked = subprocess.run([*command, "--include-run-id"], capture_output=True, timeout=15, env=env, check=True)
        report = json.loads(checked.stdout)
        assert report["source"]["method"] == "GET"
        assert len(report["source"]["leaf_sha256"]) == 64
        assert report["source"]["http_version"] == "HTTP/1.0"
        assert server.connections == 1 and server.visits == ["/private_path?private_query"]
        checks = {item["rule_id"]: item["verdict"] for item in report["checks"]}
        assert checks == {
            "A01-01": "insufficient_evidence", "A02-02": "fail", "A04-URL": "pass",
            "A05-01": "insufficient_evidence", "A07-URL": "pass", "A09-01": "insufficient_evidence"
        }, checks
        gap = decision(report, "A01-01", "insufficient_evidence", "missing_route_role_policy_and_ci_assertion")
        assert gap["observed"] is None and not gap["evidence_refs"]
        decision(report, "A04-URL", "pass", "observed_https_certificate_validated")
        decision(report, "A07-URL", "pass", "visible_cookies_have_secure")
        saved = view(binary, env)
        assert report.pop("run_id") == saved["id"]
        assert saved["result"] == report
        browser = view(binary, env, url)
        assert browser["baseline"] == report
        def verdicts(result):
            return {item["id"]: item["verdict"] for item in result["checks"]}

        assert verdicts(browser["result"]) == verdicts(report)
        latest = subprocess.run([binary, "report", "latest", "--format", "json"],
                                capture_output=True, timeout=15, env=env, check=True)
        assert json.loads(latest.stdout) == browser["result"]
        untrusted = env.copy()
        del untrusted["RUSTSCOPE_TEST_CA_PEM"]
        rejected = subprocess.run(command, capture_output=True, timeout=15, env=untrusted, check=True)
        rejected_report = json.loads(rejected.stdout)
        checks = {item["rule_id"]: item["verdict"] for item in rejected_report["checks"]}
        assert checks.pop("A04-URL") == "fail" and set(checks.values()) == {"insufficient_evidence"}
        assert server.connections == 3 and server.visits == ["/private_path?private_query"] * 2
        text = test_response_context(server, command, env, report)
        text += test_policy_facts(server, command, env, rejected_report)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(next_cert, next_key)
        server.tls = tls
        longer_lived, output = capture(command, dict(env, RUSTSCOPE_TEST_CA_PEM=str(next_cert)))
        text += output
        certificate = longer_lived["source"]["context"]["certificate"]
        assert certificate["days_remaining"] in (30, 31)
        assert certificate["advisory"] == "none"
        server.shutdown()
    failed = subprocess.run(command, capture_output=True, timeout=15, env=env)
    assert failed.returncode == 2 and not failed.stdout
    latest = view(binary, env)
    assert latest["error"] and not latest.get("result")
    text += checked.stdout + checked.stderr + rejected.stdout + rejected.stderr + failed.stderr
    for file in state.rglob("*.json"):
        text += file.read_bytes()
    with closing(sqlite3.connect(state / "workbench.sqlite")) as ledger:
        text += "\n".join(ledger.iterdump()).encode()
    for private in (
        b"private_path", b"private_query", b"private_name", b"private_value",
        b"sensitive_metadata", b"secret_body", b"never_follow_secret", b"policy_secret",
        b"first_secret", b"second_secret", b"cookie_value", b"unreadable_secret",
    ):
        assert private not in text, private


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        exercise(Path(folder))
    print("Single HTTPS request, redaction, latest result, failure and history passed")
