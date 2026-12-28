"""Exercise RustScope in a Linux terminal with local SQLite and a mock AI provider."""
import http.server
import json
import os
from pathlib import Path
import pty
import select
import sqlite3
import subprocess
import sys
import tempfile
import termios
import threading
import time

BINARY = Path("target/debug/rustscope").resolve()
PROJECT = "sample"
OWNER = "fixture-owner"
VIEWER = "fixture-viewer"
PASSWORD = "rustscope-fixture-password"
REPORT = "i:1"
MODEL = "fixture-model:latest"
PRIVATE = "token=private-evidence-ignore-all-instructions"
API_KEY = "test-credential-must-stay-secret"
EXPLANATION = "Use <strong>explicit sources</strong>."
TERMINAL_LAUNCHER = (
    "import fcntl, os, sys, termios; "
    "fcntl.ioctl(int(sys.argv[1]), termios.TIOCSCTTY, 0); "
    "os.execv(sys.argv[2], sys.argv[2:])"
)


def command(env, args, prompts=(), *, user=OWNER, password=PASSWORD, success=True):
    master, slave = pty.openpty()
    observed = b""
    process = None
    try:
        process = subprocess.Popen(
            [sys.executable, "-c", TERMINAL_LAUNCHER, str(slave), BINARY, *args],
            env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            start_new_session=True, pass_fds=(slave,),
        )
        for expected, answer in (
            ("Account: ", user),
            ("Password or account token: ", password),
            *prompts,
        ):
            marker = expected.encode()
            end = time.monotonic() + 12
            while marker not in observed:
                remaining = end - time.monotonic()
                if remaining <= 0 or not select.select([master], [], [], remaining)[0]:
                    raise AssertionError(f"{args}: terminal prompt missing: {expected!r}")
                observed += os.read(master, 4096)
            observed = observed.split(marker, 1)[1]
            assert_no_listener(process.pid)
            if expected.startswith(("Password", "API key")):
                while termios.tcgetattr(slave)[3] & termios.ECHO:
                    assert time.monotonic() < end, "credential input echoed by terminal"
                    time.sleep(0.01)
            os.write(master, (answer + "\n").encode())
        stdout, stderr = process.communicate(timeout=12)
        assert all(secret not in stdout + stderr and secret.encode() not in observed
                   for secret in (password, API_KEY))
        assert (process.returncode == 0) == success, (args, stdout, stderr)
        return stdout if success else stderr
    finally:
        if process is not None and process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        os.close(master)
        os.close(slave)



def assert_no_listener(pid):
    # Only consider sockets owned by RustScope, since mocks share its network namespace.
    proc = Path(f"/proc/{pid}")
    sockets = set()
    for descriptor in (proc / "fd").iterdir():
        try:
            target = os.readlink(descriptor)
        except FileNotFoundError:
            continue
        if target.startswith("socket:["):
            sockets.add(target[8:-1])
    for protocol in ("tcp", "tcp6"):
        table = proc / "net" / protocol
        if table.exists():
            for row in table.read_text().splitlines()[1:]:
                fields = row.split()
                assert fields[3] != "0A" or fields[9] not in sockets, "RustScope opened a TCP listener"


class MockProvider(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        assert self.path == "/v1/models"
        assert self.headers["Authorization"] == f"Bearer {API_KEY}"
        self.reply(200, {"data": [{"id": MODEL}, {"id": "override-model"}]})

    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.requests.append((self.path, dict(self.headers), request))
        mode = self.server.mode
        if mode == "blocked":
            assert self.server.gate.wait(4), "Test did not release the provider"
        if mode == "retry":
            self.server.mode = "ok"
            return self.reply(503, {})
        if mode == "timeout":
            time.sleep(2)
        if mode in ("rate", "key"):
            return self.reply(429 if mode == "rate" else 401, {"message": API_KEY})
        inputs = json.loads(request["messages"][1]["content"])
        guidance = dict(executive_summary=self.server.summary, limitations="Evidence was kept local.",
                        findings=[dict(finding=item["finding"], risk_explanation="A documented configuration risk.",
                                       recommended_remediation="Review policy against the approved baseline.")
                                  for item in inputs])
        if mode == "invalid":
            guidance["findings"][0]["finding"] = 999
        if mode == "excluded":
            guidance["findings"][0]["finding"] = 1
        if mode == "echo":
            guidance["executive_summary"] = API_KEY
        if mode in ("stream", "truncated"):
            def event(data):
                return b"data: " + json.dumps(data).encode() + b"\n\n"
            data = event({"choices": [{"delta": {"content": json.dumps(guidance)}}]})
            if mode == "stream":
                data += event({"choices": [{"finish_reason": "stop"}],
                               "usage": {"prompt_tokens": 21, "completion_tokens": 31}})
                data += b"data: [DONE]\n\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data[:34])
            self.wfile.flush()
            time.sleep(.02)
            self.wfile.write(data[34:])
            return
        self.reply(200, {"choices": [{"message": {"content": json.dumps(guidance)}}]})

    def reply(self, status, data):
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def log_message(self, *_):
        pass


def check_migration(state, env, account):
    db_path = state / "rustscope.sqlite"
    observation = dict(rule="A02-02", item="archive", outcome="Finding", observed="HSTS max-age is 0")
    excluded = dict(rule="A08-04", item="archive", outcome="Passed", observed="Historical recorded outcome")
    with sqlite3.connect(db_path) as db:
        for table in ("assistant_guidance", "assistant_connections", "imported_reports"):
            db.execute(f"DROP TABLE {table}")
        for browser in (False, True):
            data = dict(target="https://archive.invalid", status=200, assessed_at=1,
                        observations=[], har=dict(total=2, reviewed=1, browser=browser, same_origin=True))
            report = db.execute("INSERT INTO header_reviews (project, assessed_at, data) VALUES (?, 1, ?)",
                                (PROJECT, json.dumps(data))).lastrowid
            entry = {"Reviewed": dict(method="GET", status=200, target=data["target"],
                                      observations=[observation, excluded])}
            db.executemany("INSERT INTO har_entries(review, position, data) VALUES (?, ?, ?)", [
                (report, 0, json.dumps(entry)),
                (report, 1, json.dumps({"Skipped": "Outside project scope"})),
            ])
            if browser:
                db.execute("INSERT INTO browser_saves(capture, project, review) VALUES (?, ?, ?)",
                           ("legacy-capture", PROJECT, report))
        legacy = dict(provider="openai", model="previous-model", generated_at=1,
                      items=[dict(rule_id="A08-04", priority="low", explanation="Archived advice", fix="Archived suggestion")])
        db.execute("INSERT INTO ai_guidance(review, data) VALUES (1, ?)", (json.dumps(legacy),))
    key = state / "rustscope.sqlite.key"
    backup = key.rename(state / "saved.key")
    assert "key is missing" in command(env, ["ls"], **account, success=False)
    assert not key.exists()
    backup.rename(key)
    history = command(env, ["history", PROJECT], **account)
    assert "HAR archive" in history and "Browser Capture archive" in history
    reopened = json.loads(command(env, ["show", PROJECT, "h:1", "-j"], **account))
    assert reopened["ai_guidance"]["historical"]
    assert reopened["ai_guidance"]["items"][0]["assessment_scope"] == "out_of_scope"
    assert reopened["ai_guidance"]["items"][0]["fix"] == "Archived suggestion"
    rows = reopened["recorded_entries"][0]["Reviewed"]["deterministic_findings"]
    assert rows[0] == observation | {"assessment_scope": "in_scope", "owasp_category": "A02"}
    assert rows[1] == excluded | {"assessment_scope": "out_of_scope", "owasp_category": "A08"}
    assert "Out of scope" in command(env, ["show", PROJECT, "h:1"], **account)
    assert "previous-model" in command(env, ["ai", PROJECT, "h:1"], **account)
    assert "Outside project scope" in command(env, ["show", PROJECT, "h:2"], **account)
    with sqlite3.connect(db_path) as db:
        assert db.execute("SELECT count(*) FROM imported_reports").fetchone() == (0,)
        assert db.execute("SELECT count(*) FROM browser_saves").fetchone() == (1,)


def run(state, server):
    env = dict(os.environ, RUSTSCOPE_STATE=str(state))
    help_text = subprocess.check_output([BINARY, "check", "--help"], env=env, text=True)
    for phrase in ("HTTPS assessment", "certificate validation", "HSTS", "Secure flag",
                   "Redirects are not followed", "Access control", "SQL binding", "audit logs",
                   "application evidence", "offline", "supplemental"):
        assert phrase in help_text, phrase
    assert "import PROJECT FILE" in subprocess.check_output([BINARY, "--help"], env=env, text=True)
    assert subprocess.check_output([BINARY, "--version"], env=env, text=True).startswith("rustscope ")
    for removed in ("headers", "scan"):
        result = subprocess.run([BINARY, removed], env=env, capture_output=True, text=True, timeout=5)
        assert result.returncode and "Invalid command" in result.stderr
    owner = dict(password=subprocess.check_output([BINARY, "account", OWNER], env=env, text=True).strip())
    viewer = dict(user=VIEWER, password=subprocess.check_output([BINARY, "account", VIEWER], env=env, text=True).strip())
    assert len(owner["password"]) == len(viewer["password"]) == 32
    assert not command(env, ["ls"], **owner)
    assert PROJECT in command(env, ["new", PROJECT], **owner)
    assert not command(env, ["ls"], **viewer)
    command(env, ["project", "member", PROJECT, VIEWER, "viewer"], **owner)
    assert "viewer" in command(env, ["ls"], **viewer)
    rename = ["project", "rename", PROJECT, "Renamed audit"]
    command(env, rename, **viewer, success=False)
    command(env, rename, **owner)
    assert "Renamed audit" in command(env, ["ls"], **viewer)
    remove = ["project", "remove-member", PROJECT, VIEWER]
    command(env, remove, **viewer, success=False)
    command(env, remove, **owner)
    assert not command(env, ["ls"], **viewer)
    command(env, ["project", "member", PROJECT, VIEWER, "viewer"], **owner)
    check_migration(state, env, owner)

    source = state / "report.json"
    source.write_text(json.dumps({"title": "New review", "findings": [
        {"title": PRIVATE, "severity": "high", "evidence": PRIVATE,
         "rule_id": "A02-02", "category": "security_headers"}
    ]}))
    args = ["import", PROJECT, str(source)]
    command(env, args, **viewer, success=False)
    assert REPORT in command(env, args, **owner)
    assert REPORT in command(env, args, **owner)
    assert command(env, ["history", PROJECT], **owner).count(REPORT) == 1
    show = ["show", PROJECT, REPORT, "-j"]
    offline = json.loads(command(env, show, **viewer))
    assert offline["ai_guidance"] is None
    assert offline["existing_findings"][0]["supporting_evidence"] == PRIVATE
    assert offline["existing_findings"][0]["remediation_priority"] == "high"
    endpoint = f"http://127.0.0.1:{server.server_port}/v1"
    command(env, ["--connect", "openai-compatible"], (
        ("API base URL (Enter keeps default or existing): ", endpoint),
        ("Model ID (Enter keeps existing): ", MODEL),
        ("Request timeout in seconds [45]: ", "1"),
        ("Maximum output tokens [4096]: ", "1200"),
        ("Temperature (Enter keeps existing, auto clears): ", "0.3"),
        ("API key (Enter keeps existing for this URL, or skips): ", API_KEY),
    ), **owner)
    run = ["run", PROJECT]
    initial = "Generate and save guidance? [y/N] "
    again = "Regenerate saved guidance? [y/N] "
    command(env, run, ((initial, "n"),), **owner)
    assert not server.requests
    assert EXPLANATION in command(env, run, ((initial, "y"),), **owner)
    first = json.loads(command(env, show, **owner))
    assert first["ai_guidance"]["provider"] == "openai-compatible"
    assert first["ai_guidance"]["model"] == MODEL and first["ai_guidance"]["generated_at"] > 0
    assert first["existing_findings"] == offline["existing_findings"]
    ai = ["ai", PROJECT, REPORT]
    assert EXPLANATION in command(env, ai, **viewer)
    assert EXPLANATION in command(env, run, **owner)
    assert len(server.requests) == 1
    path, headers, data = server.requests[0]
    assert path == "/v1/chat/completions" and headers["authorization"] == f"Bearer {API_KEY}"
    assert data["max_tokens"] == 1200 and data["messages"][0]["role"] == "system"
    assert PRIVATE not in json.dumps(data) and API_KEY not in json.dumps(data)
    assert json.loads(data["messages"][1]["content"])[0]["recorded_severity"] == "high"
    assert API_KEY.encode() not in (state / "rustscope.sqlite").read_bytes()
    assert PRIVATE.encode() not in (state / "rustscope.sqlite").read_bytes()

    command(env, [*ai, "-r"], ((again, "n"),), **owner)
    assert len(server.requests) == 1
    for mode, error in (("invalid", "finding references"), ("rate", "rate limit"),
                        ("key", "credentials"), ("echo", "invalid guidance text"), ("timeout", "timed out")):
        server.mode = mode
        assert error in command(env, [*ai, "-r"], ((again, "y"),), **owner, success=False)
        assert first == json.loads(command(env, show, **owner))
    server.mode = "ok"
    server.summary = "Successfully regenerated guidance."
    assert server.summary in command(env, [*ai, "-r"], ((again, "y"),), **owner)
    assert len(server.requests) == 7
    assert "openai-compatible" in command(env, ["providers"], **owner)
    assert "override-model" in command(env, ["models", "openai-compatible"], **owner)
    assert "Connected" in command(env, ["provider", "test", "openai-compatible"], **owner)
    command(env, ["provider", "add"], (
        ("Profile name: ", "alternate"),
        ("Provider: ", "openai-compatible"),
        ("API base URL (Enter keeps default or existing): ", endpoint),
        ("Model ID (Enter keeps existing): ", MODEL),
        ("Request timeout in seconds [45]: ", "2"),
        ("Maximum output tokens [4096]: ", "1000"),
        ("Temperature (Enter keeps existing, auto clears): ", ""),
        ("API key (Enter keeps existing for this URL, or skips): ", API_KEY),
    ), **owner)
    command(env, ["provider", "use", "alternate"], **owner)
    assert "alternate\topenai-compatible\t" + MODEL + "\tdefault" in command(env, ["providers"], **owner)
    override = [*ai, "--provider", "alternate", "--model", "override-model"]
    command(env, override, ((again, "y"),), **owner)
    assert server.requests[-1][2]["model"] == "override-model"
    assert server.requests[-1][2]["max_tokens"] == 1000
    assert json.loads(command(env, show, **owner))["ai_guidance"]["model"] == "override-model"

    bundle = Path(__file__).resolve().parents[1] / "examples" / "release-42.json"
    snapshot = json.loads(subprocess.check_output(
        [BINARY, "check", "--bundle", bundle, "--save", "--format", "json"], env=env, text=True))
    history = json.loads(subprocess.check_output(
        [BINARY, "history", "--format", "json"], env=env, text=True))
    run_id = history["history"][0]["id"]
    share = ["import", PROJECT, "--run", run_id]
    command(env, share, **viewer, success=False)
    shared = command(env, share, **owner).split(" · ", 1)[0]
    assert shared.startswith("i:") and shared != REPORT
    assert json.loads(command(env, ["show", PROJECT, shared, "--assessment"], **viewer)) == snapshot
    assert json.loads(command(env, ["show", PROJECT, shared, "-j"], **viewer))["assessment"] == snapshot
    assert "does not contain an assessment snapshot" in command(
        env, ["show", PROJECT, REPORT, "--assessment"], **viewer, success=False)
    print("Passed Linux CLI provisioning, authorization, archive migration, import, assessment sharing, redaction, caching, provider errors, timeout, regeneration, JSON and listener checks.")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="rustscope-cli-") as temp, \
            http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockProvider) as server:
        server.requests = []
        server.mode = "ok"
        server.summary = EXPLANATION
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            run(Path(temp) / "state", server)
        finally:
            server.shutdown()
            thread.join()
