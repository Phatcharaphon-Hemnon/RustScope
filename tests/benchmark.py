"""Linux release benchmark. Run with the path to a RustScope binary."""
from concurrent.futures import ThreadPoolExecutor
import http.client
import http.server
import json
import math
import os
from pathlib import Path
import signal
import socket
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import threading
import time

BINARY = Path(sys.argv[1]).resolve()
PROJECTS, ARCHIVES = 24, 600


class Mock(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self):
        super().setup()
        self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        if self.server.delay:
            time.sleep(self.server.delay)
        body = self.server.reply
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def measure(samples, fn):
    times = []
    for i in range(samples):
        start = time.perf_counter()
        fn(i)
        times.append((time.perf_counter() - start) * 1000)
    times.sort()
    return dict(median_ms=round(statistics.median(times), 3),
                p95_ms=round(times[math.ceil(len(times) * .95) - 1], 3))


def run(state, mock):
    endpoint = f"http://127.0.0.1:{mock.server_port}"
    env = dict(os.environ, RUSTSCOPE_STATE=str(state), RUSTSCOPE_WEB_PROVIDER_ORIGINS=endpoint)
    token = subprocess.check_output([BINARY, "account", "benchmark"], env=env, text=True).strip()
    proc = subprocess.Popen([BINARY, "webapp", "--port", "0"], env=env, text=True,
                            stdout=subprocess.PIPE)
    try:
        workbench = proc.stdout.readline().strip()
        origin = workbench.rsplit("/", 2)[0]
        assert origin.startswith("http://127.0.0.1:"), origin
        host = origin.removeprefix("http://")
        headers = {"Origin": origin, "Content-Type": "application/json"}

        def call(action, fresh=False, connection=None, allow_error=False, **fields):
            conn = connection or http.client.HTTPConnection(host, timeout=20)
            try:
                conn.request("POST", "/api", json.dumps(dict(action=action, **fields)), headers)
                response = conn.getresponse()
                result = json.loads(response.read())
                if fresh:
                    headers["Cookie"] = response.headers["Set-Cookie"].split(";")[0]
                    headers["X-RustScope-Session"] = result["session_proof"]
                if not allow_error:
                    assert response.status == 200, result
                return result
            finally:
                if connection is None:
                    conn.close()

        call("login", fresh=True, user="benchmark", password=token)
        for i in range(PROJECTS):
            call("create", project=f"p{i}")
        review = json.dumps(dict(target="https://fixture.invalid", status=200, assessed_at=1,
                                 observations=[dict(rule="A02-02", item="x", outcome="Finding",
                                                    observed="x" * 192)] * 20))
        with sqlite3.connect(state / "rustscope.sqlite") as db:
            db.executemany("INSERT INTO header_reviews(project, assessed_at, data) VALUES (?, ?, ?)",
                           ((f"p{i}", j, review) for i in range(PROJECTS) for j in range(ARCHIVES)))
        conn = http.client.HTTPConnection(host, timeout=20)
        data = dict(title="benchmark", findings=[dict(title=f"item {i}", severity="medium",
                   rule_id="A02-02", evidence="e" * 16000) for i in range(32)])
        results = {}
        results["cli_startup"] = measure(32, lambda _: subprocess.run(
            [BINARY, "--version"], env=env, check=True, stdout=subprocess.DEVNULL))
        results["report_import_512KB"] = measure(20, lambda i: call(
            "import", connection=conn, project="p0", data=data | {"title": f"import {i}"}))
        results["project_history"] = measure(30, lambda _: call("project", connection=conn, project="p0"))
        results["dashboard_14400_archives"] = measure(30, lambda _: call("dashboard", connection=conn))
        with sqlite3.connect(state / "rustscope.sqlite") as db:
            has_rollup = db.execute("SELECT 1 FROM sqlite_master WHERE name='members_by_user'").fetchone()
            if has_rollup:
                query = """SELECT COUNT(*) FROM members m JOIN header_reviews h ON h.project=m.project
                           WHERE m.user=? AND m.role='owner'"""
                results["sqlite_archive_query"] = measure(30, lambda _: db.execute(query, ("benchmark",)).fetchone())
            else:
                query = "SELECT id, data FROM header_reviews WHERE project=? ORDER BY assessed_at DESC, id DESC"
                results["sqlite_archive_query"] = measure(30, lambda _: [
                    db.execute(query, (f"p{i}",)).fetchall() for i in range(PROJECTS)])
        call("save_profile", name="mock", key=None, edit=False, settings=dict(
            provider="openai-compatible", endpoint=endpoint, model="bench", timeout_seconds=5,
            max_output_tokens=1000, temperature=None))
        refs = [call("import", project="p0", data=dict(title=f"analysis {i}", findings=[
            dict(title="Finding", severity="medium", rule_id="A02-02", evidence=f"fixture {i}")
        ]))["report"] for i in range(24)]
        def analyze(i):
            return call("analyze", project="p0", report=refs[i], profile="mock", model=None,
                        destination=endpoint, regenerate=False, allow_error=True)
        results["mock_analysis_zero_delay"] = measure(16, analyze)
        mock.delay = .15
        def timed_analysis(i):
            began = time.perf_counter()
            result = analyze(i)
            return "error" not in result, (time.perf_counter() - began) * 1000
        start = time.perf_counter()
        with ThreadPoolExecutor(max_workers=8) as pool:
            batch = list(pool.map(timed_analysis, range(16, 24)))
        successes = sorted(latency for success, latency in batch if success)
        results["parallel_eight_150ms_mock"] = dict(
            wall_ms=round((time.perf_counter() - start) * 1000, 3), completed=len(successes),
            median_ms=round(statistics.median(successes), 3),
            p95_ms=round(successes[math.ceil(len(successes) * .95) - 1], 3))
        conn.request("GET", "/app.js", headers={"Accept-Encoding": "gzip"})
        asset = conn.getresponse()
        assert asset.status == 200
        results["app_js_transfer_bytes"] = len(asset.read())
        mock.delay = 0
        results["server_peak_memory_KiB"] = int(next(
            row.split()[1] for row in Path(f"/proc/{proc.pid}/status").read_text().splitlines()
            if row.startswith("VmHWM:")))
        print(json.dumps(results, indent=2))
    finally:
        proc.send_signal(signal.SIGINT)
        proc.wait(timeout=8)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as root, http.server.ThreadingHTTPServer(("127.0.0.1", 0), Mock) as mock:
        mock.delay = 0
        mock.reply = json.dumps({"choices": [{"message": {"content": json.dumps(dict(
            executive_summary="Summary", limitations="Limited evidence", findings=[
                dict(finding=1, risk_explanation="Risk", recommended_remediation="Review the baseline")
            ]
        ))}}]}).encode()
        thread = threading.Thread(target=mock.serve_forever)
        thread.start()
        try:
            run(Path(root) / "state", mock)
        finally:
            mock.shutdown()
            thread.join()
