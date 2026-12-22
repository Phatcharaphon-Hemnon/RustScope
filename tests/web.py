"""Exercise the optional localhost Web Application against a mock provider."""
import gzip
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import select
import signal
import sqlite3
import subprocess
import tempfile
import threading
import time

from cli import API_KEY, BINARY, MODEL, PRIVATE, MockProvider, command


def run(state, provider):
    env = dict(os.environ, RUSTSCOPE_STATE=str(state),
               RUSTSCOPE_WEB_PROVIDER_ORIGINS=f"http://127.0.0.1:{provider.server_port}")
    owner = subprocess.check_output([BINARY, "account", "owner"], text=True, env=env).strip()
    viewer = subprocess.check_output([BINARY, "account", "viewer"], text=True, env=env).strip()
    process = subprocess.Popen([BINARY, "webapp", "--port", "0"], text=True,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    try:
        assert select.select([process.stdout], [], [], 12)[0], "No web startup message"
        workbench = process.stdout.readline().strip()
        origin = workbench.rsplit("/", 2)[0]
        assert origin.startswith("http://127.0.0.1:"), origin
        host = origin.removeprefix("http://")
        port = host.rsplit(":", 1)[1]
        proofs = {}

        def call(action=None, *, cookie=None, expected=200, site=origin, authority=None, path="/api", **fields):
            conn = http.client.HTTPConnection(host, timeout=10)
            try:
                headers = {"Host": authority or host}
                if cookie:
                    headers["Cookie"] = cookie
                    if cookie in proofs:
                        headers["X-RustScope-Session"] = proofs[cookie]
                if action is None:
                    conn.request("GET", path, headers=headers)
                else:
                    headers.update({"Origin": site, "Content-Type": "application/json"})
                    conn.request("POST", path, json.dumps(dict(action=action, **fields)), headers)
                response = conn.getresponse()
                data = response.read()
                assert response.status == expected, (action, response.status, data)
                assert API_KEY.encode() not in data
                if response.status == 200:
                    assert response.headers["Cache-Control"] == "no-store"
                return (json.loads(data) if action else data), response.headers
            finally:
                conn.close()

        for path, expected in (("/projects", b"AI Analysis"), ("/app.js", b"async function api"), ("/app.css", b"color-scheme")):
            asset, headers = call(path=path)
            assert expected in asset
            assert "frame-ancestors 'self'" in headers["Content-Security-Policy"]
        conn = http.client.HTTPConnection(host, timeout=10)
        conn.request("GET", "/app.js", headers={"Accept-Encoding":"gzip"})
        compressed = conn.getresponse()
        assert compressed.headers["Content-Encoding"] == "gzip"
        assert b"async function api" in gzip.decompress(compressed.read())
        conn.close()
        call(path="/projects", authority="untrusted.example", expected=403)
        call("ticket", path="/api/cli", id="0" * 32, expected=401)
        call("login", user="owner", password=owner, site="https://other.example", expected=403)
        call("dashboard", expected=401)
        call("login", user="owner", password="incorrect", expected=401)
        session, headers = call("login", user="owner", password=owner)
        cookie = headers["Set-Cookie"].split(";")[0]
        call("dashboard", cookie=cookie, expected=401)
        proofs[cookie] = session["session_proof"]
        assert "HttpOnly" in headers["Set-Cookie"] and "SameSite=Strict" in headers["Set-Cookie"]
        session, headers = call("login", user="viewer", password=viewer)
        viewer_cookie = headers["Set-Cookie"].split(";")[0]
        proofs[viewer_cookie] = session["session_proof"]
        subprocess.run([BINARY, "account", "while-running"], capture_output=True, env=env, check=True)
        call("create", cookie=cookie, project="workspace", site="https://untrusted.example", expected=403)
        call("create", cookie=cookie, project="workspace")
        call("rename", cookie=cookie, project="workspace", name="Audit workspace")
        assert "Audit workspace" in command(env, ["ls"], user="owner", password=owner)
        call("project", cookie=viewer_cookie, project="workspace", expected=400)
        call("member", cookie=cookie, project="workspace", user="viewer", role="reviewer")
        call("member", cookie=viewer_cookie, project="workspace", user="viewer", role="viewer", expected=400)
        report = {"title": PRIVATE, "findings": [
            {"title": "Excluded A03", "severity": "critical", "rule_id": "A03-01", "category": "security_headers"},
            {"title": "HSTS finding", "severity": "medium", "evidence": PRIVATE, "rule_id": "A02-02"},
            {"title": "Excluded A06", "category": "A06:2025"},
            {"title": "Excluded A08", "category": "Software or Data Integrity Failures"},
            {"title": "Excluded A10", "rule_id": "A10-02"},
            {"title": "Unclassified", "rule_id": "other-rule"}
        ]}
        call("import", cookie=viewer_cookie, project="workspace", data=report, expected=400)
        imported, _ = call("import", cookie=cookie, project="workspace", data=report)
        ref = imported["report"]
        archived, _ = call("report", cookie=viewer_cookie, project="workspace", report=ref)
        assert archived["existing_findings"][1]["supporting_evidence"] == PRIVATE
        assert archived["existing_findings"][1]["recorded_severity"] == "medium"
        assert archived["coverage"]["in_scope_findings"] == 1
        assert archived["coverage"]["out_of_scope_findings"] == 4
        assert archived["coverage"]["unclassified_findings"] == 1
        assert [item["id"] for item in archived["supported_categories"]] == ["A01", "A02", "A04", "A05", "A07", "A09"]
        assert archived["ai_guidance"] is None

        endpoint = env["RUSTSCOPE_WEB_PROVIDER_ORIGINS"] + "/v1"
        settings = dict(provider="openai-compatible", endpoint=endpoint, model=MODEL,
                        timeout_seconds=5, max_output_tokens=1000, temperature=0.2)
        call("save_profile", cookie=cookie, name="local", settings=settings, key=API_KEY, edit=False)
        call("save_profile", cookie=cookie, name="local", settings={**settings, "max_output_tokens": 1200},
             key=None, edit=True)
        call("save_profile", cookie=cookie, name="blocked", settings={**settings, "endpoint": "https://unapproved.invalid"},
             key=API_KEY, edit=False)
        before = len(provider.requests)
        call("models", cookie=cookie, name="blocked", expected=400)
        assert before == len(provider.requests)
        call("use_profile", cookie=cookie, name="local")
        catalog, _ = call("models", cookie=cookie, name="local", test=True)
        assert MODEL in catalog["models"]
        call("models", cookie=viewer_cookie, name="local", expected=400)
        assert call("profiles", cookie=viewer_cookie)[0] == []
        call("remove_profile", cookie=viewer_cookie, name="local", expected=400)

        analysis = dict(project="workspace", report=ref, profile="local", model="override-model",
                        destination=endpoint, regenerate=False)
        call("analyze", cookie=viewer_cookie, **analysis, expected=400)
        call("analyze", cookie=cookie, **(analysis | {"destination": "https://wrong.invalid"}), expected=400)
        generated, _ = call("analyze", cookie=cookie, **analysis)
        assert generated["existing_findings"] == archived["existing_findings"]
        assert generated["ai_guidance"]["model"] == "override-model"
        assert call("import", cookie=cookie, project="workspace", data=generated)[0]["report"] == ref
        assert PRIVATE not in json.dumps(provider.requests[-1][2])
        payload = json.loads(provider.requests[-1][2]["messages"][1]["content"])
        assert [item["finding"] for item in payload] == [2]
        assert [item["owasp_category"] for item in payload] == ["A02"]
        assert [item["finding"] for item in generated["ai_guidance"]["guidance"]["findings"]] == [2]
        assert provider.requests[-1][2]["max_tokens"] == 1200
        assert len(provider.requests) == before + 1
        assert call("analyze", cookie=cookie, **analysis)[0] == generated
        assert len(provider.requests) == before + 1
        provider.mode = "excluded"
        rejected, _ = call("analyze", cookie=cookie, **(analysis | {"regenerate": True}), expected=400)
        assert "unknown finding references" in rejected["error"]
        assert call("report", cookie=viewer_cookie, project="workspace", report=ref)[0] == generated
        dashboard, _ = call("dashboard", cookie=cookie)
        assert dashboard["reports"] == 1 and dashboard["recent"][0][:2] == ["workspace", ref]
        assert dashboard["supported_categories"] == archived["supported_categories"]
        assert any(profile["name"] == "local" and profile["is_default"] for profile in dashboard["profiles"])
        assert API_KEY.encode() not in (state / "rustscope.sqlite").read_bytes()
        def wait_for(job, terminal=("completed", "failed", "cancelled")):
            for _ in range(70):
                status, _ = call("job", cookie=cookie, id=job)
                if status["phase"] in terminal:
                    return status
                time.sleep(.04)
            raise AssertionError("Job did not reach expected phase")

        before = len(provider.requests)
        provider.mode = "blocked"
        provider.gate = threading.Event()
        pending = analysis | {"background": True, "regenerate": True}
        try:
            job = json.loads(command(env, ["ai", "workspace", ref, "-r", "--model", "override-model",
                                          "--background", "--port", port],
                                     (("Regenerate saved guidance? [y/N] ", "y"),),
                                     user="owner", password=owner))["job"]
            duplicate = call("analyze", cookie=cookie, **pending)[0]["job"]
            assert job == duplicate
            assert call("jobs", cookie=cookie)[0][0]["id"] == job
            assert call("jobs", cookie=viewer_cookie)[0] == []
            call("job", cookie=viewer_cookie, id=job, expected=400)
            call("cancel_job", cookie=viewer_cookie, id=job, expected=400)
            for _ in range(30):
                if len(provider.requests) > before:
                    break
                time.sleep(.01)
            assert len(provider.requests) == before + 1
            command(env, ["job", "cancel", job, "--port", port], user="owner", password=owner)
            assert wait_for(job)["phase"] == "cancelled"
            assert call("report", cookie=cookie, project="workspace", report=ref)[0] == generated
        finally:
            provider.gate.set()

        provider.mode = "stream"
        stream = pending | {"model": "stream-model"}
        job = call("analyze", cookie=cookie, **stream)[0]["job"]
        completed = wait_for(job)
        assert completed["phase"] == "completed" and completed["received_bytes"] > 0, completed
        assert json.loads(command(env, ["job", "status", job, "--port", port],
                                  user="owner", password=owner)) == completed
        latest = call("report", cookie=cookie, project="workspace", report=ref)[0]
        assert latest["ai_guidance"]["usage"] == {"input": 21, "output": 31}
        provider.mode = "truncated"
        job = call("analyze", cookie=cookie, **stream)[0]["job"]
        assert wait_for(job)["phase"] == "failed"
        assert call("report", cookie=cookie, project="workspace", report=ref)[0] == latest

        provider.mode = "retry"
        before = len(provider.requests)
        job = call("analyze", cookie=cookie, **(pending | {"model": "retry-model"}))[0]["job"]
        assert wait_for(job)["phase"] == "completed"
        assert len(provider.requests) == before + 2
        snapshot = call("report", cookie=cookie, project="workspace", report=ref)[0]
        assert snapshot["ai_guidance"]["model"] == "retry-model"

        provider.mode = "blocked"
        provider.gate = threading.Event()
        jobs = [call("analyze", cookie=cookie, **(pending | {"model": f"batch-{i}"}))[0]["job"]
                for i in range(4)]
        try:
            assert wait_for(jobs[-1], terminal=("pending",))["phase"] == "pending"
        finally:
            provider.gate.set()
        assert all(wait_for(job)["phase"] == "completed" for job in jobs)

        provider.mode = "invalid"
        count = len(provider.requests)
        cached = call("analyze", cookie=cookie, **analysis)[0]
        assert cached["ai_guidance"] == generated["ai_guidance"]
        assert len(provider.requests) == count
        stats = call("metrics", cookie=cookie)[0]["analysis"]
        assert json.loads(command(env, ["metrics", "--port", port], user="owner", password=owner))["analysis"] == stats
        assert stats["cache_hits"] >= 2 and stats["cancelled"] == 1 and stats["failed"] >= 2
        assert stats["input_tokens"] == 21 and stats["output_tokens"] == 31

        evidence = {"title": "HTTP observation", "http_responses": [
            {"status": "200", "headers": {"X-Test": ["first", "second"]}}
        ], "findings": [{"title": "Recorded", "severity": "HiGH", "category": "Security Headers"}]}
        http_report = call("import", cookie=cookie, project="workspace", data=evidence)[0]["report"]
        exported = call("report", cookie=cookie, project="workspace", report=http_report)[0]
        assert exported["coverage"]["http_statuses"] == {"200": 1}
        assert exported["coverage"]["responses_with_headers"] == 1
        assert exported["existing_findings"][0]["recorded_category"] == "security_headers"
        assert exported["existing_findings"][0]["recorded_severity"] == "high"
        only_excluded = call("import", cookie=cookie, project="workspace", data={
            "title": "Excluded only", "findings": [{"title": "Historical", "rule_id": "X03-01"}]
        })[0]["report"]
        request_count = len(provider.requests)
        call("analyze", cookie=cookie, **(analysis | {"report": only_excluded, "regenerate": True}), expected=400)
        assert len(provider.requests) == request_count
        with sqlite3.connect(state / "rustscope.sqlite") as db:
            db.executemany("INSERT INTO header_reviews(project, assessed_at, data) VALUES ('workspace', ?, ?)",
                           ((i, '{"status":200,"observations":[]}') for i in range(150)))
        page = call("project", cookie=cookie, project="workspace")[0]
        rest = call("project", cookie=cookie, project="workspace", offset=page["next"])[0]
        assert len(page["history"]) == 100 and len(rest["history"]) == 53 and rest["next"] is None
        assert len(call("project", cookie=viewer_cookie, project="workspace")[0]["history"]) == 3
        call("remove_profile", cookie=cookie, name="blocked")
        call("remove_member", cookie=cookie, project="workspace", user="viewer")
        call("report", cookie=viewer_cookie, project="workspace", report=ref, expected=400)
        call("logout", cookie=cookie)
        call("dashboard", cookie=cookie, expected=401)
    finally:
        process.send_signal(signal.SIGINT)
        _, stderr = process.communicate(timeout=8)
        assert process.returncode == 0, stderr
    assert hashlib.sha256(owner.encode()).hexdigest() in (state / "accounts" / "owner").read_text()
    subprocess.run([BINARY, "account", "after-shutdown"], capture_output=True, env=env, check=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="rustscope-web-") as directory, \
            http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockProvider) as provider:
        provider.mode = "ok"
        provider.summary = "Defensive guidance"
        provider.requests = []
        thread = threading.Thread(target=provider.serve_forever)
        thread.start()
        try:
            run(Path(directory) / "state", provider)
        finally:
            provider.shutdown()
            thread.join()
    print("Passed web startup, origin and session checks, project permissions, import and JSON export, settings, model discovery, redaction, regeneration, and shutdown.")
