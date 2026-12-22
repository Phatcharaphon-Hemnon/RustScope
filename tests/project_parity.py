"""Exercise the unified workbench's project API without a platform-specific PTY."""

import argparse
import http.client
import json
import os
from pathlib import Path
from queue import Queue
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread
from urllib.parse import urlsplit


def check_server(url):
    origin = f"{url.scheme}://{url.netloc}"
    action_path = f"{url.path}action"
    assert url.hostname == "127.0.0.1" and url.path != "/"

    def request(path, fields=None, *, expected=200, session=None, site=origin):
        connection = http.client.HTTPConnection(url.netloc, timeout=10)
        try:
            headers = {}
            if session:
                headers.update({"Cookie": session[0], "X-RustScope-Session": session[1]})
            if fields is None:
                connection.request("GET", path, headers=headers)
            else:
                headers.update({"Origin": site, "Content-Type": "application/json"})
                connection.request("POST", path, json.dumps(fields), headers=headers)
            response = connection.getresponse()
            data = response.read()
            assert response.status == expected, (path, response.status, data)
            if response.status == 200:
                assert response.headers["Cache-Control"] == "no-store"
            return data, response.headers
        finally:
            connection.close()

    def api(action, *, session=None, expected=200, **fields):
        return json.loads(request("/api", {"action": action, **fields},
                                  session=session, expected=expected)[0])

    def login(user, password):
        value, headers = request("/api", {"action": "login", "user": user, "password": password})
        assert "HttpOnly" in headers["Set-Cookie"]
        return headers["Set-Cookie"].split(";", 1)[0], json.loads(value)["session_proof"]

    workbench, headers = request(url.path)
    assert b"/projects" in workbench and "frame-src 'self'" in headers["Content-Security-Policy"]
    projects, headers = request("/projects")
    assert b"Sign in" in projects and "frame-ancestors 'self'" in headers["Content-Security-Policy"]

    password = "fixture-password-with-sufficient-length"
    create = {"action": "account", "user": "owner", "password": password}
    request("/action", create, expected=404)
    request(action_path, create, site="https://untrusted.example", expected=403)
    assert json.loads(request(action_path, create)[0]) == {"created": True}
    assert json.loads(request(action_path, {**create, "user": "reviewer"})[0]) == {"created": True}
    api("dashboard", expected=401)
    api("login", user="owner", password="wrong", expected=401)
    owner = login("owner", password)
    reviewer = login("reviewer", password)
    api("dashboard", session=(owner[0], "wrong-proof"), expected=401)

    project = {"project": "workspace"}
    api("create", session=owner, **project)
    api("project", session=reviewer, expected=400, **project)
    api("member", session=owner, **project, user="reviewer", role="reviewer")
    api("rename", session=reviewer, expected=400, **project, name="Forbidden edit")
    api("rename", session=owner, **project, name="Renamed workspace")
    assert api("dashboard", session=reviewer)["projects"] == [["workspace", "Renamed workspace", "reviewer"]]

    report = {"title": "Recorded report", "findings": [{"title": "Recorded finding", "rule_id": "A02-02"}]}
    api("import", session=reviewer, **project, data=report, expected=400)
    saved = api("import", session=owner, **project, data=report)["report"]
    read = api("report", session=reviewer, **project, report=saved)
    assert read["existing_findings"][0]["title"] == "Recorded finding"

    assert api("dashboard", session=owner)["reports"] == 1
    metrics = api("metrics", session=owner)
    assert metrics["analysis"]["database_samples"] > 0
    assert api("jobs", session=owner) == []
    request("/api/cli", {"id": "0" * 32}, expected=401)
    cli = {"user": "owner", "password": password, "command": {"action": "metrics"}}
    request("/api/cli-command", {**cli, "password": "wrong"}, expected=401)
    assert json.loads(request("/api/cli-command", cli)[0])["analysis"] == metrics["analysis"]

    bundle = json.loads((Path(__file__).resolve().parents[1] / "examples/release-42.json").read_text())
    snapshot = json.loads(request(action_path, {"action":"check", "bundle":bundle})[0])["result"]
    shared = api("import", session=owner, **project, data=snapshot)["report"]
    saved_run = api("report", session=reviewer, **project, report=shared)
    assert saved_run["assessment"] == snapshot
    assert len(saved_run["existing_findings"]) == 1
    assert api("import", session=owner, **project, data=saved_run)["report"] == shared

    api("remove_member", session=owner, **project, user="reviewer")
    api("report", session=reviewer, **project, report=saved, expected=400)
    api("logout", session=owner)
    api("dashboard", session=owner, expected=401)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    default = Path("target/debug") / ("rustscope.exe" if os.name == "nt" else "rustscope")
    parser.add_argument("binary", type=Path, default=default, nargs="?")
    args = parser.parse_args()

    with TemporaryDirectory(prefix="rustscope-project-parity-") as state:
        env = dict(os.environ, RUSTSCOPE_STATE=state, RUSTSCOPE_WEB_PROVIDER_ORIGINS="")
        process = subprocess.Popen([args.binary.resolve(), "viz", "--port", "0", "--no-open"],
                                   env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        started = Queue()
        reader = Thread(target=lambda: started.put(process.stdout.readline()), daemon=True)
        reader.start()
        try:
            url = started.get(timeout=15).strip()
            if not url:
                raise AssertionError(process.stderr.read())
            check_server(urlsplit(url))
        finally:
            if process.poll() is None:
                process.terminate()
            process.communicate(timeout=10)
            reader.join(timeout=2)
    print("Passed unified project account, role, import, and job API checks.")


if __name__ == "__main__":
    main()
