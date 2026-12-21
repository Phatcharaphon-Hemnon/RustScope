"""Exercise the headless binary, local review protocol, and viz with disposable files."""

import json
import os
import subprocess
import sys
import tempfile
import threading
import urllib.request
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
BINARY = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / "target/debug/rustscope"
if os.name == "nt":
    BINARY = BINARY.with_suffix(".exe")


def run(*args, code=0, **env):
    result = subprocess.run(
        [BINARY, *args], capture_output=True, stdin=subprocess.DEVNULL,
        timeout=20, env={**os.environ, **env},
    )
    assert result.returncode == code, (args, result.returncode, result.stderr)
    if code == 2:
        assert result.stderr and not result.stdout
        return
    return json.loads(result.stdout)


class Model(BaseHTTPRequestHandler):
    def do_POST(self):
        assert self.path == "/api/chat"
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        summaries = json.loads(body["messages"][1]["content"])
        for summary in summaries:
            assert set(summary) == {"rule", "index", "category", "verdict", "reason", "remediation"}
        reply = {"advice": [
            {"index": item["index"], "advice": "Review the policy."} for item in summaries
        ]}
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps({"message": {"content": json.dumps(reply)}}).encode())


def main(folder):
    source = ROOT / "examples/release-42.json"
    before, after = folder / "before.json", folder / "after.json"
    xml = folder / "checks.xml"
    before.write_text(json.dumps(run("check", "--bundle", ROOT / "examples/release-41.json",
                                     "--format", "json")))
    args = ["check", "--bundle", source, "--format", "json", "--mode", "hardcore"]
    result = run(*args, "--fail-on", "incomplete", "--junit", xml, code=1)
    after.write_text(json.dumps(result))
    assert len(ET.parse(xml).findall("testcase")) == len(result["checks"])
    assert len(result["gate"]["triggers"]) == 2
    assert not run(*args, "--min-severity", "high")["gate"]["triggered"]
    run(*args, "--fail-on", "invalid", code=2)
    changes = run("diff", before, after, "--format", "json")
    assert changes["counts"]["verified_fixed"] == 10
    actions = run("next", after, "--format", "json")
    assert {a["action"] for a in actions} == {"edit_setting", "collect_evidence"}
    bundle = json.loads(source.read_text())
    manifest, records = folder / "manifest.json", folder / "records.json"
    records.write_text(json.dumps(bundle.pop("observations")))
    manifest.write_text(json.dumps(bundle))
    assert run("bundle", "--manifest", manifest, "--evidence", records) == json.loads(source.read_text())

    with HTTPServer(("127.0.0.1", 0), Model) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        reviewed = run(*args, "--local-model", "fixture",
                       RUSTSCOPE_OLLAMA_URL=f"http://127.0.0.1:{server.server_port}")
        server.shutdown()
    assert reviewed["checks"] == result["checks"]
    assert len(reviewed["review"]["advice"]) == 2
    unavailable = run(*args, "--local-model", "fixture", RUSTSCOPE_OLLAMA_URL="https://example.invalid")
    assert unavailable["review"]["status"] == "unavailable"
    assert unavailable["checks"] == result["checks"]

    process = subprocess.Popen([BINARY, "viz", after, "--baseline", before, "--no-open","--port","0"],
                               stdout=subprocess.PIPE, text=True,env=dict(os.environ,RUSTSCOPE_STATE=str(folder / "state")))
    try:
        url = process.stdout.readline().strip()
        assert url.startswith("http://127.0.0.1:")
        with urllib.request.urlopen(url + "data", timeout=5) as response:
            view = json.load(response)
        assert view["diff"] == changes and view["actions"] == actions
    finally:
        process.terminate()
        process.wait(timeout=5)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        main(Path(directory))
    print("Evidence CLI, gates, JUnit, local review and viz passed")
