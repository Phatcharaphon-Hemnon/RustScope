"""Exercise the HTTPS command against an isolated local server."""

import json
import os
import ssl
import subprocess
import tempfile
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path


class Website(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        self.server.visits.append(self.path)
        self.send_response(302)
        self.send_header("Location", "/never-follow")
        self.send_header("Strict-Transport-Security", "max-age=60")
        self.send_header("Set-Cookie", "private_name=private_value; Secure; HttpOnly; SameSite=Lax")
        self.send_header("X-Private", "sensitive_metadata")
        self.end_headers()
        self.wfile.write(b"secret_body")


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
    key, cert = folder / "key.pem", folder / "cert.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", key, "-out", cert, "-days", "1", "-subj", "/CN=localhost",
                    "-addext", "subjectAltName=IP:127.0.0.1",
                    "-addext", "basicConstraints=critical,CA:FALSE"],
                   check=True, capture_output=True)
    state = folder / "state"
    env = dict(os.environ, RUSTSCOPE_STATE=str(state), RUSTSCOPE_TEST_CA_PEM=str(cert))
    with HTTPServer(("127.0.0.1", 0), Website) as server:
        server.visits = []
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        url = f"https://127.0.0.1:{server.server_port}/private_path"
        command = [binary, "check", url, "--format", "json"]
        checked = subprocess.run(command, capture_output=True, timeout=15, env=env, check=True)
        report = json.loads(checked.stdout)
        assert report["source"]["method"] == "GET"
        assert len(report["source"]["leaf_sha256"]) == 64
        assert report["source"]["http_version"] == "HTTP/1.0"
        assert server.visits == ["/private_path"], server.visits
        checks = {item["rule_id"]: item["verdict"] for item in report["checks"]}
        assert checks == {
            "A01-01": "insufficient_evidence", "A02-02": "fail", "A04-URL": "pass",
            "A05-01": "insufficient_evidence", "A07-URL": "pass", "A09-01": "insufficient_evidence"
        }, checks
        assert view(binary, env)["result"] == report
        browser = view(binary, env, url)
        assert browser["baseline"] == report
        assert [item["verdict"] for item in browser["result"]["checks"]] == list(checks.values())
        latest = subprocess.run([binary, "report", "latest", "--format", "json"],
                                capture_output=True, timeout=15, env=env, check=True)
        assert json.loads(latest.stdout) == browser["result"]
        untrusted = env.copy()
        del untrusted["RUSTSCOPE_TEST_CA_PEM"]
        rejected = subprocess.run(command, capture_output=True, timeout=15, env=untrusted, check=True)
        checks = {item["rule_id"]: item["verdict"] for item in json.loads(rejected.stdout)["checks"]}
        assert checks.pop("A04-URL") == "fail" and set(checks.values()) == {"insufficient_evidence"}
        assert server.visits == ["/private_path", "/private_path"]
        server.shutdown()
    failed = subprocess.run(command, capture_output=True, timeout=15, env=env)
    assert failed.returncode == 2 and not failed.stdout
    latest = view(binary, env)
    assert latest["error"] and not latest.get("result")
    text = checked.stdout + checked.stderr + failed.stderr
    for file in state.rglob("*.json"):
        text += file.read_bytes()
    for private in (b"private_path", b"private_name", b"private_value", b"sensitive_metadata", b"secret_body"):
        assert private not in text, private


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        exercise(Path(folder))
    print("Single HTTPS request, redaction, latest result, failure and history passed")
