#!/usr/bin/env python3
"""Capture two successive releases of the same loopback demo site."""

from __future__ import annotations

import argparse
import http.client
import http.server
import json
import os
from pathlib import Path
import queue
import ssl
import subprocess
import tempfile
import threading
from contextlib import contextmanager


HOST = "127.0.0.1"
REPO = Path(__file__).resolve().parents[2]
SUFFIX = ".exe" if os.name == "nt" else ""


def test_pki(directory):
    def openssl(*args):
        command = subprocess.run(
            ["openssl", *args], cwd=directory, capture_output=True, text=True, timeout=30
        )
        if command.returncode:
            raise RuntimeError(f"OpenSSL {args[0]} failed: {command.stderr}")

    openssl(
        "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=RustScope Demo CA",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-keyout", "ca.key", "-out", "ca.pem",
    )
    openssl(
        "req", "-new", "-newkey", "rsa:2048", "-nodes",
        "-subj", "/CN=RustScope Loopback",
        "-keyout", "server.key", "-out", "server.csr",
    )
    (directory / "server.ext").write_text(
        "[server]\n"
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        "authorityKeyIdentifier=keyid\n"
        f"subjectAltName=IP:{HOST}\n",
        encoding="ascii",
    )
    openssl(
        "x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
        "-CAcreateserial", "-days", "1", "-extfile", "server.ext", "-extensions", "server",
        "-out", "server.pem",
    )
    return directory / "ca.pem"


class Relay(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.requests += 1
        if self.path != "/":
            self.send_error(404)
            return
        upstream = http.client.HTTPConnection(HOST, self.server.backend_port, timeout=5)
        try:
            upstream.request("GET", "/")
            response = upstream.getresponse()
            body = response.read()
            if response.getheader("x-rustscope-demo-build") != str(self.server.build):
                self.server.identity_mismatch = True
                self.send_error(502)
                return
            self.send_response(response.status)
            for name, value in response.getheaders():
                if name.lower() in {
                    "content-type", "strict-transport-security", "set-cookie",
                    "x-rustscope-demo-build",
                }:
                    self.send_header(name, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        finally:
            upstream.close()

    def log_message(self, *_args):
        pass


@contextmanager
def https_server(directory):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(directory / "server.pem", directory / "server.key")
    with http.server.ThreadingHTTPServer((HOST, 0), Relay) as server:
        server.requests = 0
        server.identity_mismatch = False
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


@contextmanager
def app_server(binary, build, bundle):
    args = [binary, str(build), bundle]
    with subprocess.Popen(args, stdout=subprocess.PIPE, text=True) as process:
        ready = queue.Queue(maxsize=1)
        reader = threading.Thread(target=lambda: ready.put(process.stdout.readline()))
        reader.start()
        try:
            try:
                address = ready.get(timeout=30).strip()
            except queue.Empty as error:
                raise RuntimeError(f"Build {build} startup timed out") from error
            host, separator, port = address.partition(":")
            if host != HOST or not separator or not port.isdecimal():
                raise RuntimeError(f"Build {build} failed to announce a loopback port")
            yield int(port)
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            reader.join()


def rustscope_json(binary, args, output, env, expected_code=0):
    with output.open("wb") as stream:
        completed = subprocess.run([binary, *args], env=env, stdout=stream, timeout=30)
    if completed.returncode != expected_code:
        raise RuntimeError(
            f"{args[0]} returned {completed.returncode}, expected {expected_code}; see {output}"
        )
    return json.loads(output.read_text(encoding="utf-8"))


def require_equal(observed, expected, detail):
    if observed != expected:
        raise RuntimeError(f"{detail}: expected {expected!r}, got {observed!r}")


def read_build(bundle: Path, build: int) -> dict:
    data = json.loads(bundle.read_text(encoding="utf-8"))
    expected = {
        "schema_version": 1, "project": "Orders demo", "environment": "loopback",
        "revision": f"evidence-demo-{build}", "build_id": str(build),
    }
    for field, value in expected.items():
        if data.get(field) != value:
            raise ValueError(f"Build {build} manifest has a mismatched {field}")
    return data


def collect_build(output: Path, build: int, previous: Path | None, bundle: Path) -> Path:
    data = read_build(bundle, build)
    control_keys = {(item["rule_id"], item["resource"]) for item in data["controls"]}
    observations = {}
    for item in data["observations"]:
        key = (item["rule_id"], item["resource"])
        if key not in control_keys or key in observations:
            raise ValueError(f"Build {build} contains ambiguous or undeclared evidence")
        observations[key] = item
    if previous is not None:
        # Reproduce a CI retry that selects the prior build's audit export.
        prior = read_build(previous, build - 1)
        key = ("A09-01", "orders-sign-in")
        if key in control_keys:
            observations.pop(key, None)
            audit = next(
                (item for item in prior["observations"]
                 if (item["rule_id"], item["resource"]) == key),
                None,
            )
            if audit is not None:
                observations[key] = audit
    # Preserve source identities. The Rust evaluator labels records from another build stale.
    data["observations"] = list(observations.values())
    path = output / f"build-{build}-bundle.json"
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return path


def run(output, target):
    binary = target / f"rustscope{SUFFIX}"
    app = target / "examples" / f"demo-app{SUFFIX}"
    for executable in [binary, app]:
        if not executable.is_file():
            raise FileNotFoundError(
                f"Missing {executable}; run cargo build --locked --bin rustscope --example demo-app"
            )

    output.mkdir(parents=True, exist_ok=True)
    before = output / "before.json"
    after = output / "after.json"
    env = {**os.environ, "RUSTSCOPE_STATE": str(output / "state")}
    reports = []
    with tempfile.TemporaryDirectory(prefix="rustscope-demo-") as temp:
        directory = Path(temp)
        env["RUSTSCOPE_TEST_CA_PEM"] = str(test_pki(directory))
        with https_server(directory) as server:
            url = f"https://{HOST}:{server.server_port}/"
            previous = None
            for build, result in [(41, before), (42, after)]:
                generated = directory / f"app-{build}.json"
                with app_server(app, build, generated) as backend_port:
                    bundle = collect_build(output, build, previous, generated)
                    server.backend_port = backend_port
                    server.build = build
                    requests = server.requests
                    report = rustscope_json(
                        binary,
                        ["check", url, "--bundle", bundle, "--format", "json",
                         "--fail-on", "incomplete", "--junit", output / f"build-{build}.xml"],
                        result, env, expected_code=1,
                    )
                    require_equal(server.requests - requests, 1, f"Build {build} HTTPS GET count")
                    require_equal(server.identity_mismatch, False, "Response deployment identity")
                    require_equal(report["build_id"], str(build), "Result build")
                    by_rule = {item["id"].split("/")[0]: item["verdict"] for item in report["checks"]}
                    for rule in ("A01-01", "A05-01"):
                        require_equal(by_rule[rule], "pass", f"Build {build} {rule}")
                    require_equal(
                        by_rule["A09-01"],
                        "fail" if build == 41 else "insufficient_evidence",
                        f"Build {build} A09-01",
                    )
                    previous = bundle
                    reports.append(report)
    diff = rustscope_json(
        binary, ["diff", before, after, "--format", "json"], output / "diff.json", env
    )
    by_rule = {item["id"].split("/")[0]: item for item in diff["changes"]}
    for rule, status in [
        ("A02-02", "verified_fixed"), ("A07-URL", "persistent"), ("A09-01", "not_comparable"),
    ]:
        require_equal(by_rule[rule]["status"], status, rule)
        print(f"{by_rule[rule]['id']}  {status}")
    rustscope_json(
        binary, ["next", after, "--format", "json"], output / "next.json", env
    )
    summary = ["# RustScope evidence demo", ""]
    for report in reports:
        build = report["build_id"]
        summary.extend([f"## Build {build}", "", f"- CI gate: exit 1.", ""])
        for item in report["checks"]:
            verdict = "Not assessed" if item["verdict"] == "insufficient_evidence" else item["verdict"]
            summary.append(f"- `{item['rule_id']}` — {verdict} (`{item['reason']}`).")
        summary.append("")
    summary.extend(["## Comparison", ""])
    for rule in ("A02-02", "A07-URL", "A09-01"):
        summary.append(f"- `{rule}` — `{by_rule[rule]['status']}`.")
    (output / "summary.md").write_text("\n".join(summary) + "\n", encoding="utf-8")
    print(f"Saved reports and JUnit XML to {output}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=REPO / "target" / "evidence-demo")
    parser.add_argument("--target", type=Path, default=REPO / "target" / "debug")
    args = parser.parse_args()
    run(args.output.resolve(), args.target.resolve())


if __name__ == "__main__":
    main()
