"""Benchmark offline history in debug, or HTTPS checks and history on Linux in release."""

from __future__ import annotations

import argparse
import json
import math
import os
from pathlib import Path
import platform
import queue
import runpy
import ssl
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

from url_check import FixtureServer, Website


ROOT = Path(__file__).resolve().parents[1]
SAMPLES = 30
WARMUPS = 3


def percentile(samples: list[float], fraction: float) -> float:
    ordered = sorted(samples)
    return ordered[math.ceil(len(ordered) * fraction) - 1]


def timings(command: list[str], env: dict[str, str], samples: int = 30) -> dict[str, float]:
    values: list[float] = []
    for _ in range(samples):
        started = time.perf_counter()
        read_json(command, env)
        values.append((time.perf_counter() - started) * 1000)
    return summary(values)


def read_json(command, env):
    completed = subprocess.run(command, env=env, check=True, capture_output=True, timeout=30)
    return json.loads(completed.stdout)


def summary(values):
    return {"median_ms": round(statistics.median(values), 3),
            "p95_ms": round(percentile(values, 0.95), 3)}


def seed_history(binary, env):
    bundles = [ROOT / "examples" / f"release-{build}.json" for build in (41, 42)]
    return [
        read_json([binary, "check", "--bundle", bundles[index % 2], "--format", "json", "--save"], env)
        for index in range(50)
    ]


def history_commands(binary):
    return ([binary, "report", "latest", "--format", "json"],
            [binary, "history", "--search", "accounts-https", "--format", "json"])


def verify_history(seeded, latest, history):
    assert latest == seeded[-1], "report latest does not match the final saved check"
    assert history["total"] == len(history["history"]) == 50
    assert all(entry["build_id"] in {"41", "42"} for entry in history["history"])


def benchmark_debug(binary):
    with tempfile.TemporaryDirectory(prefix="rustscope-workbench-") as state:
        env = dict(os.environ, RUSTSCOPE_STATE=state)
        seeded = seed_history(binary, env)
        report, history = history_commands(binary)
        report_timing = timings(report, env)
        history_timing = timings(history, env)
        verify_history(seeded, read_json(report, env), read_json(history, env))
        return {
            "binary": str(binary),
            "profile": "debug",
            "seeded_releases": 50,
            "verified": {"latest_matches_last_check": True,
                         "history_accounts_https_entries": 50},
            "report_latest": report_timing,
            "history_search_accounts_https": history_timing,
        }


def capture_http_json(url):
    with urllib.request.urlopen(url, timeout=10) as response:
        return json.load(response)


def workbench_idle(binary, env, selected):
    before = time.perf_counter()
    with subprocess.Popen([binary, "viz", "--no-open", "--port", "0"], env=env,
                          stdout=subprocess.PIPE, text=True) as process:
        ready = queue.Queue(maxsize=1)
        reader = threading.Thread(target=lambda: ready.put(process.stdout.readline()))
        reader.start()
        try:
            url = ready.get(timeout=30).strip()
            assert url.startswith("http://127.0.0.1:"), "Workbench did not start on loopback"
            startup_ms = round((time.perf_counter() - before) * 1000, 3)
            reopened = [
                capture_http_json(url + "history/" + item["id"])
                for item in selected
            ]
            time.sleep(30)
            with Path(f"/proc/{process.pid}/status").open() as status:
                rss = next(int(line.split()[1]) * 1024 for line in status if line.startswith("VmRSS:"))
            return startup_ms, rss, reopened
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            reader.join()


def test_benchmark_contract(result, request_counts, expected, reopened, history_requests):
    assert result["sample_count"] >= 30
    assert request_counts == [1] * (result["sample_count"] + WARMUPS)
    assert len({item["id"] for item in expected}) == 50
    assert [item["id"] for item in reopened] == [item["id"] for item in expected]
    assert all(view["result"]["build_id"] == row["build_id"] for view, row in zip(reopened, expected))
    assert history_requests == 0, "Opening workbench history contacted the fixture"


def benchmark_release(binary, server, ca, environment):
    with tempfile.TemporaryDirectory(prefix="rustscope-release-bench-") as directory:
        scratch = Path(directory)
        env = dict(os.environ, RUSTSCOPE_TEST_CA_PEM=str(ca))
        url = f"https://127.0.0.1:{server.server_port}/"
        command = [binary, "check", url, "--format", "json"]
        first_result = []
        request_counts = []
        for index in range(SAMPLES + WARMUPS):
            env["RUSTSCOPE_STATE"] = str(scratch / f"capture-{index}")
            visits = len(server.visits)
            before = time.perf_counter()
            result = read_json(command, env)
            elapsed = (time.perf_counter() - before) * 1000
            assert result["source"]["status_code"] == 200
            request_counts.append(len(server.visits) - visits)
            if index >= WARMUPS:
                first_result.append(elapsed)

        visits = len(server.visits)
        env["RUSTSCOPE_STATE"] = str(scratch / "history")
        # Keep one URL capture in this history to exercise reopening URL runs as well.
        read_json(command, env)
        assert len(server.visits) == visits + 1
        visits += 1
        seeded = seed_history(binary, env)
        report, history = history_commands(binary)
        timings(history, env, WARMUPS)
        history_timing = timings(history, env, SAMPLES)
        metadata = read_json(history, env)
        verify_history(seeded, read_json(report, env), metadata)
        selected = metadata["history"]
        all_history = read_json([binary, "history", "--format", "json"], env)
        url_only = [row for row in all_history["history"] if row["id"] not in {i["id"] for i in selected}]
        # The default page holds 50 rows. Fetch the oldest entry explicitly.
        if not url_only:
            url_only = read_json([binary, "history", "--offset", "50", "--format", "json"], env)["history"]
        assert len(url_only) == 1
        startup, rss, reopened = workbench_idle(binary, env, [*selected, *url_only])
        assert reopened[-1]["id"] == url_only[0]["id"]
        first = summary(first_result)
        results = {
            "binary": str(binary),
            "profile": "release",
            "sample_count": SAMPLES,
            "warmup_count": WARMUPS,
            "environment": environment,
            "first_result_ms": first,
            "history_p95_ms": history_timing["p95_ms"],
            "history_search_ms": history_timing,
            "workbench_cold_start_ms": startup,
            "idle_rss_bytes": rss,
            "targets": {"first_result_p95_under_2000_ms": first["p95_ms"] < 2000,
                        "idle_rss_under_50_mib": rss < 50 * 1024 * 1024},
        }
        test_benchmark_contract(results, request_counts, selected, reopened[:-1], len(server.visits) - visits)
        return results


def release_pair(binary, baseline):
    if sys.platform != "linux":
        raise SystemExit("The release benchmark measures Linux process RSS through /proc")
    cpu = next((line.partition(":")[2].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                if line.startswith("model name")), platform.machine())
    environment = {"system": platform.platform(), "cpu": cpu, "logical_cpus": os.cpu_count(),
                   "python": platform.python_version(), "ssl": ssl.OPENSSL_VERSION}
    test_pki = runpy.run_path(str(ROOT / "examples" / "demo-app" / "run.py"))["test_pki"]
    with tempfile.TemporaryDirectory(prefix="rustscope-bench-fixture-") as directory:
        fixture = Path(directory)
        ca = test_pki(fixture)
        with FixtureServer(("127.0.0.1", 0), Website) as server:
            server.visits = []
            server.connections = 0
            server.response = (200, [("Content-Type", "text/html"),
                                     ("Strict-Transport-Security", "max-age=31536000"),
                                     ("Set-Cookie", "fixture=example; Secure; HttpOnly")])
            server.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server.tls.load_cert_chain(fixture / "server.pem", fixture / "server.key")
            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            try:
                previous = benchmark_release(baseline, server, ca, environment) if baseline else None
                result = benchmark_release(binary, server, ca, environment)
                if previous is not None:
                    result["baseline"] = previous
                return result
            finally:
                server.shutdown()
                worker.join()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", nargs="?", type=Path)
    parser.add_argument("--profile", choices=["debug", "release"], default="debug")
    parser.add_argument("--baseline", type=Path, help="Baseline release binary on the same Linux host")
    args = parser.parse_args()
    if args.baseline and args.profile != "release":
        parser.error("--baseline requires --profile release")
    suffix = ".exe" if os.name == "nt" else ""
    binary = (args.binary or ROOT / "target" / args.profile / f"rustscope{suffix}").resolve()
    baseline = args.baseline.resolve() if args.baseline else None
    for path in (binary, baseline):
        if path is not None and not path.is_file():
            raise SystemExit(f"RustScope binary not found: {path} (build it before running this script)")
    results = benchmark_debug(binary) if args.profile == "debug" else release_pair(binary, baseline)
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
