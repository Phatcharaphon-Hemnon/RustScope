"""Small, offline benchmark for the local evidence workbench CLI.

Run with ``python tests/workbench_benchmark.py [path-to-rustscope]``.  The
benchmark uses a temporary ``RUSTSCOPE_STATE`` directory and only the checked
in release bundles; it never contacts a network endpoint.
"""

from __future__ import annotations

import argparse
import json
import math
import os
from pathlib import Path
import statistics
import subprocess
import tempfile
import time


def percentile(samples: list[float], fraction: float) -> float:
    ordered = sorted(samples)
    return ordered[math.ceil(len(ordered) * fraction) - 1]


def timings(command: list[str], env: dict[str, str], samples: int = 30) -> dict[str, float]:
    values: list[float] = []
    for _ in range(samples):
        started = time.perf_counter()
        completed = subprocess.run(command, env=env, check=True,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   text=True)
        if not completed.stdout.strip():
            raise RuntimeError(f"CLI returned no JSON for {' '.join(command)}")
        json.loads(completed.stdout)
        values.append((time.perf_counter() - started) * 1000)
    return {"median_ms": round(statistics.median(values), 3),
            "p95_ms": round(percentile(values, 0.95), 3)}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    default_binary = Path(__file__).resolve().parents[1] / "target" / "debug" / "rustscope"
    if os.name == "nt":
        default_binary = default_binary.with_suffix(".exe")
    parser.add_argument("binary", nargs="?", type=Path, default=default_binary)
    args = parser.parse_args()
    binary = args.binary.resolve()
    if not binary.is_file():
        raise SystemExit(f"RustScope binary not found: {binary} (build it before running this script)")

    root = Path(__file__).resolve().parents[1]
    bundles = [root / "examples" / "release-41.json", root / "examples" / "release-42.json"]
    with tempfile.TemporaryDirectory(prefix="rustscope-workbench-") as state:
        env = dict(os.environ, RUSTSCOPE_STATE=state)
        seeded: list[dict] = []
        for index in range(50):
            result = subprocess.run(
                [str(binary), "check", "--bundle", str(bundles[index % 2]),
                 "--format", "json", "--save"],
                env=env, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True,
            )
            seeded.append(json.loads(result.stdout))

        report_command = [str(binary), "report", "latest", "--format", "json"]
        history_command = [str(binary), "history", "--search", "accounts-https", "--format", "json"]
        report_timing = timings(report_command, env)
        history_timing = timings(history_command, env)

        latest = json.loads(subprocess.run(
            report_command, env=env, check=True, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True).stdout)
        history = json.loads(subprocess.run(
            history_command, env=env, check=True, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True).stdout)
        if latest != seeded[-1]:
            raise AssertionError("report latest does not match the final saved check")
        if history.get("total") != 50 or len(history.get("history", [])) != 50:
            raise AssertionError(f"expected 50 matching history entries: {history.get('total')}")
        if any(entry.get("build_id") not in {"41", "42"} for entry in history["history"]):
            raise AssertionError("history contains an unexpected build")

        print(json.dumps({
            "binary": str(binary),
            "profile": "debug",
            "seeded_releases": 50,
            "verified": {"latest_matches_last_check": True,
                         "history_accounts_https_entries": 50},
            "report_latest": report_timing,
            "history_search_accounts_https": history_timing,
        }, indent=2))


if __name__ == "__main__":
    main()
