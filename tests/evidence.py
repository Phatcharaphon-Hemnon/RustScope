"""Exercise the headless binary, local review protocol, and viz with disposable files."""

import json
import os
import runpy
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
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
        self.server.requests.append(summaries)
        reply = {"advice": [
            {"index": item["index"], "advice": "The model claims it is fixed."} for item in summaries
        ]}
        case = self.server.reply_case
        if case == "unknown":
            reply["advice"][-1]["index"] = 999
        if case == "duplicate":
            reply["advice"][-1]["index"] = reply["advice"][0]["index"]
        if case == "timeout":
            time.sleep(7)
        content = "{" if case == "malformed" else json.dumps(reply)
        try:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps({"message": {"content": content}}).encode())
        except (BrokenPipeError, ConnectionResetError):
            if case != "timeout":
                raise


def test_advice_is_advisory(args, result, before, folder):
    with ThreadingHTTPServer(("127.0.0.1", 0), Model) as server:
        server.requests = []
        threading.Thread(target=server.serve_forever, daemon=True).start()
        env = {"RUSTSCOPE_OLLAMA_URL": f"http://127.0.0.1:{server.server_port}",
               "RUSTSCOPE_STATE": str(folder / "advice-state")}
        try:
            options = [*args, "--fail-on", "incomplete"]
            assert run(*options, code=1, **env) == result
            assert not server.requests
            original = folder / "advice-original.json"
            original.write_text(json.dumps(result), encoding="utf-8")
            original_diff = run("diff", before, original, "--format", "json")
            original_actions = run("next", original, "--format", "json")
            for case in ("false_fix", "unknown", "duplicate", "malformed", "timeout"):
                server.reply_case = case
                reviewed = run(*options, "--local-model", "fixture", code=1, **env)
                outcome = reviewed.pop("review")
                assert reviewed == result
                assert outcome["advisory"] is True
                assert outcome["status"] == ("completed" if case == "false_fix" else "unavailable")
                reviewed["review"] = outcome
                tested = folder / "advice-tested.json"
                tested.write_text(json.dumps(reviewed), encoding="utf-8")
                assert run("diff", before, tested, "--format", "json") == original_diff
                assert run("next", tested, "--format", "json") == original_actions
            for summaries in server.requests:
                for item in summaries:
                    assert set(item) == {"rule", "index", "category", "verdict", "reason",
                                         "remediation", "change_status", "trend"}
                    assert item["change_status"] is None and item["trend"] is None
                assert "accounts-https" not in json.dumps(summaries)
                assert "deploy/accounts.conf" not in json.dumps(summaries)
            run("check", "--bundle", ROOT / "examples/release-41.json", "--format", "json",
                "--save", **env)
            server.reply_case = "false_fix"
            with_baseline = run(*options, "--local-model", "fixture", code=1, **env)
            assert with_baseline["review"]["status"] == "completed"
            assert any(item["change_status"] == "persistent" for item in server.requests[-1])
        finally:
            server.shutdown()


def test_ci_identity(folder):
    collect_build = runpy.run_path(str(ROOT / "examples/demo-app/run.py"))["collect_build"]
    raw = folder / "app-42.json"
    template = {
        "schema_version": 1, "project": "Orders demo", "environment": "loopback",
        "revision": "evidence-demo-42", "build_id": "42",
        "controls": [{"rule_id": "A09-01", "resource": "orders-sign-in",
                      "job": "verify-signin-audit", "expected": {"outcome": "success"}}],
        "observations": [],
    }
    raw.write_text(json.dumps({**template, "revision": "wrong"}), encoding="utf-8")
    try:
        collect_build(folder, 42, None, raw)
    except ValueError as error:
        assert "revision" in str(error)
    else:
        raise AssertionError("CI accepted a mismatched revision")

    raw.write_text(json.dumps(template), encoding="utf-8")
    bundle = collect_build(folder, 42, None, raw)
    report = run("check", "--bundle", bundle, "--format", "json", "--fail-on", "incomplete", code=1)
    assert report["checks"][0]["verdict"] == "insufficient_evidence"

    raw.write_text(json.dumps({**template, "revision": "evidence-demo-41", "build_id": "41",
                              "observations": [{"rule_id": "A09-01", "resource": "orders-sign-in",
                                                "build_id": "41", "revision": "evidence-demo-41",
                                                "ref": "ci/audit-41", "complete": True,
                                                "data": {"test": {"correlation_id": "fixture",
                                                                  "timestamp": 100, "completed": True},
                                                         "audit": {"window_start": 99, "window_end": 101,
                                                                   "complete": True, "events": []}}}]}),
                   encoding="utf-8")
    prior = collect_build(folder, 41, None, raw)
    raw.write_text(json.dumps(template), encoding="utf-8")
    bundle = collect_build(folder, 42, prior, raw)
    before, after = folder / "ci-before.json", folder / "ci-after.json"
    before.write_text(json.dumps(run("check", "--bundle", prior, "--format", "json")), encoding="utf-8")
    after.write_text(json.dumps(run("check", "--bundle", bundle, "--format", "json",
                                   "--fail-on", "incomplete", code=1)), encoding="utf-8")
    changes = run("diff", before, after, "--format", "json")
    change = changes["changes"][0]
    assert change["status"] == "not_comparable"
    assert change["after"]["reason"] == "stale_capture"
    text = subprocess.check_output([BINARY, "diff", before, after], timeout=20)
    assert b"Not comparable" in text and b"Verified fixed" not in text
    assert change["after"]["observed"] is None


def test_group_provenance(actions, result, folder):
    accounts = next(item for item in actions if "A02-02/accounts-https" in item["check_ids"])
    assert accounts["basis"] == "confirmed"
    assert accounts["location"] == "deploy/accounts.conf:17"
    assert accounts["expected"]["min_max_age_seconds"] == 31536000
    assert accounts["verification"]["resource"] == "accounts-https"
    receipts = next(item for item in actions if "A02-02/receipts-https" in item["check_ids"])
    assert receipts["basis"] == "evidence_gap"
    assert receipts["action"] == "collect_evidence"
    assert receipts["verification"]["job"] == "capture-https-headers"
    assert "fresh HTTPS" in receipts["verification"]["requires"]

    original = next(check for check in result["checks"] if check["id"] == "A02-02/accounts-https")
    url_report = {**result, "source": {"kind": "https_url"}, "checks": [
        {**original, "id": f"A02-02/{name}", "resource": name, "setting_id": None,
         "setting_revision": None, "location": None}
        for name in ("endpoint-a", "endpoint-b")
    ]}
    file = folder / "synthetic-url-report.json"
    file.write_text(json.dumps(url_report), encoding="utf-8")
    url_actions = run("next", file, "--format", "json")
    assert len(url_actions) == 2
    assert all(item["basis"] == "suggested" and item["location"] is None for item in url_actions)


def test_control_decisions(folder):
    fixture = folder / "control.json"
    source = json.loads((ROOT / "examples/release-42.json").read_text())
    gap = "insufficient_evidence"

    def check(rule, verdict="pass", *, policy=None, stale=None, **fields):
        control = next(c for c in source["controls"] if c["rule_id"] == rule)
        resource = control["resource"]
        observation = next(o for o in source["observations"]
                           if (o["rule_id"], o["resource"]) == (rule, resource))
        expected = {**control["expected"], **(policy or {})}
        data = {**observation["data"], **fields}
        capture = {**observation, "data": data}
        if stale:
            capture.update(stale)
        bundle = {**source, "controls": [{**control, "expected": expected}], "observations": [capture]}
        fixture.write_text(json.dumps(bundle))
        result = run("check", "--bundle", fixture, "--format", "json")
        key = f"{rule}/{resource}"
        item = {c["id"]: c for c in result["checks"]}[key]
        reason = {"pass": "policy_satisfied", "fail": "policy_violation",
                  gap: "stale_capture" if stale else "incomplete_or_unsupported_capture"}[verdict]
        assert (item["rule_id"], item["verdict"], item["reason"]) == (rule, verdict, reason), item
        assert item["expected"] == expected and capture["ref"] in item["evidence_refs"]
        assert (item["observed"] is None) == (verdict == gap), item
        return item

    for rule in ("A01-01", "A04-04", "A05-01", "A07-07", "A09-01"):
        check(rule)
    check("A01-01", policy={"allowed": False}, configured_allowed=False, ci_observed_allowed=False)
    check("A01-01", "fail", configured_allowed=False)
    check("A01-01", "fail", ci_observed_allowed=False)
    check("A01-01", gap, ci_observed_allowed=None)
    check("A01-01", gap, route="/other")
    for suffix in ("bad directive", "includeSubDomains; includeSubDomains", "preload=value",
                   "max-age=0", "extension=bad value", 'ext="x" "y"', 'ext="unclosed',
                   'ext="trailing\\"', 'ext="line\nbreak"'):
        headers = {"strict-transport-security": f"max-age=31536000; {suffix}"}
        assert check("A02-02", "fail", headers=headers)["observed"] == {"malformed_header": True}
    for age, verdict in ((31535999, "fail"), (31536000, "pass")):
        headers = {"Strict-Transport-Security": [f'Max-Age="{age}"; includeSubDomains; ext=token']}
        assert check("A02-02", verdict, headers=headers)["observed"] == {"max_age_seconds": age}
    assert check("A02-02", "fail", headers={})["observed"] == {"header_present": False}
    check("A02-02", gap, headers=None)
    check("A04-04", "fail", min_tls="1.1")
    check("A04-04", gap, timed_out=True)
    check("A05-01", "fail", parameterized=False)
    check("A05-01", "fail", ci_assertion_passed=False)
    check("A05-01", gap, call_site=None)
    check("A07-07", "fail", http_only=False)
    check("A07-07", "fail", configured_max_age_seconds=1801)
    audit = next(o["data"]["audit"] for o in source["observations"] if o["rule_id"] == "A09-01")
    missing = check("A09-01", "fail", audit={**audit, "events": []})
    assert missing["observed"] == {"matching_event": False}
    check("A09-01", gap, audit={**audit, "events": [], "complete": False})
    check("A09-01", gap, stale={"build_id": "41"})
    check("A09-01", gap, stale={"revision": "checkout-41"})


def test_text_coverage(folder):
    env = {**os.environ, "RUSTSCOPE_STATE": str(folder / "coverage-state")}
    run("check", "--bundle", ROOT / "examples/release-42.json", "--save", "--format", "json",
        RUSTSCOPE_STATE=env["RUSTSCOPE_STATE"])
    run("review", "A02-02/accounts-https", "--decision", "confirmed", "--author", "Alice",
        "--rationale", "Checked deployment", "--format", "json", RUSTSCOPE_STATE=env["RUSTSCOPE_STATE"])

    def terminal(*args):
        output = subprocess.check_output([BINARY, *args], env=env, timeout=20).decode("utf-8")
        assert "\x1b" not in output and "missing_capture" not in output
        return output

    coverage = terminal("coverage", "latest")
    assert "Security Misconfiguration" in coverage and "Application" in coverage
    assert "No capture" in coverage
    receipts = terminal("findings", "latest", "--search", "receipts-https")
    assert "A02-02/receipts-https" in receipts and "No capture" in receipts and "Not assessed" in receipts
    reviewed = terminal("findings", "latest", "--decision", "confirmed")
    assert "A02-02/accounts-https" in reviewed and "Confirmed" in reviewed
    assert terminal("findings", "latest", "--search", "no-such-check").strip() == "No matching findings."


def test_text_priorities(folder):
    source = ROOT / "examples/release-42.json"

    def terminal(*args, code=0):
        result = subprocess.run([BINARY, *args], capture_output=True, timeout=20,
                                env=dict(os.environ, RUSTSCOPE_STATE=str(folder / "priorities")))
        assert result.returncode == code, result.stderr
        return result.stdout.decode("utf-8")

    output = terminal("check", "--bundle", source, "--fail-on", "incomplete", code=1)
    failed = output.index("Failed        A02  HTTPS headers (HSTS)    accounts-https")
    assert "Gate blocked" in output[:failed]
    assert "1 failed    1 not assessed    15 passed" in output[:failed]
    gap = output.index("Not assessed  A02  HTTPS headers (HSTS)    receipts-https")
    assert failed < output.index("Set HSTS max-age") < gap < output.index("capture-https-headers") < output.index("Passed")
    assert max(map(len, output.splitlines()[:12])) <= 80
    assert "Gate disabled" in terminal("check", "--bundle", source)
    assert "Gate satisfied" in terminal("check", "--bundle", source, "--min-severity", "high")

    bundle = json.loads(source.read_text())
    bundle["observations"] = []
    empty = folder / "uncaptured.json"
    empty.write_text(json.dumps(bundle))
    for flags, code, gate in [
        ([], 0, "Gate disabled"),
        (["--fail-on", "fail"], 0, "Gate satisfied"),
        (["--fail-on", "incomplete"], 1, "Gate blocked"),
    ]:
        missing = terminal("check", "--bundle", empty, *flags, code=code)
        assert gate in missing and missing.count("No controls evaluated") == 1
        assert "No controls evaluated" in missing[:missing.index(gate)]
        assert "all passed" not in missing.lower() and "Set HSTS" not in missing

    report = folder / "priorities.json"
    report.write_text(json.dumps(run("check", "--bundle", source, "--format", "json")))
    action = terminal("next", report, "--id", "A02-02/accounts-https")
    assert "Confirmed" in action and "deploy/accounts.conf:17" in action
    assert "Set HSTS max-age" in action and "Capture fresh HTTPS headers" in action
    assert "A02-02/accounts-https" in action and "receipts-https" not in action


def test_text_diff(folder):
    before, after = folder / "41.json", folder / "42.json"
    for build, path in [(41, before), (42, after)]:
        report = run("check", "--bundle", ROOT / f"examples/release-{build}.json", "--format", "json")
        path.write_text(json.dumps(report))

    def compare():
        return subprocess.run([BINARY, "diff", before, after], capture_output=True,
                              check=True, timeout=20).stdout.decode("utf-8")

    output = compare()
    assert output.splitlines()[1].split() == (
        "0 new 1 still failing 1 not comparable 10 verified fixed 5 unchanged".split()
    )
    assert max(map(len, output.splitlines())) <= 80
    assert "60 -> 31536000 seconds" in output
    assert output.index("Still failing") < output.index("Not comparable") < output.index("Verified fixed")
    report["checks"] = []
    after.write_text(json.dumps(report))
    assert "17 not comparable" in compare()


def test_agent_discovery(folder):
    state = folder / "agent-state"
    env = {"RUSTSCOPE_STATE": str(state)}
    for args in ([], ["--format", "text"], ["--format", "json", "--save"]):
        run("capabilities", *args, code=2, **env)
    info = run("capabilities", "--format", "json", **env)
    assert not state.exists()
    assert info["schema_version"] == 1
    assert info["version"] == subprocess.check_output([BINARY, "--version"]).decode().split()[1]
    assert info["exit_codes"] == {"0": "completed", "1": "gate_triggered", "2": "error"}
    assert set(info["verdicts"]) == {"pass", "fail", "insufficient_evidence"}
    commands = {entry["name"]: entry for entry in info["commands"]}
    assert len(info["commands"]) == 7
    assert set(commands) == {"check", "history", "report", "coverage", "findings", "next", "diff"}

    def example(name, **values):
        entry = commands[name]
        assert entry["saves"] == ("url_or_explicit_save" if name == "check" else "never")
        assert entry["argv"][0] == name
        args = [values.get(token, token) for token in entry["argv"]]
        result = run(*args, **env)
        array = name in ("next", "findings")
        assert entry["result_kind"] == ("array" if array else "object")
        assert isinstance(result, list if array else dict)
        return result

    before = example("check", BUNDLE=ROOT / "examples/release-41.json")
    bundle = ROOT / "examples/release-42.json"
    after = example("check", BUNDLE=bundle)
    assert before["run_id"] and after["run_id"] and before["run_id"] != after["run_id"]
    pinned = {"RUN": after["run_id"]}
    example("history")
    example("coverage", **pinned)
    example("findings", **pinned)
    example("next", **pinned, CHECK_ID="A02-02/accounts-https")
    example("diff", BEFORE=before["run_id"], AFTER=after["run_id"])
    report = example("report", **pinned)
    gated = run("check", "--bundle", bundle, "--format", "json", "--fail-on", "fail", code=1, **env)
    for result in (after, report, gated):
        reasons = {item["id"]: item["reason"] for item in result["checks"]}
        assert reasons["A02-02/accounts-https"] == "policy_violation"
        assert reasons["A02-02/receipts-https"] == "missing_capture"


def main(folder):
    test_agent_discovery(folder)
    test_text_diff(folder)
    test_text_priorities(folder)
    test_text_coverage(folder)
    test_control_decisions(folder)
    test_ci_identity(folder)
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
    test_group_provenance(actions, result, folder)
    bundle = json.loads(source.read_text())
    manifest, records = folder / "manifest.json", folder / "records.json"
    records.write_text(json.dumps(bundle.pop("observations")))
    manifest.write_text(json.dumps(bundle))
    assert run("bundle", "--manifest", manifest, "--evidence", records) == json.loads(source.read_text())

    test_advice_is_advisory(args, result, before, folder)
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
