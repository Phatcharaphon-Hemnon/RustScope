"""Cross-process contract for one open workbench, the CLI, and a restart."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import urllib.request
import urllib.parse
from contextlib import contextmanager

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / ("target/debug/rustscope.exe" if os.name == "nt" else "target/debug/rustscope")
EXAMPLES = ROOT / "examples"


def cli(*args):
    out = subprocess.run([BIN, *args], stdin=subprocess.DEVNULL, capture_output=True,
                         timeout=30, env=env)
    assert out.returncode == 0, (args, out.stderr)
    return out.stdout.decode("utf-8")


@contextmanager
def viz():
    p = subprocess.Popen([BIN, "viz", "--port", "0", "--no-open"],
                         stdout=subprocess.PIPE, text=True, env=env)
    try:
        url = p.stdout.readline().strip()
        assert url.startswith("http://127.0.0.1:"), url
        origin = "http://" + urllib.parse.urlparse(url).netloc

        def api(action, **fields):
            req = urllib.request.Request(url + "action", json.dumps(dict(action=action, **fields)).encode(),
                                         {"Content-Type": "application/json", "Origin": origin})
            with urllib.request.urlopen(req, timeout=15) as response:
                return json.load(response)
        yield api
    finally:
        p.terminate()
        p.wait(timeout=10)


def test_agent_run_identity(folder):
    bundle = EXAMPLES / "release-41.json"
    args = ["check", "--bundle", bundle, "--include-run-id"]
    ordinary = json.loads(cli("check", "--bundle", bundle, "--format", "json"))
    assert "run_id" not in ordinary
    assert json.loads(cli(*args, "--format", "json")) == dict(ordinary, run_id=None)
    invalid = subprocess.run([BIN, *args, "--save"], capture_output=True, timeout=30, env=env)
    assert invalid.returncode == 2 and not invalid.stdout and b"--format json" in invalid.stderr
    assert not json.loads(cli("history", "--format", "json"))["history"]
    with viz() as api:
        saved = subprocess.run([BIN, *args, "--save", "--format", "json", "--fail-on", "fail"],
                               capture_output=True, timeout=30, env=env)
        assert saved.returncode == 1, saved.stderr
        document = folder / "agent.json"
        document.write_bytes(saved.stdout)
        result = json.loads(saved.stdout)
        run_id = result.pop("run_id")
        assert isinstance(run_id, str) and run_id and run_id.encode() in saved.stderr
        other = api("check", bundle=json.loads((EXAMPLES / "release-42.json").read_text()))
        assert other["id"] != run_id
        assert json.loads(cli("report", run_id, "--format", "json")) == result
        assert json.loads(cli("next", document, "--format", "json"))
        assert json.loads(cli("diff", document, other["id"], "--format", "json")) == other["diff"]


def test():
    before = EXAMPLES / "release-41.json"
    after = EXAMPLES / "release-42.json"
    first = json.loads(cli("check", "--bundle", before, "--save", "--format", "json"))
    with viz() as api:
        view = api("view")
        assert view["result"] == first
        assert view["id"] == json.loads(cli("history", "--format", "json"))["history"][0]["id"]
        second = api("check", bundle=json.loads(after.read_text()), fail_on="incomplete")
        independent = json.loads(cli("check", "--bundle", after, "--format", "json"))

        def decisions(report):
            return {c["id"]: (c["verdict"], c["reason"]) for c in report["checks"]}

        assert decisions(independent) == decisions(second["result"])
        assert second["result"]["gate"]["triggered"]
        assert second["diff"]["counts"]["verified_fixed"] == 10
        assert json.loads(cli("report", "latest", "--format", "json")) == second["result"]
        assert json.loads(cli("diff", "previous", "latest", "--format", "json")) == second["diff"]
        key = "A02-02/accounts-https"
        change = next(row for row in second["diff"]["changes"] if row["id"] == key)
        for side, report in (("before", first), ("after", independent)):
            saved = next(c for c in report["checks"] if c["id"] == key)
            assert change[side]["observed"] == saved["observed"]
        api("review", id=second["id"], check_ids=[key], decision="confirmed", author="Web", rationale="Review accounts")
        rows = json.loads(cli("findings", "--decision", "confirmed", "--search", "Review accounts", "--format", "json"))
        assert [row["id"] for row in rows] == [key], rows
        cli("review", key, "--decision", "awaiting_verification", "--author", "CLI", "--rationale", "Wait for build")
        current = api("view")
        assert current["reviews"][key][-1]["author"] == "CLI"
        assert current["version"] != second["version"]
        assert current["lifecycle"][key]["status"] == "persistent"
        for fmt in ["json", "csv", "html", "markdown", "junit"]:
            exported = api("export", id=current["id"], format=fmt)["content"]
            assert exported == cli("export", "--format", fmt), fmt
        api("policy", settings={"mode": "standard", "fail_on": "incomplete"})
        assert json.loads(cli("policy", "--format", "json"))["fail_on"] == "incomplete"
        cli("policy", "--fail-on", "fail")
        assert api("policy")["fail_on"] == "fail"
        cli("check", "--bundle", before, "--save", "--format", "json")
        assert api("view")["result"] == first
    with viz() as api:
        assert api("view", id=current["id"])["reviews"][key][-1]["author"] == "CLI"



def test_selected_run_stays_pinned():
    before = EXAMPLES / "release-41.json"
    with viz() as api:
        cli("check", "--bundle", before, "--save")
        first = api("view")
        key = "A02-02/accounts-https"
        cli("check", "--bundle", EXAMPLES / "release-42.json", "--save")
        second = api("view")
        assert first["id"] != second["id"]
        reviewed = api("review", id=first["id"], check_ids=[key], decision="confirmed",
                       author="Web", rationale="Review first run")
        assert reviewed["review_run_id"] == reviewed["id"] == first["id"]
        assert key not in api("view", id=second["id"])["reviews"]
        exported = api("export", id=first["id"], check_ids=[key], format="csv")["content"]
        assert exported.count(key) == 1
        for command in ["coverage", "timeline"]:
            assert api(command, id=first["id"]) == json.loads(
                cli(command, first["id"], "--format", "json")
            )
        assert first["coverage"] == api("coverage", result=first["result"])
        for view in [first, second]:
            coverage_ids = [check_id for row in view["coverage"]["rows"] for check_id in row["check_ids"]]
            assert len(coverage_ids) == len(set(coverage_ids))
            assert set(coverage_ids) == {check["id"] for check in view["result"]["checks"]}

if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as state:
        env = dict(os.environ, RUSTSCOPE_STATE=state)
        test_agent_run_identity(Path(state))
        test()
        test_selected_run_stays_pinned()
    print("Live CLI / viz checks, reports, history, comparisons, triage, exports, settings and restart passed")
