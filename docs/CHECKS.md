# Run checks and compare builds

Start with a URL to see what a visitor’s browser receives. Add test results from your application when you need to check what happened on the server.

## Check one HTTPS response

Replace the example with a URL you control. Keep secrets out of the URL.

```sh
rustscope check https://example.org/
rustscope viz
```

RustScope makes one GET with a 15-second timeout. It skips redirects and retries. If the server redirects, you see the redirect response. To check the destination, enter its URL separately.

| Check | Pass condition | When evidence is missing |
| --- | --- | --- |
| A04 Certificate | Certificate validation succeeds | A rejected certificate fails A04 and prevents the response checks |
| A02 Strict Transport Security (HSTS) | `max-age` is at least 31,536,000 seconds | A response without HSTS fails. No response leaves the check unassessed |
| A07 Cookies | Every cookie set in this response has `Secure` | No cookies means **Not assessed** |

The report also records whether five other headers appear and counts cookies with `HttpOnly` or an explicit `SameSite`. These details describe only this response. A passing cookie check says nothing about cookies set on another page.

The saved URL observation includes the origin, a hashed endpoint identifier, status, time, and the check results. It omits the body, literal path, query, cookie names, and cookie values. A transport error leaves earlier reports available.

## Compare two runs offline

Try these commands from the repository root with [RustScope installed](INSTALL.md). Neither build needs a network connection.

```sh
rustscope check --bundle examples/release-41.json --save
rustscope check --bundle examples/release-42.json --save
rustscope diff previous latest
rustscope next latest
```

These sample files cover twelve hosts that share two HSTS settings. Build 42 fixes ten hosts. The accounts host still overrides the shared setting, and receipts lacks a fresh capture. The other five controls pass. Look at `next` to see which setting to edit and which capture to repeat.

Use `history` to find exact run IDs when newer checks have arrived. The workbench compares runs for the same project, environment, and endpoint.

| Comparison | What to do |
| --- | --- |
| `verified_fixed` | Close the earlier failure. Fresh evidence passes the same rule and policy. |
| `persistent` | Keep the issue open. The check still fails. |
| `not_comparable` | Check the policy and collect matching evidence before deciding. |

A fix needs a distinct evidence reference. If the earlier capture has a timestamp, the new one must be later. Untimed bundles need different build IDs and evidence references. A missing check or a stale capture can’t verify a fix.

## Review and export

After the offline example, record why you confirmed the accounts finding.

```sh
rustscope history
rustscope findings --verdict fail
rustscope review A02-02/accounts-https --decision confirmed --author Sam --rationale "Checked the accounts override"
rustscope report latest --format json > result.json
rustscope viz
```

Use `report` to save a full result you can reopen. Use `export` for a selection of findings in JSON, CSV, Markdown, HTML, or JUnit. See the [CLI reference](CLI.md) for filters.

URL checks and browser checks save automatically. For an offline CLI check, add `--save` or save a result later with `rustscope save result.json`. Both interfaces read `workbench.sqlite` in the state directory. RustScope also writes JSON under `url-reports`. Set `RUSTSCOPE_STATE` to use a different directory.

The workbench shows 50 history entries per page. It checks for updates every five seconds while the evidence view is visible and you’re outside an editor. If an older version stored reviews in your browser, open the saved run at the original browser origin and select **Import browser reviews**. Only matching runs and check signatures can receive those decisions.

For shared reports, see [Accounts and projects](PROJECTS.md). Use `rustscope history PROJECT` for project imports.

## Collect application evidence in CI

The [two-build demo](../README.md#try-all-six-checks-locally) shows how to generate a bundle without writing JSON by hand. The [demo app](../examples/demo-app/main.rs) tests a role’s access, runs a parameterized SQLite query, and records a sign-in event. The [runner](../examples/demo-app/run.py) adds one local HTTPS response per build. Its temporary certificate authority applies only to the loopback fixtures.

For your own deployment, have the test job export sanitized observations. Pair them with a URL from **the same build**. RustScope relies on the build identity your job supplies.

```sh
rustscope check https://example.org/ --bundle build.json --format json --fail-on incomplete --junit checks.xml
```

Use [release 42](../examples/release-42.json) as a version 1 bundle example. The table shows what each bundle rule needs. Some rules check more than their URL counterparts.

| Rule | Input from the application | RustScope checks |
| --- | --- | --- |
| A01-01 | Route, role, configured permission and CI result | Both permissions agree with the access policy |
| A02-02 | Captured HTTPS response headers | HSTS max-age meets the configured minimum |
| A04-04 | Exported TLS minimum and certificate validation result | Version and certificate satisfy policy |
| A05-01 | SQLx call-site metadata and CI assertion | Both report parameter binding for the named call site |
| A07-07 | Redacted session cookie attributes and configured lifetime | Flags, SameSite and both lifetimes match policy |
| A09-01 | Completed CI sign-in and complete audit window | The correlated event has a timestamp in the window and the expected outcome |

1. Set the project, environment, revision, and build ID. Declare every expected control, even when its capture failed.
2. Match each observation to a control by `rule_id` and `resource`. Use stable resource aliases, a unique `ref`, the revision and build ID, and a `complete` flag.
3. For repeated captures, include integer `captured_at` timestamps with a single latest observation. An optional `setting` from the same revision can identify a shared fix.

If jobs produce separate observation arrays, put the control list and build identity in a manifest and combine the files.

```sh
rustscope bundle --manifest manifest.json --evidence responses.json --evidence audit.json --output build.json
rustscope check --bundle build.json --format json --fail-on incomplete --junit checks.xml
```

Use `--fail-on fail` to block failures. Use `--fail-on incomplete` to also block gaps and runs with zero evaluated controls. Exit codes are 0 for completion under the selected policy, 1 for a blocked run with results, and 2 for an error. Add `--use-policy` to load saved defaults. See [automation guidance](../AGENTS.md).

## Optional HARDCORE review

```sh
rustscope check --bundle build.json --mode hardcore --local-model MODEL --format json
```

HARDCORE checks for stale or missing captures and conflicting HSTS configuration. Omit `--local-model` to run without AI. For advice, replace `MODEL` with an installed Ollama model ID. RustScope sends indexed rule summaries and remediation text to `http://127.0.0.1:11434` by default. Set `RUSTSCOPE_OLLAMA_URL` to another numeric loopback URL if needed.

If advice is invalid or unavailable, `review.status` becomes `unavailable`. Rust determines the verdicts and CI exit code.

## Coverage limits

Each verdict covers the specific control tested. A clean report can still have gaps. RustScope keeps historical findings for A03, A06, A08, and A10 readable and excludes them from active coverage and new guidance. See [architecture](ARCHITECTURE.md) for details.
