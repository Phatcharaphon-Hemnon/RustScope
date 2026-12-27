# Run checks and compare builds

Start with a URL to see what a visitor’s browser receives. Add test results from your application when you need to check what happened on the server.

## Check one HTTPS response

Replace the example with a URL you control. Keep secrets out of the URL.

```sh
rustscope check https://example.org/
rustscope viz
```

RustScope makes one GET with a 15-second timeout. A timeout exits with code 2 before producing a report. It skips redirects and retries. If the server redirects, you see the redirect response. To check the destination, enter its URL separately.

| Check | Pass condition | When evidence is missing |
| --- | --- | --- |
| A04 Certificate | Certificate validation succeeds | A rejected certificate fails A04 and prevents the response checks |
| A02 Strict Transport Security (HSTS) | `max-age` is at least 31,536,000 seconds | Missing, malformed or conflicting HSTS fails on a validated response. No response leaves the check unassessed |
| A07 Cookies | Every cookie set in this response has `Secure` | No cookies means **Not assessed** |

The capture records the exact response status, a coarse media kind, and whether the server sent a redirect or an error. Only the returned headers inform media classification. If the HTTPS connection exposes a parseable leaf certificate, the capture includes its expiry as a Unix timestamp in seconds and the number of whole days remaining. The advisory appears below 30 days. Missing metadata reads as unknown. The negotiated certificate validation verdict is independent of the expiry advisory.

The report also includes sanitized response policy facts. `absent` means the response lacked that field, and `unavailable` means there was no validated response. `malformed` and `conflicting` record ambiguity in the observed syntax. `observed` records recognizable values. These policy facts supplement the existing HSTS, certificate validation and Secure cookie checks.

| Policy | Facts and limits |
| --- | --- |
| HSTS | Lifetime in seconds and separate `includeSubDomains` and `preload` flags. The preload flag records a token in the header. |
| CSP | Counts of recognizable enforcement and report-only policies, with separate allowlisted directive names. Source text and effective browser policy are outside this observation. |
| Framing | A recognizable `X-Frame-Options` value and separate enforcement and report-only `frame-ancestors` presence. |
| Content types | Whether the returned field contains the recognized `nosniff` token. |
| Permissions | Whether `Permissions-Policy` appears. |
| Referrer | The last recognized referrer policy token, including in a fallback list. |
| Cache | Recognized flag directives and numeric `max-age` and `s-maxage`. A recognized field-list qualifier records only its presence. Effective caching depends on the client and deployment. |
| Cookies | Total `Set-Cookie` fields and counts of Secure, HttpOnly, explicit SameSite, SameSite=None without Secure, and unreadable fields. Unreadable fields cannot contribute known flags. With no cookies, the control is **Not assessed**. |

The capture retains these facts for the returned response. Raw paths, queries, response bodies, header values, and cookie identifiers and values stay out of saved URL checks.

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

The [two-build demo](../README.md#try-all-six-checks-locally) shows how to generate a bundle without writing JSON by hand. The [demo app](../examples/demo-app/main.rs) tests a role’s access, runs a parameterized SQLite query, and records a sign-in event. The binding check covers the executed order lookup in this fixture. Other queries need their own evidence. The [runner](../examples/demo-app/run.py) adds one local HTTPS response per build. Its temporary certificate authority applies only to the loopback fixtures.

For your own deployment, have the test job export sanitized observations. Pair them with a URL from **the same build**. RustScope relies on the build identity your job supplies.

```sh
rustscope check https://example.org/ --bundle build.json --format json --fail-on incomplete --junit checks.xml
```

Use [release 42](../examples/release-42.json) as a version 1 bundle example. The table shows what each bundle rule needs. Some rules check more than their URL counterparts.

A complete observation can establish a failure. For example, an empty audit window covering the completed sign-in shows that the required event was missing. An incomplete window leaves that question open. RustScope labels `insufficient_evidence` as **Not assessed**.

| Check and source | Pass | Fail | Not assessed |
| --- | --- | --- | --- |
| A01-01 bundle | Configuration and CI both match the route and role policy, including an expected denial | Either decision contradicts policy | URL alone, different route or missing assertion |
| A02-02 HTTPS response | HSTS max-age reaches 31,536,000 seconds by default | A shorter lifetime or missing, malformed or conflicting HSTS on a validated response | No validated response |
| A04-URL HTTPS certificate | Certificate validates for this endpoint | Certificate rejected | A timeout alone cannot establish rejection |
| A04-04 bundle | Valid certificate and TLS minimum meets policy | TLS minimum below policy or invalid certificate | Timed-out capture |
| A05-01 bundle | SQLx call site uses bound parameters and CI confirms binding | Explicitly unbound query or failed assertion | Missing call site |
| A07-URL HTTPS cookies | All visible cookies have Secure | Any visible cookie lacks Secure | No cookies visible |
| A07-07 bundle | Secure, HttpOnly and SameSite match policy and both session lifetimes are within the limit | Any flag differs or either lifetime exceeds the limit | Missing session metadata |
| A09-01 bundle | One correlated sign-in event in the complete window has the expected outcome | Completed sign-in with no matching event in a complete window | Stale build or incomplete window |

1. Set the project, environment, revision, and build ID. Declare every expected control, even when its capture failed.
2. Match each observation to a control by `rule_id` and `resource`. Use stable resource aliases, a unique `ref`, the revision and build ID, and a `complete` flag.
3. For repeated captures, include integer `captured_at` timestamps with a single latest observation. An optional `setting` from the same revision can identify a shared fix.

Omit `captured_at` for a single untimed observation. When present, it must be a signed 64-bit JSON integer. A null, string or fractional value rejects the bundle. A tie for latest or an untimed repeat leaves the control unassessed.

For incomplete evidence, follow the collection instructions in the finding. They can name missing fields from the rule schema. Collect those fields for the same resource and build, then rerun the check. An empty list of missing fields can still mean the capture is stale or incomplete.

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

HARDCORE checks for stale or missing captures and conflicting HSTS configuration. Omit `--local-model` to run those checks without contacting a model. For advice, replace `MODEL` with an installed Ollama model ID. RustScope sends indexed rule summaries, known reason codes, generic remediation, and compatible comparison labels to `http://127.0.0.1:11434` by default. The resource names, origins, raw evidence, observations, and imported prose stay in RustScope. Set `RUSTSCOPE_OLLAMA_URL` to another numeric loopback URL if needed.

Model advice has a five-second deadline. Invalid replies and timeouts set `review.status` to `unavailable`. The report links any advice to the corresponding check IDs. Rust determines verdicts, comparisons, suggested actions, and CI exit codes from the evidence.

## Coverage limits

Each verdict covers the specific control tested. A clean report can still have gaps. RustScope keeps historical findings for A03, A06, A08, and A10 readable and excludes them from active coverage and new guidance. See [architecture](ARCHITECTURE.md) for details.
