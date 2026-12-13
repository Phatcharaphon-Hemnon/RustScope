# RustScope

RustScope assesses owner-approved web resources and release evidence, produces English reports, and compares rescans. It uses Rust, Axum, Tokio, reqwest, scraper, Askama and SQLx/SQLite. All eight automated checks run inside the application. The offline demo requires no target website, advisory service or ZAP installation.

## Run with Docker

With Git, Docker, and Docker Compose installed, clone the repository and run this command from its root. The app uses the checked-in stylesheet and an embedded SQLite database.

```sh
docker compose up --build -d
```

1. Open **http://localhost:3100** and select **Create account**. Choose a username and a password of at least 12 characters and up to 256 bytes. RustScope signs you in automatically.
2. Enter a **Target URL** and project name. Publish the verification file with the displayed code, then select **Confirm Site Control**. Select **Run Assessment** and wait for the report. Use **Print / Save PDF** to open the full report.

View logs with `docker compose logs -f`. Stop with `docker compose down`. The named volume retains accounts, the SQLite database, and its encryption key. Run one RustScope instance per volume. After changing the code, rerun `docker compose up --build -d` to rebuild and restart with the same state.

### Publish to Docker Hub

1. Create a `rustscope` repository in your Docker Hub namespace and generate a Docker Hub access token with write access. [Docker Hub access tokens](https://docs.docker.com/security/access-tokens/)
2. In GitHub repository settings under **Secrets and variables → Actions**, set `DOCKERHUB_USERNAME` as a repository variable and `DOCKERHUB_TOKEN` as a repository secret.
3. Open **Actions → Docker Hub image → Run workflow** and select `main`. Subsequent pushes to `main` also build and publish. With the username unset, the workflow only builds.

The workflow publishes `DOCKERHUB_USERNAME/rustscope:latest` and `DOCKERHUB_USERNAME/rustscope:sha-<full-commit>` for Linux x86-64.

## Start from a clean checkout

Use Linux, a current stable Rust toolchain with Cargo, a C toolchain, and Python 3 for the demo. The verified build used rustc 1.99.1. The first build needs access to crates.io. After fetching the locked dependencies, builds and tests can run with Cargo’s `--offline` flag.

```sh
cargo run --locked
```

Open **http://localhost:3100**, choose **Create account**, and create an account with a username and password. RustScope signs you in automatically. On later visits, use **Sign in** with the same credentials. Each account starts with access to its own projects and can receive viewer or reviewer access from another project’s owner.

Existing accounts can sign in with their current credentials. To provision an account from the terminal, run `cargo run --locked -- account USER`. The command prints its generated password once.

Set `RUSTSCOPE_STATE` to select the private state directory (default `./state`) and `RUSTSCOPE_PORT` to change the port. `RUSTSCOPE_BIND` sets the listening IPv4 address and defaults to `127.0.0.1`. The HTTP host allowlist accepts `localhost` and `127.0.0.1` on the configured port. Run one server per state directory. Keep the SQLite database and its mode-0600 encryption key together in a protected backup with the account files. Losing the key prevents URL recovery.

## Update the interface styles

Edit the Askama files in `templates/` or the Tailwind rules in `frontend/tailwind.css`. Install the [Tailwind CSS v4.1.18 standalone CLI](https://github.com/tailwindlabs/tailwindcss/releases/tag/v4.1.18) for your platform and make it available as `tailwindcss`. From the repository root, regenerate the checked-in stylesheet and rebuild the app.

```sh
tailwindcss -i frontend/tailwind.css -o templates/style.css --minify
cargo build --locked
```

Askama includes the compiled CSS in each page. The normal Cargo build and the running server require only the committed stylesheet.

## Reproduce the four-round demo

```sh
python3 tests/demo.py --rounds-dir /tmp/rustscope-rounds
```

This starts a temporary instance on loopback, creates three accounts, exercises the HTML form endpoints, and saves four English HTML reports. The built-in fixtures supply HTTP evidence in memory and never contact the illustrative hosts. The app uses the production evaluator, queue, database and comparison logic. A separate Rust test also fetches all four responses over a real isolated loopback HTTP connection.

| Round | Evidence for the same A04-02 form | Comparison |
|---|---|---|
| issue | HTML declares an HTTP destination | New finding |
| forbidden | HTTP 403 prevents observation | Not comparable. The finding stays open |
| persistent | The form still declares an HTTP destination | Persistent finding |
| fixed | The same form and all its submit destinations resolve to HTTPS | Verified fixed |

The test runner enables `RUSTSCOPE_DEMO=1` for its temporary instance and submits the demo fixtures directly. The regular web form creates URL projects. Open **View sample report (PDF)** on the Projects page to see an example.

The two sample PDFs show why a 403 cannot close the issue and what evidence finally closed it. Other findings, including the unchanged package risks, have independent outcomes. [403 report](examples/reports/forbidden.pdf) · [Verified fix report](examples/reports/fixed.pdf)

## Header Review

Open a project you own and select **Header Review**. **Browser Capture** opens by default. Connect the RustScope Recorder using the instructions on the page, start a capture, and use the project tab that opens. Return to RustScope, choose **Stop & Review**, then choose **Save Report** to add it to **Capture History**.

Build the desktop recorder from the repository root with `python3 extension/build.py`.

- **Firefox** · Open `about:debugging`, select **This Firefox → Load Temporary Add-on**, then open `target/browser-extension/firefox/manifest.json`. Firefox unloads temporary add-ons on restart.
- **Chrome** · Open `chrome://extensions`, enable **Developer mode**, choose **Load unpacked**, and select `target/browser-extension/chrome`.

On **Browser Capture**, open **RustScope Recorder** from the browser toolbar, choose **Connect**, and grant access to the displayed project site. Choose **Start Capture** in RustScope. The recorder observes the project tab from its first page load. It reviews the exact stored Project URL by default. Enable **Include API paths on this origin** to include URLs on the same scheme, hostname, and port.

Capture lasts up to 5 minutes, 500 entries, or 512 KiB. **Cancel** discards the recording. Closing the project tab stops capture and opens a preview. Closing Header Review stops recording and disconnects the recorder. Browser permissions may hide some requests, including requests with a URL or initiator on another host. Missing headers or context can result in insufficient evidence.

Use **Paste Headers** to review a response manually. In your browser’s Network panel, select the request whose URL matches the saved **Project URL**. If the page redirects, select the original request. Paste its HTTP status and response headers, using one field per line, including repeated fields. Choose **Review Headers** to evaluate the submitted text and context without outbound HTTP or DNS requests. Header Review is available while the project shows **Site Control Pending**. Live Assessment requires separate site control confirmation.

| Rule | OWASP mapping | When it applies and what it checks |
|---|---|---|
| A02-01 · File type | A02 Security Misconfiguration | Designated downloads. Checks `X-Content-Type-Options: nosniff`. |
| A02-02 · HTTPS enforcement | A02 Security Misconfiguration | HTTPS responses. Checks HSTS for a positive `max-age`. |
| X02-01 · Content Security Policy | A02 Security Misconfiguration | HTML or XHTML. Checks enforced script source lists for wildcard or scheme-wide allowances, including the `default-src` fallback. Multiple policies apply together. Report-only policies do not enforce restrictions. |
| A02-05 · Page framing | A02 Security Misconfiguration | HTML or XHTML. Checks enforced CSP `frame-ancestors` first and falls back to `X-Frame-Options` when the complete submission establishes that the CSP directive is absent. |
| X07-01 · Cookie attributes | A07 Authentication Failures | Each `Set-Cookie` field. Checks `SameSite=None` without `Secure`. Cookies you designate by name also receive session checks for HTTPS, `Secure`, `HttpOnly`, and an explicit valid `SameSite` value. |
| X02-02 · Referrer policy | A02 Security Misconfiguration | Checks the last recognized `Referrer-Policy` value for full URL disclosure across origins. |
| A02-06 · Data caching | A02 Security Misconfiguration | Responses you mark sensitive or authenticated. Checks for explicit shared caching. `private` restricts shared caching but still allows private storage. `no-store` prohibits both. |

Include `Content-Type` for the two HTML checks. Mark the supported headers complete only if you checked the original response and included every supported field present. Omitted headers in a partial submission produce insufficient evidence where their absence would affect the decision. Leave sensitivity as **Unknown** when you cannot establish it. Replace cookie values with placeholders before pasting and list session cookie names separated by spaces. Reports show field numbers and attribute observations without cookie names or values.

The report labels results **User-provided evidence** and counts rules with a pass or finding out of seven available rules. Use **Print / Save PDF** to retain a copy. In the browser print dialog, choose **A4** and turn off **Headers and footers** (usually under **More settings**) to omit the browser’s URL and timestamp. The report is readable with background graphics disabled. Project owners can reopen successful reviews from **Capture History**. RustScope saves the redacted target, status, time, and sanitized outcomes. These reports stay outside Live Assessment history, comparisons, and verified-fix workflows.

**Import HAR** is also available for recordings exported from a browser’s Network panel. It accepts up to 8 MiB and 1,000 entries. Previously saved HAR reports remain available in **Capture History**, with their response results and skip reasons.

## Live collection and evidence review

For a live scan, verify the project with the challenge file or publish the displayed challenge as a DNS TXT record. DNS verification uses the server’s configured resolver. Both methods authorize only the project’s configured scope and expiry.

1. Create a live project with an approved HTTP(S) base URL and an expiry of 1–30 days. Place the displayed challenge at the specified path and verify control. A paired HTTP-to-HTTPS scope requires the challenge on both origins. Use public, non-sensitive project, account, release and resource labels.
2. Select the exact resource, release and environment. Set the minimum HSTS age, designated-download flag, expected password form ID and cross-origin SRI policy as applicable. Paste the release’s Cargo.lock if available (256 KiB maximum). Preview lists applicable rules and missing inputs. An absent or malformed lockfile produces insufficient evidence.
3. Only the owner can submit scans and assign existing accounts as viewers or reviewers. A reviewer or owner can append an E decision to a completed or partially completed scan. The reviewer chooses a rule, disposition and rationale, then supplies a document reference, document contents or a CI record.
4. Confirm provenance and release applicability against the original evidence. Document inputs become SHA-256 fingerprints immediately. Keep the originals under the project’s own retention policy. CI inputs retain a constrained summary and a fingerprint. Each review references the immutable scan and release and records the authenticated reviewer and server timestamp. A later review adds a row. Machine findings remain available for comparison.

A supported CI record has this shape. Use the actual build commit and timestamp in Unix seconds. The report flags environment or release links that need confirmation.

```json
{"case_id":"ACL-01","commit":"abc1234","environment":"test","expected":"deny","actual":"deny","timestamp":1700000000}
```

Supported environments are `test`, `staging` and `production`. Supported comparison values are `allow`, `deny`, `pass`, `fail`, `enabled` and `disabled`. Other policy evidence can use the document-fingerprint workflow. Readers can open reports only inside their assigned projects. Opening a report records an audit event.

## Rule coverage

The catalog has six requirements in each of ten OWASP categories. All 60 ID, method, name, evidence and remediation rows were compared with the supplied Thai brief. The catalog contains 18 A, 6 S and 36 E requirements. Eight A rules are automated. Ten more A rules and all six S rules are planned. All 36 E rules have a human-review workflow. The coverage table distinguishes executed automation, assessable outcomes and catalog totals. [Canonical catalog](src/catalog.tsv)

| Rule | Implemented decision |
|---|---|
| A02-01 | Check nosniff on a designated download |
| A02-02 | Validate HSTS syntax and minimum lifetime for a configured HTTPS host |
| A03-01 | Match resolved crates.io versions against active vulnerability advisories |
| A03-02 | Identify applicable unmaintained notices and aggregate duplicate package observations |
| A04-01 | Check the final document scheme for an HTML password form |
| A04-02 | Resolve form actions and submitter overrides against the document and base URL |
| A04-03 | Identify HTTP script declarations in HTTPS HTML |
| A08-04 | Check integrity metadata syntax on policy-covered cross-origin script declarations |

X03-01 appears on the **Extensions** coverage row. It compares JavaScript library
versions declared in script URL paths and filenames with the offline Retire.js
snapshot. A comparable declaration outside all known affected ranges passes
for that declaration. Missing declarations and versions that cannot be compared
yield insufficient evidence. [Extension catalog](src/extensions.tsv)

The bundled RustSec snapshot is dated **2026-11-20**, revision `f291af9b1cc0d21dfcea1709d6b037963cef262b`. The report identifies the snapshot used. Updating it is a deliberate rebuild with the supplied generator and tests. [Snapshot provenance and licensing](fixtures/advisories/README.md)

## Verification

```sh
cargo fmt --check
cargo check --locked
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked evaluation:: -- --nocapture
cargo build --locked
python3 tests/demo.py --rounds-dir /tmp/rustscope-rounds
```

Formatting, compilation and strict Clippy passed. **29 Rust tests passed**. The HTTP acceptance test verified the four A04-02 transitions, project and report isolation, viewer/reviewer permissions, CSRF rejection, retry deduplication, omission of simulated secrets from SQLite and reports, and preservation of machine evidence after review. Rust tests also exercised restart recovery, key loss, out-of-scope redirects, ambiguous form identities and environment changes. The missing-URL and missing-lockfile case produced **zero false closures across five open findings**. Chromium printed the English reports to A4 PDF.

The evaluation fixtures cover six hand-labelled target scenarios across eight canonical rules and X03-01. The evaluation test prints each rule’s precision, recall, confusion counts and insufficient-evidence count for these fixtures. [Evaluation fixtures](fixtures/evaluation) · [Scoring code](src/evaluation.rs)

## Agent assignments

Root owned the manifest and lockfile, routes, authentication, worker integration, fixtures, end-to-end acceptance, and final handoff. Each worker below was dispatched with an explicit model selection. The runtime returned these task-path identifiers and did not expose a separate field confirming the serving model.

| Returned agent ID | Selected model | Work delivered |
|---|---|---|
| /root/architecture | gpt-6.2-astra | Catalog, domain contracts and rescan comparison |
| /root/security_review | gpt-6.2-astra | Verified scope, bounded collector, redirect regressions and independent closure/privacy review |
| /root/web_checks | gpt-6.2-sol | Six HTTP/HTML checks, redaction and semantic item identities |
| /root/dependency_checks | gpt-6.2-sol | Two dependency rules, real offline snapshot, generator and version fixtures |
| /root/storage_worker | gpt-6.2-sol | Scoped SQLite persistence, queue recovery, audit events, append-only reviews and encrypted operational URLs |
| /root/ui_reports | gpt-6.2-sol | Project pages, preflight, reports, comparison, review forms and print layout |

## Operating limits

- The web service binds to loopback and lets local users register accounts. Sessions expire after one hour and on process restart. The worker handles one job at a time.
- Collection uses explicit public IPv4 destinations, simple query-free paths, up to four GET requests, 12 seconds overall per collection and 512 KiB per response. HTTP ownership challenges depend on the integrity of the network path. The production collector was exercised with isolated fixtures, without scanning a third-party site.
- The checks inspect server-rendered evidence. JavaScript execution, actual browser loading of scripts, digest verification against fetched script bytes, and vulnerability reachability require separate evidence. RustSec coverage is bounded by the pinned snapshot, supported crates.io sources and supported version semantics. Prerelease-only input yields insufficient evidence.
- Cross-round matching requires the same approved target, comparable policy, environment, rule version and resource identity. Missing resources and ambiguous forms can remain unresolved until comparable evidence becomes available.
- The human workflow was exercised with synthetic accounts. Inter-reviewer agreement and mean time for a human to identify the repair location remain unmeasured. Those metrics require independent reviewers working from the same release evidence and timed report-reading sessions.
