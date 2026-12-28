# RustScope

RustScope checks a website’s HTTPS response and compares it with earlier runs. You can run a check in the terminal, review it in the browser, and see which fixes held up in the next build.

## Check your site

[Install RustScope](docs/INSTALL.md), then open the local workbench.

```sh
rustscope viz
```

Enter an HTTPS URL you control and click **Run check**. You don’t need an account, an evidence file, or an AI model.

Use Overview, Findings, Fixes and Compare to review a build. Expand **More** for Site, Coverage, Timeline and Reports. HARDCORE provides optional local review.

Prefer the terminal? Replace the example URL with yours.

```sh
rustscope check https://example.org/
rustscope viz
```

The first command saves the result. The second opens the latest report. Both interfaces use the same local history and review decisions.

## What can a URL tell you?

RustScope sends one GET request. It doesn’t follow redirects, crawl the site, or send attack payloads. Each row below covers one specific control within an [OWASP Top 10 category](https://top10.owasp.org/2025/).

| Category | What RustScope checks | Evidence needed |
| --- | --- | --- |
| A02 Security Misconfiguration | Does the HSTS header tell browsers to require HTTPS for at least a year? | URL |
| A04 Cryptographic Failures | Did the server certificate pass validation? | URL |
| A07 Authentication Failures | Did every cookie set by this response have the `Secure` flag? | URL, if the response sets cookies |
| A01 Broken Access Control | Did a role get the expected access to a route? | Application test |
| A05 Injection | Did the tested SQL query bind its parameters? | Application test and SQLx metadata |
| A09 Security Logging and Alerting Failures | Did the sign-in produce the expected audit event? | Application test and audit log |

**Not assessed** means RustScope lacks enough evidence to decide. For example, if the response sets no cookies, RustScope can’t tell whether your session cookie is secure. Missing or stale evidence never counts as a fix.

## Try all six checks locally

The [demo app](examples/demo-app/main.rs) generates its own test evidence. From the repository root, with [Rust and a C toolchain](docs/INSTALL.md#install-from-source-with-cargo), Python 3, and OpenSSL installed, run these commands. Use `python3` if that’s your Python command. On Windows, close any workbench running from this checkout before rebuilding.

```sh
cargo build --locked --bin rustscope --example demo-app
python examples/demo-app/run.py
cargo run --locked -- viz target/evidence-demo/after.json --baseline target/evidence-demo/before.json
```

Compare builds 41 and 42. Look for three outcomes in build 42.

- **Verified fixed** — the HSTS lifetime now meets the one-year minimum.
- **Still failing** — a cookie still lacks `Secure`.
- **Not assessed** — the audit evidence comes from build 41, so the comparison marks it `not_comparable`.

The runner saves both reports, the comparison, next actions, JUnit XML, and a short build summary under `target/evidence-demo`. The [CI recipe](docs/DEVELOPMENT.md#run-the-two-build-demo) shows how to collect evidence from your own application tests.

## Guides

- [Run checks and compare builds](docs/CHECKS.md) covers evidence, privacy, exports, and CI.
- [CLI reference](docs/CLI.md) lists commands for the terminal and workbench.
- [Accounts and projects](docs/PROJECTS.md) explains how to import reports, share results, and configure optional AI guidance.
- [Installation](docs/INSTALL.md) covers downloads, upgrades, and migration from Docker.
- [Automation](AGENTS.md) covers JSON output, exit codes, and scripts.
- [Development](docs/DEVELOPMENT.md) links to tests, [architecture](docs/ARCHITECTURE.md), and [benchmarks](docs/PERFORMANCE.md).
- [Archive](docs/ARCHIVE.md) identifies earlier designs and sample reports.
