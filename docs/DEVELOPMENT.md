# Test RustScope locally

Run commands from the repository root. The full suite uses Linux, stable Rust, a C toolchain, Python 3, and OpenSSL. On Windows, close any workbench running from `target/debug` before rebuilding. Windows locks the executable while it runs.

## Build and check the Rust code

```sh
cargo fmt --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo build --locked --bin rustscope --example demo-app
cargo test --locked
```

## Build the workbench UI

The UI source lives in `ui/`. Rust embeds the checked-in `ui/dist` assets at
compile time. Node.js is needed only when rebuilding the UI, and is not required
to run RustScope. Use Node.js 22 to match CI.

```sh
cd ui
npm ci
npm run build
cd ..
git diff -- ui/dist
```

Commit the generated assets alongside UI source and lockfile changes. The
Evidence demo workflow rebuilds them on Linux and checks for differences.

## Reproduce the Linux integration tests

The [Evidence demo workflow](../.github/workflows/evidence-demo.yml) runs on Ubuntu for pushes to `codex/rustscope-evidence-engine` and `codex/rustscope-2`, pull requests that touch the listed paths, and manual runs. The integration tests use temporary state and loopback fixtures. The CLI test needs a pseudoterminal.

```sh
python3 tests/url_check.py
python3 tests/evidence.py
python3 tests/parity.py
python3 tests/project_parity.py
python3 tests/cli.py
python3 tests/web.py
python3 examples/demo-app/run.py
```

| If you changed… | Start with |
| --- | --- |
| HTTPS collection, certificate handling, or redaction | `url_check.py` |
| Verdicts, comparisons, reviews, or exports | `evidence.py` |
| Shared history or workbench actions | `parity.py` |
| Project roles, sign-in, or assessment imports | `project_parity.py` |
| Terminal prompts or background jobs | `cli.py` and `web.py` |

## Run the two-build demo

The [demo runner](../examples/demo-app/run.py) saves `before.json`, `after.json`, `diff.json`, `next.json`, build bundles, per-build JUnit XML, and `summary.md` in `target/evidence-demo`. CI uploads these files as the `evidence-demo` artifact and includes the summary in the workflow run. The comparison verifies the HSTS change, keeps the cookie flag failure open, and records the reused build 41 audit export as **Not assessed** in build 42. Both builds trigger the incomplete gate.

For another application, declare controls and job names in a v1 manifest before those jobs run. Match the project, environment, revision, and build to the deployment under test before combining the artifacts. Export a sanitized authorization assertion for the named role and route, binding evidence from the actual SQLx call site if applicable, and a sign-in test with its correlated audit window. Retain declared controls when a job produces no records. Preserve each record's original build and revision so RustScope can identify stale captures. URL-only checks work independently of this collection. [Bundle fields and supported controls](CHECKS.md)

Run `rustscope diff target/evidence-demo/before.json target/evidence-demo/after.json` in the terminal, or [open the comparison in the workbench](../README.md#try-all-six-checks-locally). To browse the demo’s isolated history in PowerShell, use the following commands.

```powershell
$env:RUSTSCOPE_STATE = "$PWD/target/evidence-demo/state"
cargo run --locked -- viz
```

Use a fresh terminal afterward to return to your regular state directory.

## Exercise the browser

The [browser test](../tests/workbench_browser.cjs) runs in Linux CI and checks rendered button heights, icon sizes, keyboard navigation and shared report behavior. Run `npm --prefix ui ci` from the repository root to install the pinned Playwright driver. Set `CHROMIUM_PATH` to a Chrome or Chromium executable and keep OpenSSL on `PATH` for the loopback TLS fixture. To use a separate driver, set `PLAYWRIGHT_PATH` to its absolute module path.

```sh
node tests/workbench_browser.cjs
```

## Test the installer

```sh
cargo build --release --locked
bash tests/install-linux.sh target/release/rustscope
```

The installer tests use mock release downloads and check that upgrades and uninstalls preserve data. The [release workflow](../.github/workflows/release.yml) tests native installers and publishes binaries and checksums for version tags.

See [architecture](ARCHITECTURE.md) for the code behind each workflow and [performance](PERFORMANCE.md) for the benchmark setup and results.
