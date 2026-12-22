# Test RustScope locally

Run commands from the repository root. The full suite uses Linux, stable Rust, a C toolchain, Python 3, and OpenSSL. On Windows, close any workbench running from `target/debug` before rebuilding. Windows locks the executable while it runs.

## Build and check the Rust code

```sh
cargo fmt --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo build --locked --bin rustscope --example demo-app
cargo test --locked
```

## Reproduce the Linux integration tests

The [Evidence demo workflow](../.github/workflows/evidence-demo.yml) runs on Ubuntu for pushes to `codex/rustscope-evidence-engine`, pull requests that touch the listed paths, and manual runs. The integration tests use temporary state and loopback fixtures. The CLI test needs a pseudoterminal.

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

The [demo runner](../examples/demo-app/run.py) saves JSON reports, test bundles, a comparison, and JUnit XML in `target/evidence-demo`. CI uploads the JSON and XML as the `evidence-demo` artifact. [Open the comparison](../README.md#try-all-six-checks-locally) or browse the demo’s isolated history in PowerShell.

```powershell
$env:RUSTSCOPE_STATE = "$PWD/target/evidence-demo/state"
cargo run --locked -- viz
```

Use a fresh terminal afterward to return to your regular state directory.

## Exercise the browser

The optional [browser test](../tests/workbench_browser.cjs) needs Node.js, `playwright-core`, and Chromium. Set `CHROMIUM_PATH` to the executable. If Node can’t resolve `playwright-core`, set `PLAYWRIGHT_PATH` to the module’s absolute path.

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
