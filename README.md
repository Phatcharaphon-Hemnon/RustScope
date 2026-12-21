# RustScope

RustScope reviews one HTTPS response, checks application evidence offline, and imports existing security reports. Rust determines the verdicts. Local model review is optional.

## Check a URL and review the latest report

```sh
cargo run --locked -- check https://example.org/
cargo run --locked -- viz
```

Use an HTTPS URL you control. RustScope makes one GET with a 15-second timeout, without redirects, retries, crawling, or active probes. It checks certificate validation (A04), a one-year HSTS minimum (A02), and Secure on cookies set by this response (A07). It also records five other header presence indicators and counts HttpOnly and explicit SameSite attributes. No visible cookies means **Not assessed**. A rejected certificate fails A04 and leaves response checks unassessed. A01, A05 and A09 require application evidence.

The report retains the origin, a hashed endpoint identifier, status, time and reduced observations. Avoid secrets in URLs. Bodies, literal paths, queries, cookie names and values are omitted. With `--bundle`, use sanitized application metadata from the same deployment. RustScope cannot independently establish which build a public server runs.

URL checks save runs automatically. Bundle-only CLI checks save when you add `--save`. The workbench saves its checks to the same local `workbench.sqlite` ledger and writes compatibility JSON under `url-reports`. Set `RUSTSCOPE_STATE` to select a different state directory. Run history displays 50 entries per page. The workbench compares a saved run with the preceding run for the same project, environment, and endpoint. A transport failure records an error and leaves earlier results available.

Use `viz --no-open` to print the loopback address, or `--port 0` to let the OS choose an available port. The default port is 3101. The visible workbench checks for changes every five seconds when you are away from editors and the Projects tab. Saving or reviewing a run from either interface updates the same ledger.

Both interfaces can search history and findings, record review decisions, compare runs, and export the same filtered selection as JSON, CSV, Markdown, HTML, or JUnit. Use `rustscope history` for local runs and `rustscope history PROJECT` for authenticated project reports. Use `latest`, `previous`, or a saved run ID with `report`, `diff`, and `next`. Use `policy` to manage shared defaults and `check --use-policy` to apply them on the CLI. Run `rustscope --help` for filters and review options.

## Run the two-build CI demo

From the repository root with Python 3 and OpenSSL on PATH, run the [same demo as CI](.github/workflows/evidence-demo.yml).

```sh
cargo build --locked --bin rustscope --example demo-app
python examples/demo-app/run.py
cargo run --locked -- viz target/evidence-demo/after.json --baseline target/evidence-demo/before.json
```

The [demo app](examples/demo-app/main.rs) exercises authorization, a bound SQLite lookup and an audit event. The runner combines the generated bundle with one local HTTPS response per build using `check URL --bundle FILE`. A temporary CA applies only to loopback fixtures. Build 42 fixes HSTS, still sets a cookie without Secure and supplies stale audit evidence. The runner verifies all three outcomes and saves JSON and JUnit under `target/evidence-demo`. To browse its isolated history in PowerShell, set `$env:RUSTSCOPE_STATE = "$PWD/target/evidence-demo/state"` and run `cargo run --locked -- viz`.

## Check two example builds

Build from this checkout with `cargo build --locked`. Run the following from the repository root. Use a UTF-8 terminal such as PowerShell 7 or Bash.

```sh
cargo run --locked -- check --bundle examples/release-41.json --format json > before.json
cargo run --locked -- check --bundle examples/release-42.json --format json > after.json
cargo run --locked -- diff before.json after.json
cargo run --locked -- next after.json
cargo run --locked -- viz after.json --baseline before.json
```

The twelve example hosts share two HSTS settings. Build 42 fixes ten hosts, leaves the accounts override below policy, and lacks a fresh receipts capture. Five other controls pass. The queue identifies the setting to edit and the capture to refresh. Save an opened result or use `rustscope save after.json` to share its reviews between the browser and CLI. If the browser holds review decisions from a previous release of RustScope, open the saved report on the original browser origin and use **Import browser reviews** when offered. The ledger imports decisions it can match to an existing run and check signature.

### Supply your own evidence

Use [release 42](examples/release-42.json) as the input template. A version 1 bundle has a project, environment, revision, build ID, controls, and observations. Declare each expected control even when its capture is missing. Link observations by `rule_id` and `resource`, using a unique `ref`, matching revision and build ID, and a `complete` flag. For repeated captures of one resource include integer `captured_at` timestamps with a unique latest observation. An optional revision-matched `setting` identifies a shared fix. Supply sanitized metadata and stable resource aliases.

| Rule | Input from the application | RustScope checks |
| --- | --- | --- |
| A01-01 | Route, role, configured permission and CI result | Both permissions agree with the access policy |
| A02-02 | Captured HTTPS response headers | HSTS max-age meets the configured minimum |
| A04-04 | Exported TLS minimum and certificate validation result | Version and certificate satisfy policy |
| A05-01 | SQLx call-site metadata and CI assertion | Both report parameter binding for the named call site |
| A07-07 | Redacted session cookie attributes and configured lifetime | Flags, SameSite and both lifetimes match policy |
| A09-01 | Completed CI sign-in and complete audit window | The correlated event has a timestamp in the window and the expected outcome |

The application supplies these observations. For example, A05 relies on exported SQLx metadata and the CI assertion. Bundle-only checks work offline. Each verdict covers its declared control only.

For separate files, put the control list and build identity in the manifest and pass one or more observation arrays with `--evidence`.

```sh
rustscope bundle --manifest manifest.json --evidence responses.json --evidence audit.json --output build.json
rustscope check --bundle build.json --format json --fail-on incomplete --junit checks.xml
rustscope check --bundle build.json --mode hardcore --local-model MODEL --format json
```

HARDCORE adds consistency checks for stale and missing captures and conflicting HSTS configuration. Optional `--local-model` requests advisory review from Ollama at `http://127.0.0.1:11434`. Override `RUSTSCOPE_OLLAMA_URL` with a numeric loopback URL. Replace MODEL with an installed model ID. The model receives indexed rule summaries and remediation text. Invalid or unavailable advice sets `review.status` to `unavailable`. The Rust verdicts and CI exit status stand independently.

See [AGENTS.md](AGENTS.md) for automation and exit codes.

## Assessment scope

RustScope supports report-based assessment and verification for six categories. Category IDs retain their original OWASP numbering. [OWASP Top 10:2025](https://top10.owasp.org/2025/)

| ID | Supported category |
|---|---|
| A01:2025 | Broken Access Control |
| A02:2025 | Security Misconfiguration |
| A04:2025 | Cryptographic Failures |
| A05:2025 | Injection |
| A07:2025 | Authentication Failures |
| A09:2025 | Security Logging and Alerting Failures |

A03 Software Supply Chain Failures, A06 Insecure Design, A08 Software or Data Integrity Failures, and A10 Mishandling of Exceptional Conditions are out of scope. Stored and imported findings for those categories remain readable. Their original evidence, severity, and outcomes are historical records. RustScope marks those findings out of scope and excludes them from new guidance and active coverage. Out-of-scope findings do not count as passes.

RustScope reviews recorded evidence. It does not probe targets, reproduce findings, or verify deployed fixes independently. Coverage summaries describe the evidence present in a report. Missing evidence or a category with no recorded findings does not establish that the application passed a check. The six supported categories provide partial OWASP Top 10 coverage. See [architecture and evidence boundaries](docs/ARCHITECTURE.md).

## Install

Look for an installer and binary for your platform on the [GitHub Releases page](https://github.com/Phatcharaphon-Hemnon/RustScope/releases). Release binaries need neither Cargo nor Docker. If a release lacks your platform's assets, use the source installation below.

### Linux

Download `install.sh` from a release, then run it from the download directory.

```sh
sh install.sh --add-path
```

Open a new terminal and run `rustscope --version` and `rustscope --help`. The default destination is `$HOME/.local/bin/rustscope`. Use `--no-path` to skip startup-file changes, `--version TAG` to choose a specific published release, or `sudo sh install.sh --system` to install into `/usr/local/bin`. Install `curl`, CA certificates, and `sha256sum` through your package manager if needed, or opt in to dependency installation with `--install-deps`.

### Windows

Download `install.ps1` and `install.cmd` from the same release and keep them together. From their directory in Command Prompt, run the following.

```cmd
install.cmd
```

In PowerShell, run `.\install.ps1`. Both entry points accept `-Version TAG` to select a specific published release and `-NoPath` to skip changing the user PATH.

The installer writes to `%LOCALAPPDATA%\RustScope\bin\rustscope.exe`. Open a new terminal from the Start menu and run `rustscope --version` and `rustscope --help`. The installer uses a per-user directory and does not require administrator rights.

### Manual install with SHA-256 verification

Download the binary and its matching `.sha256` file from the same release. Keep the original filenames until verification finishes.

| Platform | Asset |
|---|---|
| Linux x86_64 | `rustscope-linux-x86_64` |
| Linux ARM64 | `rustscope-linux-arm64` |
| Windows x64 | `rustscope-windows-x64.exe` |
| Windows ARM64 | `rustscope-windows-arm64.exe` |

The Linux assets are statically linked with musl for use on common Linux distributions, including Alpine. On Linux, change the asset name for ARM64 if needed.

```sh
asset=rustscope-linux-x86_64
sha256sum --check "$asset.sha256" &&
  mkdir -p "$HOME/.local/bin" &&
  install -m 755 "$asset" "$HOME/.local/bin/rustscope" &&
  "$HOME/.local/bin/rustscope" --version
```

On Windows, open PowerShell from the download directory and change the asset name for ARM64 if needed.

```powershell
$asset = 'rustscope-windows-x64.exe'
$expected, $name = (Get-Content -LiteralPath "$asset.sha256" -TotalCount 1) -split '\s+', 2
if ($name -cne $asset -or (Get-FileHash -LiteralPath $asset -Algorithm SHA256).Hash -ine $expected) {
    throw 'RustScope checksum verification failed.'
}
$bin = Join-Path $env:LOCALAPPDATA 'RustScope\bin'
New-Item -ItemType Directory -Force -Path $bin | Out-Null
Copy-Item -LiteralPath $asset -Destination (Join-Path $bin 'rustscope.exe') -Force
& (Join-Path $bin 'rustscope.exe') --version
```

For a manual install, add the binary directory to your user PATH and reopen the terminal if you want to invoke it by name. Stop the install if verification fails.

### Upgrade or uninstall

Close RustScope, including any web server, and rerun the installer to upgrade. The default installer settings use the latest published release. Supply a version explicitly to pin the install. Back up the state directory and encryption key before upgrading an existing database.

On Linux, keep `uninstall.sh` and `install.sh` together, then run `sh uninstall.sh` or `sudo sh uninstall.sh --system` for a system install. On Windows, keep the Windows install and uninstall scripts together, then run `uninstall.cmd` in Command Prompt or `.\uninstall.ps1` in PowerShell. Uninstall keeps your application data. A manually installed copy can be removed by deleting only its executable.

### Install from source with Cargo

Use a stable Rust toolchain and a C toolchain. On Windows, use the Rust MSVC target and the MSVC C toolchain. From the RustScope source directory, run the following in a Linux shell or Windows CMD.

```text
cargo install --path . --locked
```

If the command is missing after installation, add Cargo's bin directory to your user PATH and open a new terminal. The default directory is `$HOME/.cargo/bin` on Linux and `%USERPROFILE%\.cargo\bin` on Windows.

To build a release binary from source without installing it, run `cargo build --release --locked` from the same directory. Cargo writes the executable to `target/release`.

Use `cargo uninstall rustscope` to remove a Cargo-installed copy.

## Create a project

On Linux, set a consistent state path before running RustScope. The default is `./state`. Add this line to your shell startup file for use in new terminals.

```sh
export RUSTSCOPE_STATE="$HOME/.local/share/rustscope"
```

On Windows, the default is `%LOCALAPPDATA%\RustScope`. Set a different path in CMD with `set "RUSTSCOPE_STATE=C:\path\to\state"`.

Run these commands in either terminal.

```text
rustscope --version
rustscope account alice
rustscope new sample
rustscope ls
```

`account` prints a token once. Save it in a password manager. Interactive commands ask for the account and its token or existing account password. Project IDs must be unique in the state directory. Owners can import reports, generate guidance, and assign existing accounts as viewers or reviewers. Viewers and reviewers can read imported reports and their saved guidance. Existing archive access rules still apply.

## Import and read a report

Save the following as `report.json` and replace the sample with findings from your report.

```json
{
  "title": "Configuration review",
  "findings": [
    {
      "title": "HSTS policy has a short lifetime",
      "severity": "medium",
      "category": "security_headers",
      "rule_id": "A02-02",
      "evidence": "The archived response recorded Strict-Transport-Security: max-age=60."
    }
  ]
}
```

A JSON report needs a title and a findings array. Each finding needs a title. Evidence, severity, category, and rule ID are optional. Use `critical`, `high`, `medium`, `low`, `informational`, or `unknown` for recorded severity. Omitted severity is unknown. The category field accepts an OWASP ID such as `A02:2025`, a full category name, or an existing alias such as `security_headers`. Legacy `dependency` entries map to A03 and remain importable and out of scope. A recognized active RustScope rule ID adds a built-in description. If either the category or the rule ID is excluded, the finding is out of scope. Findings without a recognized category or rule stay readable and are marked unclassified. RustScope can also import its archived JSON exports. Convert PDFs, text reports, and other formats to the schema above. Imports accept up to 2 MiB and 50 findings.

```text
rustscope import sample report.json
rustscope history sample
rustscope show sample i:1
rustscope show sample i:1 -j
```

Use the ID printed by `history`. Imported reports have `i:` IDs. Earlier assessments and header, HAR, or Browser Capture archives keep their `s:` and `h:` IDs. Imports and saved reports are readable without an LLM connection. An identical normalized import returns its existing ID.

To share a local assessment with project members, import its saved run as a project owner. Then use the report ID printed by the import to read its assessment snapshot.

```text
rustscope history
rustscope import sample --run RUN_ID
rustscope show sample i:2 --assessment
```

The project receives a snapshot of the assessment. Later local checks and review decisions remain in the local ledger. A project member with access to the imported report can read the snapshot. In the browser, the Projects workspace accepts assessment JSON through its import flow.

## Configure an LLM provider

Run `rustscope --connect` or name the provider, as in `rustscope --connect ollama`. This saves a provider profile and selects it as the default. Use `rustscope provider add` to give an additional profile a name. Each profile saves a model ID, API base URL, timeout, maximum output tokens, optional temperature, and API key when required. Leave temperature unset for models that do not support it. The terminal hides credential input. SQLite encrypts keys with the state key. A blank key keeps the saved credential when the provider and base URL stay the same.

| Provider | CLI name | Default API base URL |
|---|---|---|
| OpenAI | `openai` | `https://api.openai.com` |
| Google Gemini | `gemini` | `https://generativelanguage.googleapis.com` |
| Anthropic Claude | `anthropic` | `https://api.anthropic.com` |
| [DeepSeek](https://api-docs.deepseek.com/api/create-chat-completion/) | `deepseek` | `https://api.deepseek.com` |
| [Groq](https://console.groq.com/docs/openai) | `groq` | `https://api.groq.com/openai/v1` |
| [OpenRouter](https://openrouter.ai/docs/api/api-reference/models/get-models) | `openrouter` | `https://openrouter.ai/api/v1` |
| [Mistral AI](https://docs.mistral.ai/api/endpoint/chat) | `mistral` | `https://api.mistral.ai/v1` |
| Ollama | `ollama` | `http://127.0.0.1:11434` |
| OpenAI-compatible | `openai-compatible` | Enter the base containing the API prefix, such as `http://127.0.0.1:8080/v1` |

Use HTTPS for remote providers. Loopback HTTP also works for local providers. The base should exclude the operation path such as `/chat/completions`. Configuration saves locally. Use these commands to inspect and select saved profiles.

```text
rustscope providers
rustscope provider add
rustscope models work
rustscope provider test work
rustscope provider edit work
rustscope provider use work
```

Replace `work` with the profile name you created. Discovery and the connection test read the provider's model catalog. The test verifies that the configured model is listed. If the endpoint has no catalog or the model is absent from the response, enter its ID manually. Generation still validates the result. Removing a default profile clears the default until you select another. On first use, existing configurations with an active model are copied into an encrypted `default` profile. Legacy provider records and reports are preserved.

## Analyze and revisit a report

```text
rustscope run sample
rustscope ai sample i:1
rustscope ai sample i:1 -r
rustscope ai sample i:1 --provider work --model YOUR_MODEL_ID
```

`run` analyzes the latest import. `ai` opens saved guidance or asks for permission to generate it. `-r` asks for confirmation before replacing a saved result. A profile or model override asks for confirmation and generates with that selection. Invalid responses, timeouts, and other provider failures preserve the previous version.

Before each request, RustScope shows the destination and the fields it will send. The payload contains eligible finding numbers, normalized recorded severity, supported categories, and built-in rule descriptions. The provider receives no imported titles, evidence, report URLs, unrecognized rule IDs, or free text. New guidance excludes out-of-scope and unclassified findings. Existing advice remains readable as history. The output separates recorded findings and evidence from model-generated prose. Remediation priority comes from recorded severity. Check guidance against the original report before making changes.

## Browser workbench and Projects

Start the unified workbench with `viz`. Use the evidence workbench without an account. To access authenticated reports, choose **Projects** and sign in with an existing password or account token. You can create an account in the workbench or use `rustscope account USER` to create a token.

```text
rustscope viz
rustscope viz --port 8080 --no-open
```

The workbench prints a session URL on `127.0.0.1:3101`. The legacy `webapp` command starts the same interface on port 3100 and leaves opening the printed URL to you. The Projects dashboard shows accessible projects, reports, recent analysis, and your default profile. Owners can manage members, import reports, and request AI analysis. Reports can be exported as text or JSON. AI Analysis asks owners to confirm transmission after selecting a profile and model. With LLM Settings, save a profile with a manually entered model ID first, then discover available models or test the saved connection.

The server binds only to IPv4 loopback and accepts the exact printed host. Keep the session URL local. CLI commands can use the same state directory while the workbench runs. Project sessions expire after eight hours and are cleared when the server stops. A new browser tab may ask you to sign in again.

The web app can connect to a provider's official origin and to the default local Ollama origin. To use a custom origin, explicitly approve it in the server's environment before starting. Give origins as comma-separated scheme, host, and port values without an API path. Keep the API path in the profile's base URL.

```sh
export RUSTSCOPE_WEB_PROVIDER_ORIGINS=http://127.0.0.1:8080
rustscope viz
```

```cmd
set "RUSTSCOPE_WEB_PROVIDER_ORIGINS=http://127.0.0.1:8080"
rustscope viz
```

### Report evidence and analysis jobs

JSON reports can include `http_responses` alongside `findings`. A response records a numeric HTTP status or its three-digit string, plus optional headers with string values or arrays of strings.

```json
{
  "title": "Recorded response",
  "findings": [],
  "http_responses": [
    {"status": "200", "headers": {"Content-Type": "text/html"}}
  ]
}
```

The coverage summary counts recorded findings, evidence, severity, and HTTP responses, and distinguishes active scope from historical findings. A response status or header does not create a finding. The LLM receives only eligible finding numbers, severities, supported categories, and catalog descriptions. Imported headers, response evidence, and titles stay local.

The dashboard counts reports in SQLite. Browse histories in pages of 100 with **Load more reports**. AI Analysis runs in the background and shows pending, running, completed, failed, or cancelled states. The server runs up to three provider requests simultaneously and accepts up to 24 active jobs including queued jobs. Equal requests from the same account share an active job. **Cancel analysis** stops local work before it saves. A remote provider may continue or charge for a request it already received.

Validated guidance is cached by account, project, report content, provider, model, and request settings. Regeneration bypasses the cache and replaces saved guidance only after a complete, valid response. Streaming providers can report progress without displaying or saving partial model output. RustScope permits one retry for transient gateway failures or a rate limit with a short numeric `Retry-After` and stays on the selected provider.

Open **Account Settings → Performance metrics** for this server session's job totals, duration, available token counts, cache hit rate, selected database timings, and process peak RSS on Linux. Job status and metrics are in memory and reset when the server stops. Saved guidance and the cache are stored in SQLite.

The terminal can submit to the same job queue with `rustscope ai PROJECT REPORT --background` and read it with `rustscope job list`, `rustscope job status ID` or `rustscope metrics`. Use `rustscope job cancel ID` to request cancellation. These commands need a running workbench with the same `RUSTSCOPE_STATE`. Pass `--port PORT` if the workbench is not on port 3101, including when using the `webapp` alias on port 3100.

## Command reference

| Command | Purpose |
|---|---|
| `rustscope --help` | Display help. |
| `rustscope --version` | Display the version. |
| `rustscope account USER` | Provision an account and print its token once. |
| `rustscope ls` | List accessible projects and roles. |
| `rustscope new PROJECT` | Create a project. |
| `rustscope project member PROJECT USER viewer\|reviewer` | Assign a project role. |
| `rustscope import PROJECT FILE` | Import an existing report. |
| `rustscope import PROJECT --run RUN` | Import a local assessment snapshot as a project owner. |
| `rustscope run PROJECT` | Analyze the latest import or show its saved guidance. |
| `rustscope history PROJECT` | List imported and archived reports. |
| `rustscope show PROJECT REPORT [-j]` | Display a report as text or JSON. |
| `rustscope show PROJECT REPORT --assessment` | Emit the report's saved assessment snapshot as JSON. |
| `rustscope --connect [PROVIDER]` | Configure the provider, model, endpoint, limits, and credentials. |
| `rustscope providers` | List saved profiles and the default. |
| `rustscope provider add` | Create a named profile. |
| `rustscope provider edit PROFILE` | Edit a saved profile. |
| `rustscope provider remove PROFILE` | Remove a profile after confirmation. |
| `rustscope provider test PROFILE` | Test the endpoint and look for the selected model. |
| `rustscope provider use PROFILE` | Select the default profile. |
| `rustscope models PROFILE` | Discover model IDs from the saved endpoint. |
| `rustscope ai PROJECT REPORT [-r] [--provider PROFILE] [--model MODEL]` | View or generate guidance with optional overrides. |
| `rustscope viz [RESULT] [--baseline FILE] [--port PORT] [--no-open]` | Start the unified local workbench. |
| `rustscope webapp [--port PORT]` | Start the same workbench on port 3100 by default and print its URL. |

## Migrate a previous Docker installation

1. Find the old container and confirm the state mount at `/var/lib/rustscope` with `docker inspect CONTAINER`. Stop all containers using the state before copying it.
2. From a private directory, export the state with `docker cp CONTAINER:/var/lib/rustscope/. - > rustscope-state.tar`. If the container was removed, use Docker Desktop's volume export or archive the volume's contents on the Linux Docker host.
3. Verify the archive includes `rustscope.sqlite`, any SQLite WAL, SHM, or journal files, `rustscope.sqlite.key`, and `accounts/`. Preserve the archive securely. Extract into a new private directory and point `RUSTSCOPE_STATE` at it. Set Linux key permissions with `chmod 600 PATH_TO_STATE/rustscope.sqlite.key`. On Windows, use a directory under your user profile. The CLI wraps the copied Linux key with DPAPI for that Windows profile. Account names that collide on Windows or use reserved device names require a Linux restore.
4. Run `rustscope ls` and open archived reports with `history` and `show` before retiring the old installation. RustScope applies additive SQLite migrations and can read existing encrypted provider keys and model selections. Re-enter settings previously supplied only through container environment variables, or set the previous Ollama base with `rustscope --connect ollama`.

## Troubleshooting

- If `rustscope` is missing or reports the wrong version, check the executable with `command -v rustscope` on Linux, `where rustscope` in CMD, or `Get-Command rustscope` in PowerShell. Open a new terminal after changing PATH, or run the executable by its full path. An older Cargo or system install may appear first in PATH.
- If a binary download returns 404, check that the selected release lists the named asset and its checksum. If verification fails, discard the files and download both again from one release.
- If PowerShell blocks direct execution of `install.ps1`, use `install.cmd` from the same release with both files in one directory. If Windows cannot replace an executable, stop running RustScope processes and try again.
- For rejected credentials, confirm the key, model access, and API base URL in provider setup.
- For timeouts or rate limits, check the provider status and quota, adjust the timeout if needed, and retry when the service is available.
- For invalid guidance, choose a model that follows structured JSON instructions or raise the output token limit. The saved result remains available.
- If the browser rejects a provider origin, check the server origin approvals above. If the web port is in use, choose another with `--port`.
- If the state is locked, close the other RustScope process. If its key is missing, restore the matching key from your backup.
- If the report does not import, check that the file is UTF-8 JSON and follows the import schema.

## Verify changes

```sh
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --locked
cargo build --release
cargo build
python3 tests/cli.py
python3 tests/web.py
python3 tests/evidence.py
python3 tests/parity.py
python3 tests/project_parity.py
bash tests/install-linux.sh target/release/rustscope
```

The integration tests use temporary SQLite state and loopback fixtures. The CLI suite uses a pseudoterminal. The parity suites exercise a running workbench, its project API, and shared state across CLI invocations and workbench restarts. Installer tests use local mock release downloads and verify that upgrades and uninstalls preserve existing state. The [native release workflow](.github/workflows/release.yml) runs installer tests on the target architectures and publishes binaries and checksums for version tags.

See the [performance measurements](docs/PERFORMANCE.md) for the paired benchmark and commands to reproduce it.
