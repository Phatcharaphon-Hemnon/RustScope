# RustScope

RustScope interprets existing security reports through a native CLI or an optional localhost Web Application. It stores imported findings and evidence locally and uses a configured LLM to explain risks and suggest defensive remediation. Only the explicit `webapp` command starts an HTTP listener. RustScope does not run scans or connect to assessment targets.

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

Use a stable Rust toolchain with a C toolchain. On Windows, use the Rust MSVC target and the MSVC C toolchain. From the RustScope source directory, run this once in a Linux shell or Windows CMD.

```text
cargo install --path . --locked
```

If the command is missing after installation, add Cargo's bin directory to your user PATH and open a new terminal. The default directory is `$HOME/.cargo/bin` on Linux and `%USERPROFILE%\.cargo\bin` on Windows.

To build a release binary from source without installing it, run `cargo build --release --locked` from the same directory. Cargo writes the executable to `target/release`.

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

## Web Application

Create an account with `rustscope account USER` before starting the web server. Then start the application and open the printed URL in a browser.

```text
rustscope webapp
rustscope webapp --port 8080
```

The default URL is `http://127.0.0.1:3100`. Sign in with your existing account and token or password. The dashboard shows accessible projects, reports, recent analysis, and your default profile. Use Projects to manage members, import reports, and browse history. Reports can be exported as text or JSON. AI Analysis lets owners select a profile and model and confirm transmission. With LLM Settings, save a profile with a manually entered model ID first, then discover available models or test the saved connection.

The server binds only to IPv4 loopback and accepts the exact printed host. Keep it local. Stop it with Ctrl+C before using CLI commands against the same state directory. Sessions expire after eight hours and are cleared when the server stops. A new browser tab may ask you to sign in again.

The web app can connect to a provider's official origin and to the default local Ollama origin. To use a custom origin, explicitly approve it in the server's environment before starting. Give origins as comma-separated scheme, host, and port values without an API path. Keep the API path in the profile's base URL.

```sh
export RUSTSCOPE_WEB_PROVIDER_ORIGINS=http://127.0.0.1:8080
rustscope webapp
```

```cmd
set "RUSTSCOPE_WEB_PROVIDER_ORIGINS=http://127.0.0.1:8080"
rustscope webapp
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
| `rustscope run PROJECT` | Analyze the latest import or show its saved guidance. |
| `rustscope history PROJECT` | List imported and archived reports. |
| `rustscope show PROJECT REPORT [-j]` | Display a report as text or JSON. |
| `rustscope --connect [PROVIDER]` | Configure the provider, model, endpoint, limits, and credentials. |
| `rustscope providers` | List saved profiles and the default. |
| `rustscope provider add` | Create a named profile. |
| `rustscope provider edit PROFILE` | Edit a saved profile. |
| `rustscope provider remove PROFILE` | Remove a profile after confirmation. |
| `rustscope provider test PROFILE` | Test the endpoint and look for the selected model. |
| `rustscope provider use PROFILE` | Select the default profile. |
| `rustscope models PROFILE` | Discover model IDs from the saved endpoint. |
| `rustscope ai PROJECT REPORT [-r] [--provider PROFILE] [--model MODEL]` | View or generate guidance with optional overrides. |
| `rustscope webapp [--port PORT]` | Start the optional local Web Application. |

## Migrate a previous Docker installation

1. Find the old container and confirm the state mount at `/var/lib/rustscope` with `docker inspect CONTAINER`. Stop all containers using the state before copying it.
2. From a private directory, export the state with `docker cp CONTAINER:/var/lib/rustscope/. - > rustscope-state.tar`. If the container was removed, use Docker Desktop's volume export or archive the volume's contents on the Linux Docker host.
3. Verify the archive includes `rustscope.sqlite`, any SQLite WAL, SHM, or journal files, `rustscope.sqlite.key`, and `accounts/`. Preserve the archive securely. Extract into a new private directory and point `RUSTSCOPE_STATE` at it. Set Linux key permissions with `chmod 600 PATH_TO_STATE/rustscope.sqlite.key`. On Windows, use a directory under your user profile. The CLI wraps the copied Linux key with DPAPI for that Windows profile. Account names that collide on Windows or use reserved device names require a Linux restore.
4. Run `rustscope ls` and open archived reports with `history` and `show` before retiring the old installation. RustScope applies additive SQLite migrations and can read existing encrypted provider keys and model selections. Re-enter settings previously supplied only through container environment variables, or set the previous Ollama base with `rustscope --connect ollama`.

## Troubleshooting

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
cargo test
cargo build --release
cargo build
python3 tests/cli.py
python3 tests/web.py
```

The Linux integration tests use temporary SQLite state and a loopback provider mock. The CLI suite uses a pseudoterminal, and the Web Application suite exercises the localhost HTTP server.

See the [performance measurements](docs/PERFORMANCE.md) for the paired benchmark and commands to reproduce it.
