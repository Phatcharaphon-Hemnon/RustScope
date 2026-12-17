# RustScope

RustScope is a terminal assistant for interpreting existing security reports. It stores imported findings and evidence locally and uses a configured LLM to explain risks and suggest defensive remediation. It does not start an HTTP listener, run scans, or connect to assessment targets.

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

A JSON report needs a title and a findings array. Each finding needs a title. Evidence, severity, category, and rule ID are optional. Use `critical`, `high`, `medium`, `low`, `informational`, or `unknown` for recorded severity. Omitted severity is unknown. Category values are `access_control`, `authentication`, `cryptography`, `dependency`, `logging`, `security_headers`, `secrets_management`, `session_management`, and `input_validation`. An optional RustScope rule ID adds a built-in description. RustScope can also import its archived JSON exports. Convert PDFs, text reports, and other formats to the schema above. Imports accept up to 2 MiB and 50 findings.

```text
rustscope import sample report.json
rustscope history sample
rustscope show sample i:1
rustscope show sample i:1 -j
```

Use the ID printed by `history`. Imported reports have `i:` IDs. Earlier assessments and header, HAR, or Browser Capture archives keep their `s:` and `h:` IDs. Imports and saved reports are readable without an LLM connection. An identical normalized import returns its existing ID.

## Configure an LLM provider

Run `rustscope --connect` or name the provider, as in `rustscope --connect ollama`. Enter the model ID from your provider, its API base URL, the request timeout in seconds, the maximum output tokens, and the API key when required. The credential prompt hides input. SQLite stores credentials encrypted with the state key. A blank key keeps the existing credential for the same provider and base URL.

| Provider | CLI name | Default API base URL |
|---|---|---|
| OpenAI | `openai` | `https://api.openai.com` |
| Google Gemini | `gemini` | `https://generativelanguage.googleapis.com` |
| Anthropic Claude | `anthropic` | `https://api.anthropic.com` |
| Ollama | `ollama` | `http://127.0.0.1:11434` |
| OpenAI-compatible | `openai-compatible` | Enter the base containing the API prefix, such as `http://127.0.0.1:8080/v1` |

Use HTTPS for remote providers. Loopback HTTP also works for local providers. The base should exclude the operation path such as `/chat/completions`. Configuration saves locally. The first generation request checks endpoint reachability, credentials, and model support.

## Analyze and revisit a report

```text
rustscope run sample
rustscope ai sample i:1
rustscope ai sample i:1 -r
```

`run` analyzes the latest import. `ai` opens saved guidance or asks for permission to generate it. `-r` asks for confirmation before replacing a saved result. Invalid responses, timeouts, and other provider failures preserve the previous version.

Before each request, RustScope shows the destination and the fields it will send. The payload contains finding numbers, normalized recorded severity, known category values, and built-in rule descriptions. The provider receives no imported titles, evidence, report URLs, unrecognized rule IDs, or free text. This limits guidance to the category and recorded severity. Findings with unknown context receive an insufficient-evidence explanation. The output separates recorded findings and evidence from model-generated prose. Remediation priority comes from recorded severity. Check guidance against the original report before making changes.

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
| `rustscope ai PROJECT REPORT [-r]` | View, generate, or regenerate guidance. |

## Migrate a previous Docker installation

1. Find the old container and confirm the state mount at `/var/lib/rustscope` with `docker inspect CONTAINER`. Stop all containers using the state before copying it.
2. From a private directory, export the state with `docker cp CONTAINER:/var/lib/rustscope/. - > rustscope-state.tar`. If the container was removed, use Docker Desktop's volume export or archive the volume's contents on the Linux Docker host.
3. Verify the archive includes `rustscope.sqlite`, any SQLite WAL, SHM, or journal files, `rustscope.sqlite.key`, and `accounts/`. Preserve the archive securely. Extract into a new private directory and point `RUSTSCOPE_STATE` at it. Set Linux key permissions with `chmod 600 PATH_TO_STATE/rustscope.sqlite.key`. On Windows, use a directory under your user profile. The CLI wraps the copied Linux key with DPAPI for that Windows profile. Account names that collide on Windows or use reserved device names require a Linux restore.
4. Run `rustscope ls` and open archived reports with `history` and `show` before retiring the old installation. RustScope applies additive SQLite migrations and can read existing encrypted provider keys and model selections. Re-enter settings previously supplied only through container environment variables, or set the previous Ollama base with `rustscope --connect ollama`.

## Troubleshooting

- For rejected credentials, confirm the key, model access, and API base URL in provider setup.
- For timeouts or rate limits, check the provider status and quota, adjust the timeout if needed, and retry when the service is available.
- For invalid guidance, choose a model that follows structured JSON instructions or raise the output token limit. The saved result remains available.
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
```

The Linux CLI test uses a pseudoterminal, temporary SQLite state, and a loopback provider mock.
