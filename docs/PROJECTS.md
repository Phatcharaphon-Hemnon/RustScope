# Accounts and projects

Use an authenticated project to share a saved assessment or an imported report with project members. Project imports, report history, and saved guidance are available in the terminal and under **Projects** in the workbench. [RustScope overview](../README.md) · [CLI reference](CLI.md)

## Create an account and project

On Linux, the default state directory is `./state`. Use a consistent path across terminals and launches. Add this line to your shell startup file if you want the same path in new terminals.

```sh
export RUSTSCOPE_STATE="$HOME/.local/share/rustscope"
```

On Windows, the default is `%LOCALAPPDATA%\RustScope`. To use a different path in CMD, run `set "RUSTSCOPE_STATE=C:\path\to\state"`.

```text
rustscope --version
rustscope account alice
rustscope new sample
rustscope ls
```

`account` prints a token once. Save it in a password manager. Use `rustscope account alice --password` for a password, or create an account in the workbench. Project commands ask for the account and its token or password in an interactive terminal. Project IDs must be unique in the state directory.

The owner can rename the project, share reports, generate guidance, and manage member roles. Viewers and reviewers can read imported reports and their saved guidance. Existing archive access rules still apply. Create the member's account before assigning a role.

```text
rustscope project member sample bob viewer
rustscope project rename sample "Release reviews"
rustscope project remove-member sample bob
```

## Import and read a report

Save this example as `report.json` and replace the sample finding with one from your report.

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

A UTF-8 JSON report requires a title and a findings array. Each finding requires a title. Evidence, severity, category, and rule ID are optional. Recorded severity can be `critical`, `high`, `medium`, `low`, `informational`, or `unknown`. Omitted severity is unknown.

Use an OWASP ID such as `A02:2025`, a full category name, or an existing alias such as `security_headers`. A recognized active RustScope rule ID adds a built-in description. An excluded category or rule ID makes the finding out of scope. Legacy `dependency` entries map to A03 and remain importable. Findings without a recognized category or rule stay readable as unclassified.

Imports accept files up to 2 MiB with up to 50 findings. RustScope also accepts its archived JSON exports. Convert PDFs, text reports, and other formats to the JSON schema before importing.

```text
rustscope import sample report.json
rustscope history sample
rustscope show sample i:1
rustscope show sample i:1 -j
```

Use the report ID printed by `history`. Imported reports have `i:` IDs. Legacy assessments and header, HAR, or Browser Capture archives keep their `s:` and `h:` IDs. An identical normalized import returns its existing ID. Reading an import or saved report requires no LLM connection.

### Recorded HTTP responses

The optional `http_responses` array accepts a numeric HTTP status or its three-digit string and optional headers. Each header value can be a string or an array of strings.

```json
{
  "title": "Recorded response",
  "findings": [],
  "http_responses": [
    {"status": "200", "headers": {"Content-Type": "text/html"}}
  ]
}
```

An import may contain up to 50 responses, with up to 64 headers per response and 32 values per header. The combined header names and values may take up to 512 KiB. The coverage summary counts findings, recorded evidence and severity, and HTTP responses. A response status or header alone creates no finding.

### Share a saved assessment

A project owner can copy a local assessment into a project. Get the run ID from local history and use the report ID returned by the import when exporting the snapshot.

```text
rustscope history
rustscope import sample --run RUN_ID
rustscope show sample i:2 --assessment
```

In the workbench, select a completed run, open **Projects**, and use **Share current workbench run**. Confirm the build and the receiving project before sharing with its members. The Projects import form accepts saved assessment JSON too. Members with report access can read the check table, download the assessment JSON, or open it in the workbench. Later local checks and review decisions stay in the local ledger.

## Configure a provider

Run `rustscope --connect` or name a provider, for example `rustscope --connect ollama`. This saves a profile and selects it as the default. Use `rustscope provider add` to name another profile. A profile stores its model ID, API base URL, timeout, maximum output tokens, optional temperature, and API key when required. Leave temperature unset for models that do not support it. The terminal hides credential input, and SQLite encrypts API keys with the state key. A blank key retains the saved credential when the provider and base URL match the saved profile.

| Provider | CLI name | Default API base URL |
|---|---|---|
| OpenAI | `openai` | `https://api.openai.com` |
| Google Gemini | `gemini` | `https://generativelanguage.googleapis.com` |
| Anthropic Claude | `anthropic` | `https://api.anthropic.com` |
| DeepSeek | `deepseek` | `https://api.deepseek.com` |
| Groq | `groq` | `https://api.groq.com/openai/v1` |
| OpenRouter | `openrouter` | `https://openrouter.ai/api/v1` |
| Mistral AI | `mistral` | `https://api.mistral.ai/v1` |
| Ollama | `ollama` | `http://127.0.0.1:11434`, or `RUSTSCOPE_OLLAMA_URL` when set |
| OpenAI-compatible | `openai-compatible` | Enter a base such as `http://127.0.0.1:8080/v1` |

Remote endpoints require HTTPS. Local endpoints also accept loopback HTTP. Include any API prefix in the base URL and omit the operation path, such as `/chat/completions`. Timeouts range from 1 to 300 seconds and output limits from 1 to 32,768 tokens.

```text
rustscope providers
rustscope provider add
rustscope models work
rustscope provider test work
rustscope provider edit work
rustscope provider use work
```

Replace `work` with the profile name you entered. Discovery and the connection test read the provider's model catalog. The test verifies that the configured model is listed. If the endpoint has no catalog or omits your model, enter its ID manually. Generation still validates the response. Removing the default profile clears the default until you select another. On first use, RustScope copies an existing configuration with an active model into an encrypted `default` profile and preserves legacy provider records and reports.

## Analyze a report

```text
rustscope run sample
rustscope ai sample i:1
rustscope ai sample i:1 -r
rustscope ai sample i:1 --provider work --model YOUR_MODEL_ID
```

`run` uses the latest import. `ai` opens saved guidance or asks for permission to generate it. `-r` asks for confirmation before replacing a saved result. A profile or model override also prompts for confirmation and uses the selection. Provider failures, timeouts, and invalid responses preserve the previous guidance.

Before generation, RustScope shows the destination and the fields it will send. The payload contains eligible finding numbers, normalized recorded severity, supported categories, and built-in rule descriptions. Imported titles, raw evidence, report URLs, unrecognized rule IDs, and free text stay local. Only in-scope findings are eligible for new guidance. Historical advice remains readable. Remediation priority comes from recorded severity. Check the generated guidance against the original report before making changes.

## Use Projects in the browser

```text
rustscope viz
rustscope viz --port 8080 --no-open
```

Use the printed session URL and keep it local. The server listens on IPv4 loopback on port 3101 by default and accepts the exact printed host. The legacy `webapp` command starts the same interface on port 3100 and leaves opening the URL to you. The terminal and workbench can use the same state directory at the same time. Project sessions expire after eight hours or when the server stops. A new browser tab may ask you to sign in again.

The Projects dashboard shows accessible projects, report counts, recent analysis, and the default profile. Report history loads 100 entries at a time. Reports can be exported as text or JSON. In **LLM Settings**, save a profile with a model ID, then use discovery or test the connection. **AI Analysis** lets an owner choose a profile and model and asks for consent before sending finding metadata.

The workbench accepts supported providers' official origins and the default Ollama origin. Workbench analysis and CLI background jobs require explicit approval for custom origins. Set `RUSTSCOPE_WEB_PROVIDER_ORIGINS` before starting the server. Supply comma-separated scheme, host, and port values, and keep any API path in the profile's base URL.

```sh
export RUSTSCOPE_WEB_PROVIDER_ORIGINS=http://127.0.0.1:8080
rustscope viz
```

```cmd
set "RUSTSCOPE_WEB_PROVIDER_ORIGINS=http://127.0.0.1:8080"
rustscope viz
```

## Background jobs and metrics

The workbench accepts up to 24 active analysis jobs, including queued jobs, and runs up to three provider requests at once. Equivalent requests for the same account can share an active job. Jobs show `pending`, `running`, `completed`, `failed`, or `cancelled`. Cancel before RustScope begins saving. A remote provider may continue processing or charge for an already received request.

The terminal uses the same queue. Start the workbench with the same `RUSTSCOPE_STATE`. Add `--port PORT` when using a different port, including port 3100 with `webapp`.

```text
rustscope ai sample i:1 --background
rustscope job list
rustscope job status JOB_ID
rustscope job cancel JOB_ID
rustscope metrics
```

Validated guidance is cached by account, project, report content, provider, model, and request settings. Regeneration bypasses the cache and replaces saved guidance after a complete, valid response. Streaming progress can show received bytes. Partial model output stays out of reports and storage. RustScope permits one retry for transient gateway failures or a rate limit with a short numeric `Retry-After`, using the same provider.

**Account Settings → Performance metrics** shows job totals, timing, available token counts, cache hit rate, selected database timings, and peak process RSS on Linux. Job status and metrics reset when the server stops. SQLite retains saved guidance and cached results.

## Troubleshooting

| Problem | What to check |
| --- | --- |
| Credentials rejected | Confirm the API key, model access, and provider base URL. |
| Timeout or rate limit | Check service status and quota. For slow responses, adjust the timeout. |
| Invalid guidance | Try a model that follows structured JSON instructions or raise the output limit. Previous guidance remains available. |
| Workbench rejects an endpoint | Check the approved origins and restart the workbench after changing them. |
| Report import fails | Check the UTF-8 encoding and required fields in the report schema above. |
