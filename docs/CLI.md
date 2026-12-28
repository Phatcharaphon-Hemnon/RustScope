# Command reference

Run `rustscope --help` for usage and the supported OWASP categories, or `rustscope --version` for the version. Local evidence commands work without a project account. Commands that open saved projects prompt for credentials in an interactive terminal. [RustScope overview](../README.md) · [Accounts and projects](PROJECTS.md)

## Check evidence and compare results

For an **HTTPS assessment**, use only an authorized URL. One HTTPS request checks certificate validation, HSTS and the Secure flag on cookies returned here. Redirects are not followed. Other response policy observations are supplemental and do not affect verdicts.

Access control, SQL binding and audit logs require application evidence. Add `--bundle FILE` from the same deployment to evaluate both sources together. Omit the URL to evaluate the bundle offline. A missing access control test leaves A01 **Not assessed**. It tells you nothing about whether the application granted access.

```sh
rustscope check --bundle examples/release-41.json --format json > before.json
rustscope check --bundle examples/release-42.json --format json > after.json
rustscope next after.json --id A02-02/accounts-https --format json
rustscope diff before.json after.json --format json
rustscope viz after.json --baseline before.json --no-open
```

| Command | Use |
|---|---|
| `check HTTPS_URL [--bundle FILE]` | Observe an authorized HTTPS response and optionally evaluate evidence from the same deployment. |
| `check --bundle FILE` | Evaluate a saved evidence bundle. |
| `bundle --manifest FILE [--evidence FILE]... [--output FILE]` | Assemble and validate a bundle. An evidence file contains an array of observations or an object with an `observations` array. Omitting `--output` writes the bundle to stdout. |
| `diff BEFORE AFTER [--format text\|json]` | Compare two assessments. |
| `next RESULT [--id CHECK_ID] [--format text\|json]` | Show grouped changes and verification steps. Use a check ID to select its action group. |
| `viz [RESULT] [--baseline FILE] [--port PORT] [--no-open]` | Start the loopback workbench. With no file, load saved runs. Supply `RESULT` when using `--baseline`. The default port is 3101. Use `--port 0` for an available port and `--no-open` to print the address without launching a browser. |
| `webapp [--port PORT]` | Start the same workbench on port 3100 by default and print the session URL without opening it. |

`diff` and `next` accept a result file, `latest`, `previous`, or an exact run ID from `history`. For `viz`, pass result and baseline files or select a saved run in the workbench. Only `verified_fixed` confirms a fix. Keep `not_comparable` findings open and treat `insufficient_evidence` as **Not assessed**. [Checks and scope](CHECKS.md)

`check` accepts these options with an HTTPS URL, a bundle, or both.

| Option | Effect |
|---|---|
| `--format text\|json` | Select stdout format. Text is the default. JSON stdout contains one document and diagnostics go to stderr. |
| `--include-run-id` | With `--format json`, add `run_id` to stdout only. An unsaved check returns `null`. |
| `--save` | Save a bundle-only check to local history. HTTPS checks save automatically. |
| `--mode standard\|hardcore` | Select evidence evaluation mode. Standard is the default without saved settings. |
| `--local-model MODEL` | Request optional local Ollama advice in hardcore mode. |
| `--fail-on fail\|incomplete` | Gate on failures, or on failures, gaps, and zero evaluated controls with `incomplete`. |
| `--min-severity LEVEL` | Set the failure floor to `informational`, `low`, `medium`, `high`, or `critical`. This flag alone enables the failure gate. An unknown severity blocks a severity gate. |
| `--junit FILE` | Write the check's JUnit report separately from stdout. |
| `--use-policy` | Load saved check defaults. Explicit flags override those defaults. |

The evidence commands exit with `0` on completion and `2` on error. A triggered check gate exits with `1` and still emits the result. Shell scripts that enforce gates should read the exit status as well as parse the result.

## Pin and compare runs

Run `rustscope capabilities --format json` offline to discover seven noninteractive commands. Each `argv` starts with the command name. Replace uppercase tokens with paths, run IDs and check IDs, then pass the tokens directly to `rustscope`. Discovery needs no state or project login.

With permission to write local history, run the following check. Omit `--save` for a file-only bundle workflow. HTTPS checks always save and require permission to contact the endpoint and write history.

```sh
rustscope check --bundle examples/release-41.json --format json --save --include-run-id --fail-on fail
```

Read the exit status immediately. On 0 or 1, parse stdout and pin the returned `run_id` as `BEFORE`. Preserve a triggered gate (1) in CI. On 2, stop and read stderr. Substitute the pinned ID below. Copy the full `checks[].id` from the report for `--id`.

```sh
rustscope report BEFORE --format json
rustscope next BEFORE --id A02-02/accounts-https --format json
rustscope check --bundle examples/release-42.json --format json --save --include-run-id --fail-on fail
```

Apply the same exit handling and pin the fresh result as `AFTER`. Run `rustscope diff BEFORE AFTER --format json`. Only `verified_fixed` confirms a fix. Empty results and `not_comparable` leave the question open. Use model advice only as a suggestion.

For older binaries without discovery or run IDs, save each check's JSON stdout to a distinct authorized file as shown above. Pass the paths to `next` and `diff`. Concurrent writers can change which run `latest` refers to.

## Browse, review, and export saved runs

`RUN` can be a run ID, `latest`, or `previous`. Omit it to use `latest`. Local history uses `history` without a project argument. For authenticated project reports, use `history PROJECT`.

| Command | Use |
|---|---|
| `history [--search TEXT] [--offset N] [--format text\|json]` | List local runs and discover IDs. |
| `save RESULT [--format text\|json]` | Save a result file to the local ledger. |
| `report [RUN] [--format text\|json]` | Read a saved assessment and any saved local advice. |
| `timeline [RUN] [--offset N] [--format text\|json]` | Show up to 50 saved observations in the selected scope, newest first. Pin an explicit run ID to navigate pages. |
| `coverage [RUN or RESULT] [--format text\|json]` | Explain which controls the report assessed, grouped by OWASP category and evidence source. |
| `findings [RUN] [FILTERS] [--format text\|json]` | List selected check records, review decisions, and comparison state. |
| `review CHECK_ID... --decision DECISION --author NAME --rationale NOTE [--review-date DATE] [--run RUN] [--format text\|json]` | Record a local review for one or more check IDs. `DATE` uses `YYYY-MM-DD`. |
| `export [RUN] [FILTERS] [--format FORMAT] [--output FILE]` | Write a filtered report as `json`, `csv`, `html`, `markdown`, or `junit`. The format defaults to the saved export format or JSON. Omit `--output` to write to stdout. |
| `advise [RUN] --local-model MODEL [--format text\|json]` | Request and save local Ollama advice for a completed run. Check verdicts stay as recorded. |
| `policy [--mode standard\|hardcore] [--fail-on fail\|incomplete] [--min-severity LEVEL] [--local-model MODEL] [--export-format FORMAT] [--reset]` | Read or set shared workbench defaults. Use `--reset` to clear defaults. The command returns JSON. |

For `findings` and `export`, use `--search TEXT`, `--verdict VALUE`, `--change VALUE`, `--decision VALUE`, `--severity LEVEL`, `--rule ID`, `--status VALUE`, or `--baseline RUN`. Filters combine. `--rule` uses the rule ID, such as `A02-02`. Verdicts include `pass`, `fail`, and `insufficient_evidence`. Change filters use comparison values such as `verified_fixed` or `not_comparable`. Status filters use lifecycle values such as `open`, `persistent`, `regressed`, or `unverified`.

Timeline entries carry unresolved failures across missing or incompatible captures. A fresh comparison can verify a fix only under the same control and policy. The URL response checks also require the same endpoint, HTTP status and media kind. A login page that returns the same status and media type requires additional application evidence to identify it. A failed transport attempt appears as an error outside the saved observations.

Reviews apply to the selected run ID. Use `--run RUN` to review the same capture after a new one arrives.

Valid review decisions are `confirmed`, `false_positive`, `accepted_risk`, and `awaiting_verification`. Use the full check ID including the resource name.

```sh
rustscope check --bundle examples/release-42.json --save
rustscope findings latest --verdict fail --format json
rustscope review A02-02/accounts-https --decision confirmed --author Alice --rationale "Matched the deployment capture"
rustscope export latest --verdict fail --format csv --output findings.csv
```

## Manage accounts, projects, and reports

| Command | Use |
|---|---|
| `account USER [--password]` | Create an account. It prints a token once by default. With `--password`, enter and confirm a password in the terminal. |
| `ls` | List accessible projects and your roles. |
| `new PROJECT` | Create a project you own. |
| `project rename PROJECT NAME` | Change the display name as owner. Quote a name that contains spaces. |
| `project member PROJECT USER viewer\|reviewer` | Assign a role to an existing account as owner. |
| `project remove-member PROJECT USER` | Remove a member as owner. |
| `import PROJECT FILE` | Import a UTF-8 report or assessment JSON file as owner. |
| `import PROJECT --run RUN` | Copy a saved local assessment into the project as owner. |
| `history PROJECT` | List imported and archived report IDs for this project. |
| `show PROJECT REPORT [-j\|--assessment]` | Display the report as text, print the structured JSON with `-j`, or emit only the saved assessment JSON with `--assessment`. |

Use the report ID printed by `history PROJECT` or `import`, such as `i:1`. Projects and workbench commands can share an `RUSTSCOPE_STATE` directory. [Import schema and sharing workflow](PROJECTS.md#import-and-read-a-report)

## Configure providers and generate guidance

| Command | Use |
|---|---|
| `--connect [PROVIDER]` | Configure a provider profile and select it as the default. |
| `providers` | List profiles and the default. |
| `provider add` | Create a named profile. |
| `provider edit PROFILE` | Edit a saved profile. |
| `provider remove PROFILE` | Remove a profile after confirmation. |
| `provider test PROFILE` | Request the model catalog and verify the configured model is listed. |
| `provider use PROFILE` | Set the default profile. |
| `models PROFILE` | List model IDs returned by the saved provider. |
| `run PROJECT` | Analyze the latest import or display its saved guidance. |
| `ai PROJECT REPORT [-r] [--provider PROFILE] [--model MODEL] [--background [--port PORT]]` | View or generate guidance. `-r` regenerates after confirmation. Use `--background` to share the workbench queue. |
| `job list [--port PORT]` | List the account's recent jobs. |
| `job status ID [--port PORT]` | Read a job's stage, progress, and any error. |
| `job cancel ID [--port PORT]` | Cancel a job before it saves. |
| `metrics [--port PORT]` | Read metrics for the running workbench session. |

Generation requires owner consent before the provider receives eligible finding metadata. `ai --background`, `job`, and `metrics` need a running workbench with the same state directory and use port 3101 by default. For another port, including 3100 when using `webapp`, pass `--port PORT`. [Provider settings, consent, and job limits](PROJECTS.md#configure-a-provider)
