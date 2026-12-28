# RustScope CLI for people and agents — implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal** — A developer can identify a failure, an evidence gap and the next action in one terminal screen. An agent can discover the workflow, pin a run and verify a fix without scraping the terminal, opening a browser or calling a model.

**Architecture** — Retain the Rust evaluator, shared operations and reports. Put presentation in a private child module of `evidence_cli.rs`. Use the existing JSON contract for automation with two opt-in additions for discovery and saved run identity.

**Tech stack** — Rust 2024, serde_json, Python subprocess tests and existing loopback fixtures. No new dependencies.

**Spec** — [Terminal and automation contract](#terminal-and-automation-contract) below, [current commands](../../CLI.md), [evidence semantics](../../CHECKS.md) and [agent instructions](../../../AGENTS.md). Baseline `2e4e318`. This is a proposal, not a list of shipped flags.

## Terminal and automation contract

Aim for this first screen on the Orders demo, using the existing verdicts and comparison counts. Sample labels and abbreviated endpoint IDs are display text only.

```text
Orders demo / loopback / build 42
1 failed    1 not assessed    4 passed

Failed        A07  Cookie Secure flag    HTTPS
  At least one cookie lacked Secure.
  Fix     Set Secure on cookies intended for HTTPS-only transmission.
Not assessed  A09  Sign-in audit         Application
  The capture belongs to another build or revision.
  Verify  Repeat the CI sign-in and export the complete audit window.
```

```text
Orders demo / loopback / build 41 -> 42
0 new    1 still failing    1 not comparable    1 verified fixed    3 unchanged

Still failing   A07  Cookie Secure flag    0 -> 0 cookies with Secure
Not comparable  A09  Sign-in audit         Fresh evidence needed
Verified fixed  A02  HSTS                  60 -> 31536000 seconds
```

Keep full records below the summary. Use aligned, readable plain text in Windows terminals, Unix terminals and logs. Keep short labels in fixed columns and place long values on indented lines. Target 80 columns for the common summary. A long, user-supplied value may wrap. Avoid terminal detection, color-only meaning, interactive prompts and a new TUI.

Agents should use `--format json`. Existing JSON invocations keep their current document shape, including arrays from `next` and `findings`. Offer `capabilities --format json` for local workflow discovery and `check --format json --include-run-id` for exact run identity. The latter adds only a top-level `run_id` to the emitted copy. Keep the report usable as input to `diff` and `next`. Neither addition needs AI.

## Global constraints

- Do not change assessments, gates, evidence freshness, sorting of JSON, stored records, exports, project authentication, browser behavior or network limits. Preserve one authorized HTTPS request. Use only local fixtures in tests.
- Leave stdout for the requested result. Exit 0 means completion, 1 means a triggered check gate with a usable result, 2 means command error. Diagnostics stay on stderr. Never suggest a fix was verified from a review decision or a missing capture.
- Keep CLI and browser terminology consistent. Use the browser labels in `src/app/viz.html` as copy references only. Never parse HTML to obtain verdicts. Treat report fields and model advice as untrusted data.

## Review focus

1. Two endpoints with the same short prefix must remain distinguishable. Task 1.
2. Missing or stale evidence and zero evaluated controls must never read as success. Task 2.
3. A regression must remain visible without being counted twice. Task 3.
4. Concurrent writers must not cause the agent to select someone else's run. Task 4.
5. Unknown codes, redirected output and invalid arguments must not corrupt the machine contract. Tasks 1 and 5.

## Execution

Start with `cargo build --locked --bin rustscope --example demo-app`. Run integration tests on Linux with OpenSSL and a temporary `RUSTSCOPE_STATE`. On Windows substitute `python` for `python3`. Call new Python test functions from the existing script entry points.

### Task 1 — Make coverage and findings scannable

**Files** — Create `src/app/evidence_cli/text.rs`. Modify `src/app/evidence_cli.rs` and `tests/evidence.py`.

**Interfaces** — Expose to the parent module `label(code: &str) -> String`, `display_ids(ids: &[String]) -> BTreeMap<String, String>`, `coverage(out: &mut impl Write, data: &Value) -> io::Result<()>` and `findings(out: &mut impl Write, rows: &[Value]) -> io::Result<()>`. Use the parent's `clean` and `safe_field`.

- [ ] Add Rust tests `labels_keep_unknowns_safe` and `endpoint_prefix_collision`. Assert `insufficient_evidence` becomes `Not assessed`, `stale_capture` explains the build mismatch and unknown values retain readable text without control characters. Two distinct 64-hex hashes sharing eight digits must produce distinct labels. Preserve `A02-02/accounts-https` unchanged.
- [ ] Add `test_text_coverage(folder)` using release 42 and a disposable saved run. Check an application source, the missing receipts capture, retained review status and an empty findings selection. Assert no ANSI escapes or raw `missing_capture` in text. Run `python3 tests/evidence.py` and confirm the existing output fails.
- [ ] Declare `mod text;` in `evidence_cli.rs`. Handle known verdicts, sources, reasons, actions and review decisions explicitly. For unknown codes replace underscores with spaces after sanitization. Abbreviate only exact `RULE/endpoint-<64 hex>` resources to an eight-digit prefix with an ellipsis, expanding colliding prefixes until unique within the command. Offer a full-ID hint via `--format json`. Never shorten input selectors, saved run IDs or JSON.
- [ ] Route only text branches through the new renderers. Preserve one coverage row per category and source, missing reasons, next steps and filtered finding identity. Use category names from `crate::domain::SUPPORTED_OWASP_CATEGORIES`. Show `No matching findings.` for an empty selection. Never infer check totals from coverage rows.
- [ ] Run `cargo test --locked evidence_cli`, rebuild and run `python3 tests/evidence.py`. Expect both suites green. Commit as `Make terminal coverage and findings readable`.

### Task 2 — Lead with outcomes and next actions

**Files** — Modify `src/app/evidence_cli.rs`, `src/app/evidence_cli/text.rs` and `tests/evidence.py`.

**Interfaces** — Add `assessment(out: &mut impl Write, result: &Value) -> io::Result<()>` and `actions(out: &mut impl Write, entries: &[Value]) -> io::Result<()>` using Task 1 helpers. Keep `print_check` as the shared stdout adapter for check, report and advise.

- [ ] Add `test_text_priorities(folder)`. For release 42 with `--fail-on incomplete`, assert exit 1, the blocked gate and counts precede details, accounts fails, receipts is not assessed, and passed checks follow. Assert a zero-evaluated fixture explains the gate and never says all passed. For `next --id A02-02/accounts-https` require the actual location, change and verification. Run `python3 tests/evidence.py` to see the ordering failure.
- [ ] Render `coverage.total` and recorded gate state first. Distinguish disabled, triggered and satisfied gates. Omit the gate claim for older reports lacking it. Show failures then gaps then passes, stable within each group. Keep severity, location, expected, observed, capture job, verification, gate reasons and advisory text available. Show fix guidance only for failures. Place short reasons and actions above technical fields.
- [ ] Keep grouped actions in engine order. Label the basis as confirmed, suggested or evidence gap. Print the recorded change, location, verification and example once per group. Retain every related ID and the existing no-match message. Keep exact `--id` matching before any shortening.
- [ ] Rebuild and run `python3 tests/evidence.py` and `python3 tests/parity.py`. Check plain text at 80 and 120 columns for the demo. Commit as `Put failed checks and evidence gaps first`.

### Task 3 — Summarize comparisons without losing history

**Files** — Modify `src/app/evidence_cli.rs`, `src/app/evidence_cli/text.rs` and `tests/evidence.py`.

**Interfaces** — Add `comparison(out: &mut impl Write, diff: &Value) -> io::Result<()>`. Share row formatting with the existing `print_change` used by timeline. Read `counts`, `status`, `trend`, `reason` and `delta` as returned.

- [ ] Add `test_text_diff(folder)` asserting release 41 → 42 shows 0 new, 1 still failing, 1 not comparable, 10 verified fixed and 5 unchanged before rows. Add a Rust `regression_is_one_change` fixture with `status=new`, `trend=regression`, checking one row and a single count. Verify stale and missing candidates stay not comparable. Run the Python suite and confirm the missing summary.
- [ ] Render counts from the diff. Prioritize new, persistent, not comparable, verified fixed and unchanged rows, retaining all IDs, meaningful reasons and numeric deltas with units. Display regression as a refinement of new. Preserve timeline order, pending counts and pagination.
- [ ] Run `cargo test --locked evidence_cli`, rebuild, then run `python3 tests/evidence.py` and `python3 tests/parity.py`. Commit as `Summarize terminal build comparisons`.

### Task 4 — Return the precise run an agent created

**Files** — Modify `src/app/evidence_cli.rs`, `tests/evidence.py`, `tests/parity.py` and `tests/url_check.py`.

**Interfaces** — Add the check-only switch `--include-run-id` to `CHECK_HELP` and `Options::parse` for check. Consume the existing `(Value, Option<String>)` from `workbench::assess`. Leave the evaluator, persistence and ordinary JSON untouched.

- [ ] Add `test_agent_run_identity(folder)`. Assert ordinary JSON has no new key, opt-in unsaved bundle gives `run_id: null`, saved bundle returns a string even on exit 1, and using the option with text exits 2 with empty stdout before saving. In `tests/url_check.py` opt in on the first subprocess call only, pop and compare the returned ID to the saved view ID before asserting report equality, and retain the single-request assertion. Run `python3 tests/evidence.py` and expect an unknown option error.
- [ ] Reject invalid flag combinations before calling `assess`. After persistence and JUnit handling, insert `run_id` into only the requested output copy. Never query latest to derive identity. Preserve saved-run diagnostics on stderr.
- [ ] In `tests/parity.py` save another run through the open workbench between the agent check and its read-back. Assert `report <returned-id> --format json` equals the first document minus `run_id`, and `next` and `diff` still accept the opt-in document as a file.
- [ ] Rebuild and run `python3 tests/evidence.py`, `python3 tests/parity.py` and `python3 tests/url_check.py`. Expect clean JSON, matching identities and unchanged redaction. Commit as `Expose saved run identity to automated callers on request`.

### Task 5 — Make the local workflow discoverable and document it

**Files** — Modify `src/app/cli.rs`, `src/app/evidence_cli.rs`, `src/app/workbench.rs` (help only), `tests/evidence.py`, `AGENTS.md` and `docs/CLI.md`.

**Interfaces** — Add `capabilities --format json` to local dispatch with `fn capabilities(args: &[&str]) -> Result<()>`. Scope version 1 to check, history, report, coverage, findings, next and diff. Emit `schema_version: 1`, package `version`, `commands`, `exit_codes` and `verdicts`. Each command entry includes `name`, example `argv` as a token array, `result_kind` (object or array), and `saves` (never or URL/explicit save). Require the JSON flag or show usage. Do not start viz, open state, contact a model or inspect a target.

- [ ] Add `test_agent_discovery(folder)` with stdin closed and no saved state. Assert the seven entries, three verdict codes and exit mapping `0=completed`, `1=gate_triggered`, `2=error`. Run the script and expect unknown command.
- [ ] Implement the command and help. Use offline examples with placeholders for paths and pinned IDs. Execute each example after substitution against disposable fixtures. Assert exactly one parseable JSON document on success or triggered gate, arrays for findings and next, and empty stdout plus diagnostics for invalid input. Verify full endpoint IDs and original reason codes survive.
- [ ] Document a short workflow in the CLI guide and link from AGENTS.md. Discover capabilities, run check with JSON and optional save, read the exit status, pin the returned ID, inspect exact check IDs, call next, then diff against a fresh run. Explain legacy fallback using result files without relying on latest, advisory-only model output, noninteractive local commands and explicit authorization for writes. Avoid treating empty results or `not_comparable` as a fix.
- [ ] Run `cargo fmt --check`, `cargo test --locked`, rebuild, then run `python3 tests/cli.py`, `python3 tests/evidence.py`, `python3 tests/url_check.py`, `python3 tests/parity.py` and `python3 tests/project_parity.py`. Verify the existing Windows and Linux CI checks. Commit as `Document and test machine-readable CLI discovery`.

## Acceptance demo

Show the Orders builds side by side in CLI text and viz. The cookie check still fails, HSTS is verified fixed and sign-in evidence needs a new capture. Repeat headlessly with a second writer saving a run. The agent must retrieve its own result by ID and reach the same three conclusions without reading a single display label.
