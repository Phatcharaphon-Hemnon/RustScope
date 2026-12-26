# RustScope assessment clarity and advisor demo implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let a first-time user explain what RustScope checked, identify a failure, act on it and show whether the next build fixed it.

**Architecture:** The Rust evaluator and comparison engine own every decision. The CLI and embedded workbench present the same records. Use the existing shadcn/ui components for the overview and retain native detail views and local history.

**Tech Stack:** Rust 2024, SQLite, embedded HTML/CSS/JavaScript, React, shadcn/ui, Tailwind, Node.js 22 for builds, Python 3 fixtures and Playwright.

**Spec:** [Review contract](#review-contract) below, based on the Thai advisor feedback PDF, pages 1–2, and the [RustScope 2.0 plan](2026-12-22-rustscope-2.md). Baseline `02fe3ca` on `codex/rustscope-2`. The PDF is private and unnecessary for implementation.

## Global constraints

- Preserve one authorized HTTPS GET, 15-second timeout, no redirects, retries, crawling or active probes. TLS failure may prevent the GET. Reviewing saved results stays offline.
- Preserve sanitized URL reports. Never add raw paths, queries, bodies, header text, cookie names or values to URL findings. Use synthetic examples for screenshots.
- Keep six categories, existing rule IDs, JSON schemas, exit codes, saved reports, offline bundles, imports, CI gates and CLI/GUI parity. No new dependencies or authentication requirements.
- Preserve `pass`, `fail` and `insufficient_evidence`. Show **Not assessed** for the last one. Only `verified_fixed` closes a previous failure. Reviews and optional AI cannot change verdicts.
- Follow [DESIGN.md](../../../DESIGN.md) for type, spacing, icons, control sizes and focus. Rebuild tracked UI assets from source. Keep the shipped binary self-contained.

## Review focus

1. A URL-only A01 gap must never imply a broken access policy. Exercise it in tasks 1 and 2.
2. Multiple resources in one category must keep distinct results and links. Exercise them in task 3.
3. An absent baseline, stale record or missing current check must never imply a fix. Exercise them in tasks 3 and 5.
4. Long category names and verdicts must remain readable on a narrow screen. Exercise them in task 4.
5. A saved report with incomplete metadata must remain useful without invented remediation or a new request. Exercise it in task 5.

---

## Review contract

The advisor's main request was to make the current assessment understandable before adding more features. Use these decisions when feedback and the product differ.

| Feedback and meeting time | Current state | Decision |
| --- | --- | --- |
| Name the scan before URL entry, 15:17–15:29 | Form mentions one request | Use **HTTPS assessment** and name certificate, HSTS and visible Secure flags. “Header Scan” omits certificate validation. |
| Explain A01, 09:27–10:35 | Rust already compares policy, configuration and CI | Demonstrate the decision with fixtures. A missing observation says nothing about whether access was granted. |
| Clarify OWASP, source and verdict, 06:51–07:43 | Overview abbreviates categories. Coverage has full names. | Give category and specific check separate labels. Explain where evidence came from. A passed check covers only that check. |
| Summarize first, 10:35–11:22 | Comparison precedes current totals | Put current counts and failures first, then the full table and changes. |
| Explain failures, 11:22–11:38 and 14:49–15:02 | Detail already has reason, expected/observed, fix and verification | Reorder the existing facts into a concise explanation with optional technical evidence. |
| Simplify comparison and tabs, 04:35–06:51 and 12:36–12:50 | Five comparison states and nine sidebar destinations | Preserve the states and functionality. Group secondary destinations and explain uncertainty in context. |
| Defer advanced work, 14:32–15:29 | Optional local review already exists | Keep HARDCORE secondary. No expanded AI, authenticated scanning or additional OWASP categories in this milestone. |
| Document progress, 15:30–19:42 | Repository contains proposals and guides | Deliver a separate Thai Week 11 report using actual screenshots and verified milestones. |

## Execution and verification

Work from the repository root. Read [architecture](../../ARCHITECTURE.md), [project reports](../../PROJECTS.md), [checks](../../CHECKS.md) and [development setup](../../DEVELOPMENT.md). Use loopback TLS fixtures and disposable state. Record baseline failures separately. On Windows, release the test executable before rebuilding. Run the full integration suite on Linux.

For each task, run its new assertions before changing production code. Record the specific failure or existing passing behavior. Keep passing behavior intact. Commit each reviewed task separately. For every browser cycle use the following sequence with OpenSSL available and `CHROMIUM_PATH` pointing to Chromium. Run `npm --prefix ui ci` once before the first cycle.

```sh
npm --prefix ui run check:design
npm --prefix ui run build
cargo build --locked --bin rustscope --example demo-app
node tests/workbench_browser.cjs
```

### Task 1 · P0 · Prove the six decisions

**Files:** Extend `tests/url_check.py`, `tests/evidence.py` and `tests/parity.py`. Inspect `src/app/url_check.rs` and `src/evidence.rs`. Change Rust only for a reproduced discrepancy. Document the decision table in `docs/CHECKS.md`.

**Interface:** Read `checks[].id`, `rule_id`, `verdict`, `reason`, `expected`, `observed` and `evidence_refs`. Match records by ID, never by table position.

| Control | Positive and negative cases | Missing or unsupported case |
| --- | --- | --- |
| A01-01 route authorization | Matching allow and deny policies pass. Flip configuration or CI independently to fail. | URL alone, missing assertion or mismatched route cannot prove authorization. |
| A02-02 HSTS | URL max-age 31,536,000 passes, one second less fails. Missing header on a validated response fails. | No response leaves HSTS unassessed. |
| A04-URL / A04-04 | Trusted vs rejected certificate. Check the bundle's TLS minimum separately. | Timeout cannot prove invalid TLS. |
| A05-01 parameter binding | Matching bound call site and CI pass. Explicit unbound evidence fails. | No matching call-site evidence. |
| A07-URL / A07-07 | All visible cookies Secure vs one missing Secure. Bundle session policy has separate criteria. | No visible cookies cannot prove cookie safety. |
| A09-01 sign-in audit | Matching event vs missing event in a complete window after a completed sign-in. | Stale build or incomplete window. |

- [ ] Add missing fixture cases from the table and assert specific reasons, including `missing_route_role_policy_and_ci_assertion` for URL-only A01.
- [ ] Build the binary and run `python3 tests/url_check.py`, `python3 tests/evidence.py` and `python3 tests/parity.py`. Record any mismatches before editing the evaluator.
- [ ] Correct only proven defects in the owning rule. Document how a complete negative observation differs from absent evidence.
- [ ] Repeat all three suites and check identical IDs and verdicts through CLI and workbench. Commit as `test: pin six control decisions and evidence gaps`.

### Task 2 · P0 · Explain scope at entry and in saved results

**Files:** `src/app/viz.html`, `src/app/workbench.rs`, `docs/CLI.md`, `tests/cli.py`, `tests/workbench_browser.cjs`.

**Interface:** Use `#request-scope`, the existing check command help, `result.source.kind` and coverage source rows. Leave machine-readable output unchanged.

- [ ] Test empty state, New check, CLI help, URL-only, bundle-only and combined reports. Assert that a combined run identifies both sources and a bundle-only run never claims a network request.
- [ ] Run the browser cycle and `python3 tests/cli.py`. Confirm the current copy omits the checks or the combined scope.
- [ ] Add visible copy before submission. “One HTTPS request checks certificate validation, HSTS and the Secure flag on cookies returned here. Redirects are not followed.” Keep the authorization reminder. Explain that access control, SQL binding and audit logs require application evidence.
- [ ] Derive the saved summary from available sources. Keep supplemental policy observations distinct from scored checks. Mirror the limits in CLI help and the guide.
- [ ] Repeat both tests and check JSON stdout still parses as one document. Commit as `feat: explain HTTPS and application coverage before and after checks`.

### Task 3 · P1 · Lead with current failures

**Files:** `src/app/viz.html`, `src/app/viz-pages.js`, `ui/src/workbench.tsx`, `ui/src/styles.css`, `tests/workbench_browser.cjs`. Include changed generated `ui/dist/workbench.js` and `ui/dist/workbench.css` after rebuilding.

**Interface:** Extend the existing overview row with `category: string`. Use `categoryNames`, `controlTitle(check)`, `evidenceSource(row.source)` and `openFinding(check.id)`. Preserve the key and callback. Count current checks once by ID.

- [ ] Test build 42 with and without build 41. Assert the reading order below, exact totals and no comparison block without a baseline. Add two different resources under one rule and verify both links open their own IDs.
- [ ] Run the browser cycle. Confirm the existing comparison-first ordering and abbreviated categories fail the new assertions.
- [ ] Render this order using existing tokens and components.

```text
Orders demo · Build 42 · HTTPS + application evidence
1 failed     4 passed     1 not assessed
Needs attention
  A07   Response cookie missing Secure     Review fix
  A09   Audit evidence from another build  View requirements
Assessment
  OWASP category | Check | Source | Verdict
Changes since build 41
  Still failing | Not comparable | Verified fixed
```

- [ ] Show failures before evidence requests. Label HTTPS capture and application evidence in plain language. Keep all six full category names in the assessment and the gate status separate. Hide empty attention sections. Never call a zero-check report safe.
- [ ] Repeat the browser cycle for mixed, passing, empty and multi-resource runs. Verify keyboard activation. Commit as `feat: prioritize current failures and label OWASP checks`.

### Task 4 · P1 · Make the overview readable on phones

**Files:** `src/app/viz.html`, `ui/src/styles.css` if needed, `tests/workbench_browser.cjs`, `DESIGN.md` and regenerated assets if changed.

**Interface:** Inspect `#overview-coverage` rows and their rendered verdict badges after fonts load. Preserve table semantics and control sizes.

- [ ] At 320, 375, 390, 768 and 1380 CSS pixels, assert every visible verdict has one text line using a DOM Range over its text. Check bounds against its cell and viewport, horizontal overflow, long A09 names and visible keyboard focus.
- [ ] Run the browser cycle and capture the 390px failure. A document-width assertion alone cannot detect stacked letters.
- [ ] Scope desktop percentage widths to desktop. Give mobile verdicts intrinsic width and let long labels wrap independently. Stack source and verdict if necessary. Avoid clipping and font-size reductions.
- [ ] Repeat the cycle, inspect desktop and phone screenshots and document the responsive rule. Commit as `fix: keep assessment verdicts legible at narrow widths`.

### Task 5 · P1 · Explain each finding and comparison

**Files:** `src/app/viz.html`, `src/app/viz-pages.js`, `tests/workbench_browser.cjs`, `tests/evidence.py`, `tests/parity.py`.

**Interface:** Use existing `detail(item)`, `displayReason(reason)`, `check.fix`, `check.verify`, `check.job` and comparison status. Keep the original evidence and machine codes accessible.

- [ ] Test an A07 failure, URL-only A01, stale A09, missing candidate, unchanged result, new failure and legacy report lacking optional fields. Assert no additional network request when opening details.
- [ ] Run the browser cycle and both Python suites. Identify which plain-language prompts and missing-data fallbacks are absent.
- [ ] For failures, present what happened, why it matters, expected vs observed, fix and verification. Use reviewed rule-specific impact text. Keep technical references expandable. For A07 say “At least one cookie in this response lacked Secure.” Never invent a cookie name or claim an exploit occurred.
- [ ] For gaps, lead with the missing observation and how to collect it. For passes, state the exact check that passed. If old reports lack details, say “Not recorded in this report.” Never infer a fix from a missing field.
- [ ] Keep New failure, Still failing, Verified fixed, Not comparable and Unchanged. For stale A09 show “The audit evidence belongs to another build. Collect a fresh sign-in audit for build 42.” Derive the build label dynamically. Explain other causes separately. Keep before and after visible together.
- [ ] Repeat all three suites. Require build 41 → 42 to yield one verified fix, one persistent failure, one incomparable result, three unchanged and zero new. Commit as `feat: explain findings and unverified changes in context`.

### Task 6 · P2 · Simplify navigation without losing features

**Files:** `src/app/viz.html`, `tests/workbench_browser.cjs`, `DESIGN.md`, `README.md`.

**Interface:** Preserve existing view keys, navigation handlers, Projects and New check. Keep saved state, filters and keyboard behavior intact.

- [ ] Test keyboard access to all nine destinations, active indication, back navigation, deep links from Overview and mobile menu dismissal.
- [ ] Run the browser cycle and verify the current flat list lacks the proposed grouping.
- [ ] Keep Overview, Findings, Fixes and Compare primary. Group Site, Coverage, Timeline and Reports under an expandable “More” section. Keep HARDCORE as optional local review. Reveal an active nested destination automatically.
- [ ] Repeat the browser cycle. Confirm each destination is reachable within two actions from the open navigation. Update screenshots or navigation references affected by the change. Commit as `refactor: group secondary workbench views`.

### Task 7 · P3 · Verify the release and prepare the advisor meeting

**Files:** Create `docs/progress/week-11-th.md` and synthetic screenshots under `docs/progress/images/`. Read `docs/RSC.pdf` and `docs/Rustscope.pdf` to identify the approved objectives and schedule. Keep original proposals unchanged.

- [ ] Run the full gate below on Linux, plus the browser cycle. Review generated asset changes before committing. Record actual results and any platform gaps.

```sh
cargo fmt --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked
python3 tests/url_check.py
python3 tests/evidence.py
python3 tests/parity.py
python3 tests/project_parity.py
python3 tests/cli.py
python3 tests/web.py
python3 examples/demo-app/run.py --output target/advisor-demo
target/debug/rustscope diff target/advisor-demo/before.json target/advisor-demo/after.json --format json
target/debug/rustscope viz target/advisor-demo/after.json --baseline target/advisor-demo/before.json --no-open
```

- [ ] Capture entry, overview, A07 detail, A01 evidence gap from a separate URL-only fixture, comparison and mobile overview. Exclude session URLs, tokens and real customer data.
- [ ] Write the Thai progress report with a 2–3 line problem statement, numbered objectives, actual architecture and data flow, tools, annotated screens, completed design/development/testing, remaining work and next milestone. Compare planned Week 11 progress to verified delivery. Mark unknown percentages explicitly and resolve conflicting proposal versions with the team.
- [ ] Verify all Markdown links and images. Have a teammate explain the three verdicts from the screenshots and rehearse the demo below. Commit as `docs: prepare Week 11 assessment walkthrough`.

## Demo and definition of done

1. Enter a local fixture URL. Explain the three observable checks before running it. Open A01 and explain why the result is **Not assessed**.
2. Open Orders build 42 with application evidence. Point to four passes, one failure and one gap. Open A07-URL and show the missing Secure flag, remediation and recheck instructions.
3. Compare builds 41 and 42. Show A02-02 improving from 60 seconds to one year, A07-URL still failing and A09-01/orders-sign-in awaiting fresh evidence.
4. Match the CLI diff to the browser, show the phone layout and open the progress report. The walkthrough must work without AI, an external target or manual JSON editing.
