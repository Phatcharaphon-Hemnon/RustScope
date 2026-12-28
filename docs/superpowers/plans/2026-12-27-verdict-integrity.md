# RustScope verdict integrity and review usability implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the six-control assessment trustworthy when input is malformed, make the demo verifiable and keep the first explanation in view on mobile.

**Architecture:** Rust owns decisions and structured evidence. The CLI and local browser explain them. Only synthetic fixtures and the local demo exercise the changes.

**Tech stack:** Rust 2024, SQLx, Python 3, embedded HTML, shadcn/ui and Chromium.

**Spec:** [Advisor feedback and demo](2026-12-25-professor-feedback.md) plus the reproduced review findings at 135efca.

## Global constraints

Keep existing IDs, policies, untimed bundle support, JSON compatibility, single authorized GET, redaction, and all existing CLI and browser features. Keep typography, color, controls and navigation. No probes or external test targets. Use synthetic data and disposable state. Never invent team progress or verification results. Work from the project root, follow AGENTS.md, reproduce failures and rerun focused tests, review your diff and commit only owned paths.

## Review focus

Malformed timestamps must not become untimed observations. HSTS syntax and scoring must agree. Missing field names must come from fixed schemas and never reveal input values. The demo must actually bind its parameter. A phone user must land at the start of a finding.

### Task 1: Validate time and explain missing evidence

- [ ] Exercise the failing A01 baseline with string timestamp "200" and a passing build at 100. Cover single and repeated observations, imported results, legitimate absent timestamps, and a real fresh pass.
- [ ] In src/evidence.rs reject invalid provided timestamp values at input and comparison boundaries without breaking legitimate legacy records. Check history comparisons too.
- [ ] For incomplete evidence across the six controls expose actionable, safe field-specific guidance via existing verify text or compatible structured output. Keep generic fallback where the cause is uncertain. Never echo untrusted data. Test separate missing A01 fields and representative nested or typed evidence.
- [ ] Run focused Rust and tests/evidence.py tests, verify CLI/browser propagation, and commit.

### Task 2: Make drill-downs readable

- [ ] In tests/workbench_browser.cjs reproduce the 390×660 landing issue using the failed overview card with a baseline, both Enter and click. Cover desktop and mobile.
- [ ] In src/app/viz.html use consistent focus and scrolling for finding entry points. Ensure the heading and explanation are visible, preserve keyboard navigation and comparison selection.
- [ ] Prevent midword wrapping of short labels such as Difference and Changed in comparison tables while preserving narrow-screen usability. Keep design tokens. Run browser regression and design checks, inspect the demo and commit.

### Task 3: Verify the demo query binding

- [ ] Replace the literal parameterization claim at examples/demo-app/main.rs with evidence tied to the actual SQLx query and binding used at the named call site. Avoid substring-only detection, hardcoded success, or new dependencies.
- [ ] Add negative and positive tests for binding and functional behavior. Missing proof must not pass. Preserve the two-build outcomes and document the limits of the demo in examples/demo-app if needed.
- [ ] Run the example tests explicitly and the local demo. Ensure CI runs added tests. Commit.

### Task 4: Make HSTS decisions consistent

- [ ] Reproduce the malformed directive and repeated includeSubDomains cases with tests/url_check.py and bundle fixtures. Cover existing valid, absent, unavailable and max-age boundary cases.
- [ ] Share syntax validation between src/evidence.rs and src/app/url_check/policies.rs using a narrowly scoped module or helper. Malformed or conflicting HSTS must not pass, and no response stays unassessed. Keep raw header data out of URL reports and preserve valid extensions.
- [ ] Run Rust and both URL and bundle tests, confirm consistency, commit.

### Task 5: Reconcile documentation and verify release

- [ ] Repair corrupt punctuation in docs/CHECKS.md, document time semantics, missing evidence guidance, HSTS and demo limits. Update affected screenshots and docs/progress/week-11-th.md. Retain a clear distinction between verified engineering work and team estimates.
- [ ] Verify changed links and images, run formatting, Clippy, locked Rust tests, six Linux integration scripts, deterministic UI build, browser tests and the two-build demo.
- [ ] Review all task diffs against the advisor feedback. Confirm 4 passes, 1 failure, 1 gap and 1 verified fix in the demo, push the branch and check GitHub Actions.
