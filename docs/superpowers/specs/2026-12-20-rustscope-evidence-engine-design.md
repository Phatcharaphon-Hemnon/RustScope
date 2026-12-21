# RustScope · From a failed build to a verified fix

**Design draft · Headless CLI first**

Historical design draft. For the current workflow and references, see the [archive index](../../ARCHIVE.md).

When a build fails, RustScope should tell the developer **which change to make, which resources it affects, and what evidence would prove the fix**. The same Rust binary serves terminal users, CI agents, and a local browser workbench. A file-based check runs offline without an account, database, browser, or model.

The [current application](../../ARCHITECTURE.md) explains imported findings. This draft proposes a Rust evaluator that reaches its own verdicts from supplied build artifacts. The examples below illustrate the proposed behavior.

## The first demo

Twelve HTTPS hosts fail the same header check in release 41. A deployment export ties eleven of them to one shared setting. The twelfth host has its own override. The developer should see two edits and be able to inspect all twelve observations.

```text
Checkout   production   41 → 42                10 verified · 1 failed · 1 unknown

Setting                         Affected     Latest evidence          Next action
deploy/proxy.conf:38             11 hosts     10 passed, 1 missing     Refresh receipts capture
deploy/accounts.conf:17           1 host       1 failed                 Update accounts override
```

The developer fixed the shared setting. Ten hosts now meet policy. The receipts capture is missing, and the accounts override still returns the old value. The next run needs a fresh receipts capture and evidence for the corrected override. A reviewer can see why the build still fails without opening twelve tickets.

## Workflows to carry over from Burp Suite

Reuse the [current dashboard, project history, filters, and exports](../../../src/app/web/app.js) and the [archive reader](../../../src/app/services.rs). The middle column describes the current checkout. The last column defines the additions to RustScope.

| Workflow | Available today | Design for RustScope |
| --- | --- | --- |
| [Project dashboard](https://portswigger.net/burp/documentation/dast/user-guide/reference/site-level-view) | Project and report counts, recent reports, paged history | Select an environment and baseline. Open any change count as a filtered list. Show lost coverage alongside fixes. |
| [Issue list and detail](https://portswigger.net/burp/documentation/dast/user-guide/work-with-scan-results/viewing-issues) | Category filtering and recorded findings | Search by resource, rule, or file. Sort by severity, group by rule or effective setting, and keep the selection while switching views. |
| [Evidence comparison](https://portswigger.net/burp/documentation/desktop/tools/comparer) | Recorded headers and archived entries | Select two sanitized records. Jump to the next changed field, switch between field and text views, and copy the relevant difference. |
| [Issue management](https://portswigger.net/burp/documentation/dast/user-guide/work-with-scan-results/managing-issues) | Historical reviewer decisions | Add notes, bulk triage, a decision history, and a queue for items awaiting verification. |
| [CI policy](https://portswigger.net/burp/documentation/dast/user-guide/ci-cd/ci-driven-scans/create-config) | Interactive project commands and JSON export | Run without prompts, select severity thresholds, explain the build decision, and write JUnit XML for CI alongside JSON. |
| [Reporting](https://portswigger.net/burp/documentation/dast/user-guide/reference/reports) | Text and JSON downloads | Export a filtered CSV, a self-contained HTML report, or a Markdown ticket with evidence, source revision, and verification steps. |
| [Agent access](https://portswigger.net/burp/documentation/dast/user-guide/using-ai) | Optional model guidance on imported reports | Let agents read a stable local work queue and retrieve one action with all affected check IDs. |

## One workflow for developers and agents

```sh
rustscope check --bundle release-41.json --format json > before.json
rustscope check --bundle release-42.json --format json > after.json
rustscope diff before.json after.json --format json
rustscope next after.json --format json
rustscope viz after.json --baseline before.json
```

**First run.** Ship the two example bundles above with the binary's documentation. A developer can run the example, edit one observation, and see exactly which verdict changed. For a real project, keep expected controls in a versioned project manifest. Let CI supply recorded response metadata, sanitized audit exports, and deployment mappings. A local `bundle` command assembles these inputs into a portable JSON file. Make the same input schema available to CI producers that already export JSON.

**Every pull request.** Run the full applicable ruleset, then show changes relative to the selected baseline. Lead with new failures, lost coverage, persistent failures, and verified fixes. Include a reason for every gate decision. Keep the full results available even when a developer filters the display to changed resources.

**After an edit.** A focused verification can refresh evidence for one resource in the same build. Save the rerun as a new observation with its capture time and preserve the original. A new build requires fresh evidence for its expected controls. Earlier green results belong to their original build. Keep unresolved items visible through missing captures.

## Group by the change a developer can make

Use the project's deployment mapping to trace each observation back to an effective setting. Record the source revision, stable setting ID, precedence of overrides, and file location when supplied.

- Group failures only when evidence identifies the same effective setting and compatible fixes. Keep resources with explicit overrides in their own groups. A shared rule ID or identical error message is insufficient to infer a common cause.
- Show the evidence behind the group. If the mapping is absent or ambiguous, show the individual findings and request the missing mapping. A suspected relationship can appear as a suggestion.
- Count verdicts per resource. A group can shrink as members pass. Retain the original membership in the comparison so reviewers can spot a dropped resource or a newly introduced override.
- For each edit, list the affected checks, the setting to inspect, expected value, and verification steps. For missing evidence, name the artifact and producing CI job when known. Deduplicate requests for the same artifact.

The proposed `next` command gives an agent a compact work queue from a saved result. It works without a provider, credentials, or access to the original application. The browser renders the same queue. An agent can retrieve one item with `rustscope next after.json --id A02-02/accounts-https --format json`.

```json
[
  {
    "action": "edit_setting",
    "setting_id": "accounts.hsts",
    "location": "deploy/accounts.conf:17",
    "check_ids": ["A02-02/accounts-https"],
    "evidence_refs": ["responses/accounts-42", "deployment/accounts-42"],
    "change": "Raise the accounts override from 60 to at least 31536000 seconds.",
    "verify": {
      "job": "capture-https-headers",
      "resource": "accounts-https",
      "requires": "A fresh HTTPS capture meeting the original minimum"
    }
  }
]
```

An action is either `edit_setting`, `inspect_source`, or `collect_evidence`. Return a JSON array, ordered by highest affected severity, then affected count, then stable ID. An ID filter selects the action containing that check and preserves the full affected set. Job names and file paths are references. Treat supplied text as data throughout the CLI, browser, and model review.

## What the first release checks

Start with two rules from the [existing catalog](../../../src/catalog.tsv). They exercise two distinct types of evidence. One inspects a response. The other correlates records from a CI test and an audit log.

| Rule | Evidence required | Failure | Fix and verification |
| --- | --- | --- | --- |
| A02-02 · HTTPS enforcement | A minimum HSTS lifetime and a complete HTTPS header capture for the designated host | The required header is absent, malformed, or below the minimum. | Set the header at the HTTPS response boundary. Capture a fresh response for the same host and check the lifetime. |
| A09-01 · Sign-in events | A recorded CI sign-in event, its correlation ID, and a complete audit export covering the expected time window | The matching audit event is absent or lacks the required outcome or timestamp. | Check the sign-in event emitter and log delivery. Repeat the CI test and match the new event to its audit record. |

**A missing record and a missing capture mean different things.** An empty, complete audit export for a completed test window can prove a required event is missing. A truncated export, an unrelated revision, or a test that never ran yields `insufficient_evidence`. Track alert delivery separately under `A09-04` so a recorded sign-in alone cannot establish that an alert reached its destination.

## Evidence and results

A bundle declares a schema version, project, environment, revision, and build ID. Each expected control names a rule, stable resource ID, and applicable policy. Each observation identifies its source, the build it describes, and the resource it covers. Record capture completeness and time windows where the rule needs them.

Use stable resource IDs across releases. A route and role, a host, or a named CI scenario can identify the subject of a check. Per-run event IDs, timestamps, and source line numbers belong in the evidence.

| Verdict | Meaning |
| --- | --- |
| `pass` | Current evidence satisfies the declared requirement. |
| `fail` | Current evidence demonstrates a specific violation. |
| `insufficient_evidence` | Evidence is missing, stale, incomplete, unsupported, or too inconsistent to decide. Name the gap and the artifact needed to resolve it. |

Report coverage as counts of these three verdicts per rule and OWASP category. A category with zero evaluated controls has no verified coverage. An invalid bundle, such as one with no project identity or duplicate control identities, is an input error.

The result includes the schema and ruleset versions, release identity, coverage, and a sorted list of checks. Include the rule version and effective policy so comparisons can detect changes. A check ID identifies the rule and resource within a project and environment. The following example shows one proposed check record from release 41.

```json
{
  "id": "A02-02/checkout-https",
  "rule_id": "A02-02",
  "rule_version": "1",
  "category": "A02:2025",
  "resource": "checkout-https",
  "verdict": "fail",
  "severity": "medium",
  "expected": { "min_max_age_seconds": 31536000 },
  "observed": { "max_age_seconds": 60 },
  "evidence_refs": ["responses/checkout-41", "policy/checkout-https"],
  "location": "deploy/proxy.conf:38",
  "fix": "Set the HSTS max-age on the checkout HTTPS host to at least 31536000 seconds.",
  "verify": "Capture a new HTTPS response for checkout and check the HSTS lifetime."
}
```

Include a source location only when the bundle identifies it. Where the bundle supplies only a response or audit record, cite its reference and describe the setting to inspect. Keep raw cookies, credentials, and log bodies out of the result.

## CLI contract for agents

Dispatch file-based commands before the [interactive login and state lock](../../../src/app/cli.rs). This lets CI run checks while a developer reviews results in the browser. The evaluator reads local files and performs no network requests.

- `check --bundle FILE --format json` writes one JSON document to stdout. Send diagnostics to stderr. Sort by rule and resource so repeated runs over identical input produce comparable output.
- Add `--fail-on fail` to break the build on any failed control. Use `--fail-on incomplete` to also break the build for insufficient evidence or zero evaluated controls. Without a gate, the caller decides how to act on the verdicts.
- For a severity gate, add `--min-severity high` to count high and critical failures. Surface unknown severities for review and treat them as blocking under a severity gate. A strict completeness gate still blocks missing evidence. Return the effective gate, triggering IDs, and reason codes in JSON.
- `--junit PATH` adds a CI report with one test case per check. A failed check maps to a failure, insufficient evidence to a skipped test with a reason, and a pass to a successful test. The CLI exit code reflects the selected gate. Preserve the complete JSON result when the gate triggers.
- `diff BEFORE AFTER --format json` reads two result files and reports changes by stable check ID. Reject unrelated projects, different environments, and unsupported result schemas.

| Exit | Meaning for automation |
| --- | --- |
| `0` | The command completed and any selected gate passed. Read the JSON for individual verdicts. |
| `1` | The selected gate triggered. The complete JSON result is available. |
| `2` | The command could not complete. Read stderr and discard partial output. |

## Tracking a finding across releases

Each check has a verdict for one build. Its change status describes the comparison with a selected baseline. For example, a build can pass a relaxed policy while the original finding stays open. Show both values in the JSON diff and the browser.

Build on the [existing comparison logic](../../../src/domain.rs). Match by rule and resource within the same project and environment. Preserve the match when inputs move in the file or the source line changes. Include both build IDs, evidence references, and the reason for each change.

| Baseline | Candidate | Change |
| --- | --- | --- |
| No recorded failure | Fails | New relative to this baseline |
| Fails | Fails under the same rule version and policy | Persistent |
| Fails | Passes with fresh evidence under the same rule version and policy | Verified fixed |
| Fails | Missing control, insufficient evidence, changed rule version, or changed policy | Not comparable · keep open |

For saved history, carry unresolved findings through gaps in coverage. If build 41 fails, 42 has no capture, and 43 passes, compare 43 with the open finding from 41. A two-file diff can only describe the supplied pair. Label a failure as a regression only when the available history shows a failure, a verified fix, and a subsequent comparable failure. [PortSwigger’s issue history workflow](https://portswigger.net/burp/documentation/dast/user-guide/work-with-scan-results/track-issues)

Publish the supported command syntax, JSON examples, exit codes, and a fix-verification walkthrough in [AGENTS.md](../../../AGENTS.md) as each command ships.

## Next four checks

Keep the six requested OWASP Top 10:2025 categories as reporting labels. Document the exact requirement, supported evidence, and versioned ASVS reference where applicable for each implemented rule. [OWASP Top 10:2025](https://top10.owasp.org/2025/) · [OWASP ASVS](https://asvs.owasp.org/)

| Category | First check | Evidence to cite |
| --- | --- | --- |
| A01 · Broken Access Control | Compare a route's expected role permissions with its exported authorization configuration and CI assertions. | Route, role, policy entry, and test assertion |
| A04 · Cryptographic Failures | Compare supplied TLS configuration and certificate-validation results with the project's transport policy. Treat a timeout as missing evidence. | Host, TLS setting, and certificate record |
| A05 · Injection | Check parameterized query use in supported data-access code using supplied source and related CI assertions. Mark unsupported frameworks as unverified. | Query call site, supported framework, and test reference |
| A07 · Authentication Failures | Compare designated session-cookie attributes and expiry settings with session policy. | Redacted cookie attributes and session middleware setting |

## Browser workbench

`rustscope viz` starts the [localhost server](../../../src/app/web.rs), prints the URL, and opens the default browser when available. The reviewer opens a result file and optionally selects a baseline. With file arguments, open directly on the comparison. Read the files supplied to the process and expose the results through a session-scoped view. Keep filesystem access out of browser requests.

Start with a release summary. Selecting a count filters the list by verdict, severity, or change status. Group checks by rule and expand a group to see affected resources. Keep the list and active filters visible while the reviewer inspects a resource. [PortSwigger’s grouped issue views](https://portswigger.net/burp/documentation/dast/user-guide/work-with-scan-results/viewing-issues)

```text
Checkout  /  production  /  release 42                 Baseline 41
10 verified fixed      1 persistent      1 not comparable

Action queue              Evidence             Release 41     Release 42
> Accounts override       HSTS max-age         60 s           60 s
  Receipts capture        Required minimum     31,536,000 s   31,536,000 s
                          Source               deploy/accounts.conf:17
Verified fixes (10)       Change               Persistent
                          Copy fix details     Compare records
```

The detail pane should answer three questions in order. [PortSwigger’s issue details](https://portswigger.net/burp/documentation/dast/user-guide/reference/issue-details)

1. **What triggered the verdict?** Highlight the decisive field and its expected value. For an incomplete capture, show the missing artifact and how to obtain it.
2. **Where can I fix it?** Show the location when available, the recommended change, and the CI check that verifies it. Let the reviewer copy the stable check ID for a ticket or agent.
3. **What changed?** Show the previous and current evidence side by side. When saved history exists, show the sequence of verdicts, including gaps. Preserve the original build snapshot.

### Compare any two records

Select two records from the evidence pane, including two resources in the same release. For HTTP metadata, compare status and headers by field, ignoring header name casing and preserving repeated values. For audit records, align matching event fields. Show additions, removals, and changes with labels and allow keyboard navigation. Display the original sanitized text when available. If a capture is incomplete, label the gap explicitly. Only the versioned rule evaluator can verify a fix.

### Triage and handoff

Reviewers and owners can record a decision, rationale, and optional review date on a saved finding. Offer confirmed, false positive, accepted risk, and awaiting verification. Preview the affected check IDs before a bulk action. Record the author, timestamp, old value, and new value in project history. Reopen review if the supporting evidence or policy changes. The decision sits beside the automated verdict. Only explicit CI policy can change gate behavior.

An HTML report opens offline with a summary, evidence references, and the verification steps for each selected item. Include project, environment, build IDs, active filters, export scope, and total counts. For a ticket, copy a single edit and all its affected checks as Markdown. Keep the report and clipboard content redacted.

Keep `webapp` available for existing workflows. Use the current roles and state lock for saved projects and retain access to archived report IDs.

## HARDCORE and local model review

```sh
rustscope check --bundle release-42.json --mode hardcore --format json
```

Standard mode runs every applicable check. Each rule defines which evidence determines its verdict. For HSTS, the recorded response shows what the client received. The proxy configuration can help explain that result.

HARDCORE adds a consistency review across artifacts. If a proxy export specifies a year of HSTS coverage and the matching response shows 60 seconds, preserve the observed failure and flag the configuration mismatch. Identify stale observations and gaps in coverage even when the model is offline.

An operator can explicitly select a local model for advisory review. Send only redacted summaries and validated check references. The model can explain discrepancies, suggest fixes, and identify the next piece of evidence to collect. Reject unknown check IDs and malformed responses. Label suggestions as advisory. A timeout or invalid reply leaves the Rust verdicts, comparison, and CI exit code intact.

## Acceptance criteria

| Milestone | What must work end to end |
| --- | --- |
| 1 · Headless A02 and A09 | Run from CI with no terminal or model. Cover all three verdicts, invalid input, both gates, and a two-release diff. Verify that missing evidence and a weaker policy cannot close a failure. Run the twelve-host example through `next`. Verify two edit groups in build 41 and one edit plus one missing capture in build 42. |
| 2 · Six categories | Add pass, fail, and insufficient-evidence fixtures for each new rule. Check the reported source location and the action a developer should take. |
| 3 · Browser | Open the same result and baseline in `viz`. Follow a summary count to a resource, compare evidence, and locate the matching JSON check. Verify coverage, history across gaps, bulk review permissions, and archive access. |
| 4 · HARDCORE | Exercise conflicting artifacts, unavailable models, malformed advice, and unknown references. Verify that optional advice cannot change the build outcome. |
| 5 · Reporting and CI integration | Verify severity gates and JUnit output against JSON. Check the scope and redaction of a filtered CSV, offline HTML report, and Markdown ticket. |

## Measuring the 10× target

Measure **time to a correct fix decision**. Start when the developer receives the release results. Stop when they have identified the distinct edits, named every resource still needing evidence, and correctly classified the follow-up build. Record time spent preparing inputs separately and include it in an end-to-end measurement.

Use paired, equivalent tasks in RustScope and Burp Suite with the same release facts, source mapping, and available evidence. Alternate tool order across participants. Include a shared setting, an override, a missing capture, a weakened policy, and an unrelated failure. Score incorrect groupings, missed failures, and false closures alongside time. Include incomplete tasks in the completion rate.

The target is a median completion time at most one tenth of the comparison workflow, with at least the same completion rate and accuracy, and zero false closures. Publish the fixture, product versions, sample size, setup time, median, and p95. Report unsupported comparisons explicitly. This target applies to release review and verification.

Benchmark the release binary on fixed small and large bundles. Record the platform, bundle size, control count, cold startup, median and p95 evaluation time, and peak memory. Measure local model latency separately. Use the first measurements as the baseline for evaluating caching and parallelism.
