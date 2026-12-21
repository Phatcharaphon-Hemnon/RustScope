# RustScope architecture

RustScope is a local, report-based assessment tool. Its active rule catalog covers A01, A02, A04, A05, A07, and A09 using their original OWASP Top 10:2025 IDs. These categories describe the configured scope. They do not guarantee complete coverage of any category. [OWASP Top 10:2025](https://top10.owasp.org/2025/)

## Local evaluation

The [evidence CLI](../src/app/evidence_cli.rs) dispatches before project authentication. The [Rust evaluator](../src/evidence.rs) indexes supplied observations by rule and resource, checks build identity and evidence completeness, and emits a versioned result. The terminal and [browser workbench](../src/app/viz.rs) share [assessment operations](../src/app/workbench.rs) for checks, action grouping, comparisons, review decisions, filtering, exports, and policy defaults. The server uses a random session path on IPv4 loopback. The active evidence view checks the ledger's change token every five seconds while idle.

Only an explicit HTTPS target starts the [single GET collector](../src/app/url_check.rs). It reduces the response to certificate validation, headers, and visible cookie flags. Application checks use sanitized deployment evidence supplied through an optional bundle. The collector cannot establish the identity of a deployed build independently.

[Local history](../src/app/report_history.rs) stores runs, append-only review events, and preferences in `workbench.sqlite`. It imports existing `url-reports` JSON on initialization and continues to publish compatibility files. Review and lifecycle evaluation scope by project, environment, endpoint, and check ID. Browser review imports match existing runs and check signatures. A new passing observation needs a distinct reference, unchanged rule and policy, and a newer capture when the baseline is timestamped. Untimed bundle comparisons rely on distinct build IDs and evidence references. A missing candidate leaves an unresolved failure unverified.

## Report flow

1. [Project services](../src/app/services.rs) use a separate `rustscope.sqlite` database and require an authenticated account. Project roles control access to reports and operations. The CLI and the browser's Projects workspace accept existing reports, including archived scan, header, and HAR records. An owner can also explicitly import a local assessment as a project report. `rustscope import PROJECT --run RUN` copies the assessment snapshot, and `rustscope show PROJECT REPORT --assessment` reads it back. Import makes no network requests to assessment targets.
2. Scope classification determines which recorded findings may contribute to the active assessment. A03, A06, A08, and A10 records remain readable and are marked out of scope when identified by category or rule ID. Findings without a recognized category or rule are marked unclassified. A scope label is separate from an original recorded outcome. Excluded and unclassified findings do not count as passes or contribute to new guidance.
3. The report and dashboard use the reduced scope to describe coverage. Findings and evidence support a limited report-based review. A finding count cannot establish whether a check was performed or whether a fix is deployed.
4. When the owner confirms an analysis, the provider receives only the eligible finding references and approved metadata. Source titles and raw evidence stay local. The LLM explains findings and suggests defensive remediations from the supplied references. It does not discover new findings.
5. Validation runs before new guidance is saved. A failed or cancelled run preserves any previous saved result. SQLite keeps existing report IDs, findings, archives, and provider profiles.

The CLI and browser share report services, storage, and the multi-provider LLM adapter. Imported and archived records remain readable without an LLM connection. Both interfaces can use the same state directory while the server is running. Background analysis, job controls, and metrics use the queue and counters in the running workbench process. Project commands that request those operations connect to that process on port 3101 by default.
