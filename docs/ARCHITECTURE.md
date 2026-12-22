# RustScope architecture

RustScope evaluates evidence locally. Its active rules cover selected controls in six OWASP Top 10:2025 categories. See the [check catalog](CHECKS.md) for the evidence each rule needs. [OWASP Top 10:2025](https://top10.owasp.org/2025/)

## Local evaluation

Evidence commands work without a project login. The Rust evaluator indexes observations by rule and resource, checks that they match the specified build, and records gaps in a versioned result. The CLI and browser share the same code for grouping remediation, comparing runs, recording reviews, filtering, exporting, and applying policy defaults. The browser uses a random session path on IPv4 loopback and checks for ledger changes every five seconds while the evidence view is active and idle. [CLI](../src/app/evidence_cli.rs) · [Evaluator](../src/evidence.rs) · [Shared operations](../src/app/workbench.rs) · [Browser server](../src/app/viz.rs)

An explicit HTTPS target triggers one GET. The result records certificate validation, selected headers, and cookie flags visible in that response. Application checks use sanitized evidence supplied in a bundle. The bundle supplies the deployment's build identity. [HTTPS collector](../src/app/url_check.rs)

The local ledger stores runs, append-only review events, and preferences in `workbench.sqlite`. On initialization it imports existing results from `url-reports` and continues to write JSON there for compatibility. It tracks each check across runs for the same project, environment, and endpoint. Imported browser reviews must match an existing run and check signature. [Local history](../src/app/report_history.rs)

A passing observation needs a distinct evidence reference under the same rule and policy to verify a fix. If the baseline has a timestamp, the new observation must be newer. Untimed bundle comparisons use distinct build IDs and evidence references. If the candidate is missing, the failure remains unverified.

## Authenticated project reports

1. Project services store reports and roles in a separate `rustscope.sqlite` database. The CLI and browser accept existing reports, including archived scan, header, and HAR records. An owner can copy a local assessment into a project with `rustscope import PROJECT --run RUN`. Authorized users can read that snapshot with `rustscope show PROJECT REPORT --assessment`. Imports work without contacting assessment targets. [Project services](../src/app/services.rs) · [Project guide](PROJECTS.md)
2. RustScope labels A03, A06, A08, and A10 findings out of scope when their category or rule ID identifies them. It labels findings without a recognized category or rule unclassified. Both groups remain readable with their original outcomes. Pass counts and new guidance use eligible findings only.
3. Reports and the dashboard summarize the evidence recorded for the active scope. A finding count alone cannot show whether a check ran or a fix reached deployment.
4. When the owner confirms analysis, the provider receives eligible finding references and approved metadata. Source titles and raw evidence stay local. The model uses those references to explain recorded findings and suggest remediation.
5. RustScope validates new guidance before saving it. Failed and cancelled jobs preserve the previous saved result. SQLite also preserves report IDs, findings, archives, and provider profiles.

The CLI and browser can use the same state directory while the server runs. Reading imported and archived reports works offline. Background analysis, job controls, and metrics use the queue and counters in the workbench process. Project commands for those operations connect to port 3101 by default.
