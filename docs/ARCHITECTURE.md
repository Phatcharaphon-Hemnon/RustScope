# RustScope architecture

RustScope is a local, report-based assessment tool. Its active rule catalog covers A01, A02, A04, A05, A07, and A09 using their original OWASP Top 10:2025 IDs. These categories describe the configured scope. They do not guarantee complete coverage of any category. [OWASP Top 10:2025](https://top10.owasp.org/2025/)

## Report flow

1. The CLI or localhost web app accepts existing reports, including archived scan, header, and HAR records. The report layer reads the recorded observations, severity, and evidence. RustScope makes no network requests to assessment targets.
2. Scope classification determines which recorded findings may contribute to the active assessment. A03, A06, A08, and A10 records remain readable and are marked out of scope when identified by category or rule ID. Findings without a recognized category or rule are marked unclassified. A scope label is separate from an original recorded outcome. Excluded and unclassified findings do not count as passes or contribute to new guidance.
3. The report and dashboard use the reduced scope to describe coverage. Findings and evidence support a limited report-based review. A finding count cannot establish whether a check was performed or whether a fix is deployed.
4. When the owner confirms an analysis, the provider receives only the eligible finding references and approved metadata. Source titles and raw evidence stay local. The LLM explains findings and suggests defensive remediations from the supplied references. It does not discover new findings.
5. Validation runs before new guidance is saved. A failed or cancelled run preserves any previous saved result. SQLite keeps existing report IDs, findings, archives, and provider profiles.

The CLI and web app share report services, storage, and the multi-provider LLM adapter. Only `webapp` starts an HTTP listener. Imported and archived records remain readable without an LLM connection.
