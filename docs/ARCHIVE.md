# Historical RustScope materials

For current behavior, start with the [README](../README.md), [check catalog and evidence requirements](CHECKS.md), [CLI reference](CLI.md), and [Projects guide](PROJECTS.md).

| Material | What it records |
| --- | --- |
| [Project proposal source](../project-docs/main.typ) and proposal PDFs [output.pdf](../project-docs/output.pdf), [RSC.pdf](RSC.pdf), and [Rustscope.pdf](Rustscope.pdf) | Academic proposal versions with the original scope, objectives, schedule, and budget. They describe plans for HTTP and HTTPS review, form inspection, and URL ownership verification. The current URL check takes one HTTPS capture. Application controls use evidence from a bundle. |
| [Verification Testing Guide](../project-docs/RustScope-Verification-Testing-Guide.pdf) and its [Typst source](../project-docs/RustScope-Testing-Guide/main.typ) | Instructions for the original project ownership workflow, which used a file published on the target site. Current Projects use authenticated accounts and roles. The local check accepts an authorized HTTPS URL without a project verification file. |
| [Fixed](../examples/reports/fixed.pdf) and [Forbidden](../examples/reports/forbidden.pdf) sample reports | Offline demo snapshots of the earlier browser report. Their findings, rule counts, and coverage labels reflect that version. The current check catalog covers six OWASP Top 10:2025 categories with specific evidence requirements. |
| [Evidence engine design draft](superpowers/specs/2026-12-20-rustscope-evidence-engine-design.md) | The original plan for build evidence, grouped remediation, and fix verification. Its initial two-rule rollout, saved-project locking assumptions, and browser sketches predate the shared CLI and workbench run ledger. The 10× figure is a proposed benchmark target. |
