# RustScope interface audit

RustScope serves two assessment workflows. Owners can collect verified live evidence or review headers supplied by a user. Viewers and reviewers can read their permitted live reports. The redesign uses the same project, evidence, and permission boundaries.

| Route or state | Screen reviewed | Main usability issue in the baseline |
|---|---|---|
| `GET/POST /login`, `GET/POST /register`, `POST /logout` | Sign in, create account, validation, and sign out | Oversized supporting copy competes with the form. Account actions lack a compact disclosure. |
| `GET /`, `POST /projects` | Projects, empty dashboard, create project, and form errors | Project list and project creation need clearer focus and boundaries. |
| `GET /p/{id}` and `?section=verification` | Project overview, pending or expired scope, verification file, and DNS TXT | Several navigation layers signal selection with bottom lines. The next action and return path compete with these controls. |
| `POST /p/{id}/verify` | Verification success, failure, and retry | The chosen method and its recovery path need to remain easy to find. |
| `GET /p/{id}?section=scan`, `POST /p/{id}/scan` | Live Assessment, readiness, input errors, and submission | Long optional sections and the standalone readiness screen need a predictable route back. |
| `GET/POST /p/{id}/evidence` | Header Review, browser help, required status, validation | Optional context interrupts the basic URL, status, and paste workflow. |
| `GET /p/{id}?section=history` | Live Assessment History and empty state | The History label is ambiguous beside Header Review History. |
| `GET /p/{id}?section=header-history` | Header Review History and empty state | Dense result counts and long technical values slow scanning on narrow screens. |
| `GET /p/{id}?section=members`, `POST /p/{id}/member` | Members, permission selection, validation, and restricted access | Role choices and the route back to the project need to be clear. |
| `GET /catalog` | Rule catalog, disclosure, filters, and no matches | Filter feedback and the route back to Projects need greater prominence. |
| `GET /p/{id}/s/{sid}` and report query views | Queued, running, results, comparison, review history, print | Report states share generic exits. Background and typography need to communicate the current state and preserve readable mobile and print layouts. |
| `POST /p/{id}/s/{sid}/review` | Reviewer evidence and error messages | Validation and in-page navigation must preserve the report context. |
| `GET /p/{id}/evidence/{review}` | Saved Response Header Report and print | The return action should lead to Header Review History. |
| Errors and unmatched routes | Bad request, sign-in required, access denied, missing page, method error | Text-only error responses lack a clear way to recover. |
| `GET /sample-report.pdf`, `/ui.js`, `/fonts/*.woff2` | Static PDF, client behavior, and local typography | Preserve sample compatibility and ensure interactive effects stay out of print. |

The application uses native disclosures and form validation. The baseline has no custom confirmation dialog or artificial loading screen. The redesign keeps native interactions and enhances the existing assessment progress state.

## Changes and invariants

- Navigation and tabs use rounded surface highlights and visible focus. Inline links use an accent color, weight, and a soft hover surface.
- Back links use fixed internal destinations. Error pages keep their HTTP status and point to sign-in or the project dashboard.
- Header Review uses the stored Project URL and groups optional context in a native disclosure. Live and header histories retain separate routes and records.
- Shared CSS tokens provide consistent surfaces, text, spacing, radii, and motion. Screen motion honors reduced-motion preferences. Print keeps the A4 report layouts.
- The security review covered the session, CSRF, project access, scope verification, redaction, and saved-report code paths. Use isolated fixtures for browser checks and the existing HTTP demo for permission and historical-data coverage.

## Verification

- The initial Chromium audit rendered 30 routes and states in Light and Dark at nine widths and checked 25 back-link destinations. The final-build sweep passed 234 checks across 13 principal routes and states at 320, 360, 390, 430, 768, 1024, 1366, 1440, and 1920 px. It checked theme application, horizontal overflow, link underlines, and JavaScript errors.
- The HTTP demo exercised account registration and sign-in, CSRF, project and report access, separate histories, report restart persistence, comparison, and evidence redaction with isolated SQLite data. It uses local fixtures for assessment outcomes.
- Chromium generated A4 PDFs with backgrounds and browser headers and footers disabled. Both Header Review examples fit on one page. The historical assessment spans eight pages. The audit covered the header report and a multi-page historical assessment with findings, passes, comparison, and remediation.
- VoltAgent specialists were unavailable. The audit used Codex collaborators for navigation and accessibility, reports, and QA and security. Docker and physical printers were outside the verification environment.

## Redesigned files

- Design and styles — `DESIGN.md`, `frontend/tailwind.css`, `templates/style.css`, `templates/ui.js`.
- Shared shell and navigation — `templates/base.html`, `templates/account.html`, `templates/assessment-mode.html`.
- Pages — `templates/home.html`, `templates/login.html`, `templates/register.html`, `templates/project.html`, `templates/preview.html`, `templates/catalog.html`, `templates/catalog-page.html`, `templates/imported-evidence.html`, `templates/error.html`.
- Reports — `templates/header-report.html`, `templates/report.html`, `templates/report-groups.html`, `templates/report-result.html`, `templates/report-guidance.html`.
- Routing, view data, and HTTP checks — `src/app.rs`, `src/app/projects.rs`, `src/app/scans.rs`, `src/ui.rs`, `tests/demo.py`.
