# RustScope

## Users and purpose

Developers check an authorized HTTPS endpoint after a deployment. Reviewers need to know what changed, what still fails, and which evidence can settle an open question. Start with a focused summary and let the reader open evidence and fixes on demand. A new user needs only a URL.

## Platform

Web. `rustscope viz` opens the local workbench. The native CLI uses the same evaluator, saved history, triage and export operations. Support desktop keyboards and narrow phone browsers.

## Stack

Rust, embedded HTML, CSS and JavaScript, with SQLite for local state. Keep assets local. Check results must remain usable without an account, a model or an external service.

## Product rules

- One ordinary HTTPS response cannot establish server-side authorization, SQL binding or audit behavior. Label evidence sources and explain missing controls.
- A capture identifies a response. A build identifies application evidence. Keep both visible when combined.
- Only fresh comparable evidence can verify a fix. Keep unresolved failures visible across gaps.
- Prioritize a clear next action over a score. Use plain language and pair every status color with text.
- Preserve the active run during a decision or export. Keep project accounts separate from local checks.
