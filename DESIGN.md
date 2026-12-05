# RustScope design

RustScope helps project owners choose how to gather evidence and helps report readers decide what to fix or check again. Use compact, ruled navigation from the [GitHub reference](https://github.com/VoltAgent/awesome-design-md/blob/main/design-md/github/DESIGN.md) and a narrow reading measure with serif explanatory prose from the [Anthropic reference](https://github.com/VoltAgent/awesome-design-md/blob/main/design-md/anthropic/DESIGN.md). RustScope uses its own teal, paper, and slate palette.

## Tokens

| Role | Light | Dark | High contrast |
|---|---|---|---|
| Canvas | `#f5f3ed` | `#131a1b` | `#000000` |
| Surface | `#fffefa` | `#1b2425` | `#000000` |
| Raised surface | `#e9ede7` | `#253133` | `#181818` |
| Text / muted text | `#1b2928` / `#505f5c` | `#edf3ee` / `#bac8c3` | `#ffffff` |
| Dividers / control borders | `#d4dcd5` / `#647772` | `#40514f` / `#7a908a` | `#ffffff` |
| Primary action / label | `#176052` / `#ffffff` | `#98e3cf` / `#142c27` | `#ffea00` / `#000000` |
| Link / focus | `#154e8a` / `#1257ae` | `#9ad4ff` / `#80c8ff` | `#9ee7ff` / `#ffea00` |
| Finding / passed / insufficient | `#9a3030` / `#1b6141` / `#755100` | `#ffb4af` / `#a4e5ad` / `#f7d17b` | `#ffb9c2` / `#abffa8` / `#ffea00` |

System follows the operating system. Explicit themes persist in the browser. Use IBM Plex Sans for the interface at 16px with 1.5 line height. Use Georgia for report summaries and guidance at about 17px with 1.65 line height and a 68-character measure. Use 14px JetBrains Mono for identifiers, exact URLs, and evidence. Use an 8px spacing base, with 16px mobile and 24px desktop panel padding.

## Components

- Keep both assessment modes visible together. Mark the current mode with weight, a ruled edge, and `aria-current`. Give the workflow one primary action. Form controls and navigation targets are at least 44px tall.
- Use flat surfaces, 1px rules, and 6px control corners. Give controls a 2px focus outline. Pair every result or project status color with text.
- Put findings first. Use disclosure sections for rule details and wrap evidence inside its container. Keep stable links to rules and items. Show collection guidance with insufficient evidence and use the originating mode for retests.

## Print

Print A4 portrait with 14mm margins, white paper, dark text, and 9pt wrapped evidence. Open report disclosures for printing and hide navigation, forms, and controls. Keep headings with the start of their content and let evidence and guidance split across pages.
