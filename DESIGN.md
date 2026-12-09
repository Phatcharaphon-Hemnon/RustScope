# RustScope design

RustScope helps project owners choose how to gather evidence and helps report readers decide what to fix or check again. The interface pairs cool neutral surfaces with a restrained mint accent and compact technical typography.

## Tokens

| Role | Light | Dark | High contrast |
|---|---|---|---|
| Canvas | `#f4f7f5` | `#101715` | `#000000` |
| Surface | `#ffffff` | `#17211f` | `#000000` |
| Raised surface | `#e7f0ec` | `#1d2a27` | `#181818` |
| Text / muted text | `#172723` / `#465c54` | `#e8f1ee` / `#a4b5b0` | `#ffffff` |
| Dividers / control borders | `#d3e0da` / `#628076` | `#30413d` / `#77928a` | `#ffffff` |
| Primary action / label | `#146152` / `#ffffff` | `#8de4ce` / `#142c27` | `#ffea00` / `#000000` |
| Link / focus | `#154e8a` / `#1257ae` | `#9ad4ff` / `#80c8ff` | `#9ee7ff` / `#ffea00` |
| Finding / passed / insufficient | `#943232` / `#15603e` / `#755100` | `#f08080` / `#56d6a0` / `#ebcb76` | `#ffb9c2` / `#abffa8` / `#ffea00` |

System follows the operating system. Explicit themes persist in the browser. Use IBM Plex Sans for the interface at 16px with 1.5 line height. Use the same sans-serif for report summaries and guidance at about 17px with a 68-character measure. Use 14px JetBrains Mono for identifiers, exact URLs, and evidence. Use 4px spacing increments, 10px control corners, and 12px panel corners. Keep panel padding at 16px on mobile and 24px on desktop.

## Components

- Keep both assessment modes visible together. Mark the current mode with a raised surface, accent text, and `aria-current`. Give the workflow one primary action. Form controls and navigation targets are at least 44px tall.
- Use flat surfaces, subtle boundaries, and rounded background highlights for navigation. Use weight and accessible color for inline links. Give controls a 2px focus outline. Pair every result or project status color with text.
- Put findings first. Use disclosure sections for rule details and wrap evidence inside its container. Keep stable links to rules and items. Show collection guidance with insufficient evidence and use the originating mode for retests.

## Motion

Use 150ms control feedback, 180ms navigation transitions, and about 200–220ms for disclosures and entrances. Animate opacity and small transforms. Keep motion off in print and honor reduced-motion preferences.

## Print

Print A4 portrait with 14mm margins, white paper, dark text, and 9pt wrapped evidence. Open report disclosures for printing and hide navigation, forms, and controls. Keep headings with the start of their content and let evidence and guidance split across pages.
