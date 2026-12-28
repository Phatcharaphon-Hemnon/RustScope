---
name: RustScope
description: Local workbench for reviewing HTTPS observations and application evidence.
colors:
  sidebar: "#141416"
  wash: "#101012"
  paper: "#171719"
  raised: "#222225"
  ink: "#f1f1f2"
  muted: "#ababaf"
  line: "#2b2b2e"
  control-line: "#39393d"
  accent: "#d3d3d7"
  good: "#85c8a8"
  bad: "#ed9690"
  warn: "#dbb47b"
typography:
  xs:
    fontFamily: "Public Sans, system-ui, sans-serif"
    fontSize: "0.75rem"
  sm:
    fontFamily: "Public Sans, system-ui, sans-serif"
    fontSize: "0.875rem"
  base:
    fontFamily: "Public Sans, system-ui, sans-serif"
    fontSize: "1rem"
  lg:
    fontFamily: "Public Sans, system-ui, sans-serif"
    fontSize: "1.125rem"
  xl:
    fontFamily: "Public Sans, system-ui, sans-serif"
    fontSize: "1.25rem"
  2xl:
    fontFamily: "Public Sans, system-ui, sans-serif"
    fontSize: "1.5rem"
  3xl:
    fontFamily: "Public Sans, system-ui, sans-serif"
    fontSize: "1.875rem"
rounded:
  xs: "0.125rem"
  sm: "0.25rem"
  md: "0.375rem"
  lg: "0.5rem"
  xl: "0.75rem"
  full: "9999px"
spacing:
  0: "0px"
  0-5: "0.125rem"
  1: "0.25rem"
  1-5: "0.375rem"
  2: "0.5rem"
  2-5: "0.625rem"
  3: "0.75rem"
  4: "1rem"
  5: "1.25rem"
  6: "1.5rem"
  8: "2rem"
  10: "2.5rem"
  12: "3rem"
  16: "4rem"
  20: "5rem"
components:
  panel:
    backgroundColor: "{colors.paper}"
    rounded: "{rounded.xl}"
    padding: "1.25rem"
  navigation-active:
    backgroundColor: "{colors.raised}"
    rounded: "{rounded.lg}"
  control:
    rounded: "{rounded.lg}"
    padding: "0.5rem 0.75rem"
    height: "2.25rem"
---

# Design System: RustScope

## Overview

RustScope is an Operate surface for reviewing evidence. Its restrained workspace keeps the selected capture, findings and supporting records easy to scan. The workbench and Projects workspace share tokens while retaining their own layouts.

## Colors

The shared dark palette in `ui/src/tokens.css` uses wash for the canvas, sidebar for navigation and inputs, paper for panels, and raised for controls. Ink carries primary text, muted carries supporting text, and line separates surfaces. Accent identifies focus and actions. Good, bad and warn identify passing, failing and unassessed or incomparable evidence with text labels.

Use `--control-line` for the borders of buttons, fields and file selectors. Use `--line` for panel edges and dividers.

Projects also supports a light palette in `src/app/web/app.css`, selected by system preference or the theme control. The report workbench uses the dark palette. Keep semantic roles consistent across modes.

## Typography

Public Sans is shipped locally as `public-sans.woff2` with system sans-serif fallbacks. The shared sizes above correspond to `--text-xs` through `--text-3xl`. Use xs for compact metadata, sm for dense body text and labels, base for general text, lg and xl for intermediate headings, and 2xl and 3xl for prominent headings. Wrap long references and use tabular numerals for comparable values.

Use `--weight-regular` (400), medium (500), semibold (600) and bold (700) for text hierarchy. Leading tight (1.2) suits headings, snug (1.375) suits compact labels, and normal (1.5) suits body text. These names refer to the corresponding shared `--weight-*` and `--leading-*` variables.

## Layout

`ui/src/tokens.css` is the shared sizing source for `viz.html`, the bundled shadcn/ui components and Projects CSS. The spacing unit is `--unit: 0.25rem`, following [Tailwind's spacing scale](https://tailwindcss.com/docs/theme). The numbered steps multiply that unit.

| Step | Purpose |
| --- | --- |
| 0 | Flush edges and reset spacing |
| 0-5 | Hairline-adjacent offsets and tiny inset details |
| 1 | Tight internal spacing |
| 1-5 | Compact labels and control gaps |
| 2 | Related items and compact padding |
| 2-5 | Intermediate control spacing |
| 3 | Standard control padding and gaps |
| 4 | Grid gaps and ordinary section padding |
| 5 | Panel padding and icon size |
| 6 | Section separation |
| 8 | Major group spacing and small controls |
| 10 | Larger vertical spacing |
| 12 | Generous page padding |
| 16 | Header height and large spacing |
| 20 | Outer spacing and viewport allowance |

Use these shared sizes for the workbench and Projects. Pixel equivalents assume a 16px root font. RustScope defines these sizes to suit the density of each task.

| Role | Height or square size | Use |
| --- | --- | --- |
| `--control-sm` | 2rem / 32px | Workspace tabs, table actions and compact filters |
| `--control-md` | 2.25rem / 36px | Standard buttons, inputs and section navigation |
| `--control-lg` | 2.75rem / 44px | Primary actions, check and sign-in fields, mobile section switcher |
| `--icon-sm` | 1rem / 16px | Inline actions and row chevrons |
| `--icon-md` | 1.25rem / 20px | Section navigation |
| `--icon-lg` | 1.5rem / 24px | Brand shield |

Set the control’s **minimum** height and count borders and padding inside it. Single-line buttons should render at the chosen size. Allow evidence rows and wrapped labels to grow without clipping. Use the same icon token for width and height. The header is 4rem and the rail is 14rem.

At 1060 px the report rail narrows. At 820 px and below the section button opens an in-flow vertical list and evidence panels stack. Selecting a section closes the list, and Escape returns focus to the button. At 490 px and below the header wraps. Projects uses its own responsive layout.

The assessment table uses column percentages only above 820 px. At 820 px and below, each row reserves the intrinsic width of its single-line verdict. The OWASP category wraps beside it. The check and source span the full width below. Keep column headings available to assistive technology and the focus outline inside each check button.

Content widths, breakpoints, viewport calculations, grid tracks and scroll limits are layout dimensions. Keep those explicit where needed. One-pixel borders and visually hidden elements, focus outlines, and small icon strokes are structural details. Use shared spacing and sizing tokens for ordinary rhythm.

## Elevation & Depth

Tonal surfaces and thin borders separate panels and rows. History and file menus use a shadow to indicate their position above the workspace. Keep focus outlines visible and respect reduced-motion preferences.

## Shapes

Use radius xs (0.125rem) for tiny details, sm (0.25rem) for small insets, md (0.375rem) for compact surfaces, lg (0.5rem) for controls and navigation, and xl (0.75rem) for panels. The full radius (9999 px) supports circular status markers and pills. Flat table edges and flush dividers remain square.

## Components

- **Navigation** uses a selected surface and an explicit accessible state. Keep Overview, Findings, Fixes and Compare primary. Expand More for an active Site, Coverage, Timeline or Reports view. Keep optional HARDCORE review separate.
- **Change rows** pair a labeled status with the finding and its evidence detail. The whole row opens the finding.
- **Coverage tables** use shadcn/ui React buttons, badges and table components. Keep source and verdict readable at narrow widths.
- **Inputs and actions** use shared control sizes, padding and focus treatment. First-run inputs and the primary action use the large control size.
- **Projects** uses the shared scale with local layout widths for forms and tables.

Install locked UI dependencies with `npm ci` in `ui`, then run `npm run build` after component or token changes. Run `npm run check:design` in `ui` to check design-token usage. The [shadcn/ui theming guide](https://ui.shadcn.com/docs/theming) describes the semantic theme mapping.

## Do's and Don'ts

- Keep the selected run visible and identify captures and builds from their source.
- Pair status colors with readable labels and show evidence gaps.
- Use shared tokens for type, spacing, radius and controls. Reserve local dimensions for layout and structural details.
- Keep fonts and UI assets local for the offline workbench.
