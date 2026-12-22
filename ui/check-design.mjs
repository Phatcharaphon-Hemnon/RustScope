import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import postcss from "postcss";

const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8");
const tokens = postcss.parse(read("./src/tokens.css"));
const pages = ["../src/app/viz.html", "../src/app/web/index.html"];
const sources = [
  ["../src/app/viz.html", true],
  ["../src/app/web/app.css", false],
  ["./src/styles.css", false],
];
const definitions = (root) => {
  const names = new Set();
  root.walkDecls(/^--/, (decl) => names.add(decl.prop));
  return names;
};
const shared = definitions(tokens);
const spacing = /^(?:(?:row-|column-|grid-)?gap|(?:scroll-)?(?:margin|padding)(?:-(?:top|right|bottom|left|block|inline)(?:-start|-end)?)?)$/;
const radius = /^border(?:-(?:top-left|top-right|bottom-left|bottom-right|(?:start|end)-(?:start|end)))?-radius$/;
const dimension = /(?<![\w.-])[-+]?(?:\d*\.\d+|\d+\.?\d*)(?:px|rem|em|pt|pc|cm|mm|in|ch|ex)\b/gi;
const blockSize = /^(?:min-|max-)?(?:height|block-size)$/;
const inlineSize = /^(?:min-|max-)?(?:width|inline-size)$/;
const controlTags = "button|input|select|textarea|summary";
const semanticToken = (value, role) => {
  const name = /^var\(\s*(--[\w-]+)\s*\)$/.exec(value)?.[1];
  return name?.startsWith(`--${role}-`) && shared.has(name);
};

// Inspect the element being styled, ignoring ancestors and state conditions.
function sizingRoles(selector, markupRoles) {
  return postcss.list.comma(selector).map((part) => {
    const target = part.replace(/\[[^\]]*\]/g, (attribute) => {
      const role = /^\[\s*(?:data-slot|role)\s*=\s*["']?(button|icon)["']?\s*\]$/i.exec(attribute)?.[1];
      return role ? `.${role.toLowerCase()}` : "";
    }).replace(/:(?:not|has|nth-[\w-]+)\([^()]*\)/g, "")
      .replace(/\([^()]*\)/g, (group) => group.replace(/\s+/g, ""))
      .trim().split(/[\s>+~]+/).at(-1);
    if (/::(?!file-selector-button\b)|:(?:before|after|first-letter|first-line)\b/i.test(target)) return null;
    const markupRole = [...target.matchAll(/[#.][\w-]+/g)].map(([name]) => markupRoles.get(name)).find(Boolean);
    if (markupRole) return markupRole;
    if (/(?:^|[,(])svg\b|\.(?:icon|icon-[\w-]+)(?![\w-])/i.test(target)) return "icon";
    if (new RegExp(`(?:^|[,(])(?:${controlTags})\\b`, "i").test(target) ||
        /\.(?:button|highlight|primary|text-action)(?![\w-])/i.test(target) ||
        /^a\b/i.test(target) && /(?:^|[\s>+~])nav\b/i.test(part)) return "control";
    return null;
  });
}

function sizingIssue(prop, value, role) {
  if (!role || !(blockSize.test(prop) || role === "icon" && inlineSize.test(prop))) return;
  if (role === "control" && (
    /^(?:height|block-size)$/.test(prop) && value === "auto" ||
    /^max-/.test(prop) && value === "none"
  )) return;
  if (!semanticToken(value, role)) return `use a shared --${role}-* sizing token`;
}

function check(root, names, markupRoles) {
  const errors = [];
  root.walkDecls((decl) => {
    for (let parent = decl.parent; parent; parent = parent.parent) {
      if (parent.type === "atrule" && parent.name.toLowerCase() === "font-face") return;
    }
    const prop = decl.prop.toLowerCase();
    if (blockSize.test(prop) || inlineSize.test(prop)) {
      const rule = decl.parent;
      if (rule.type === "rule") {
        const roles = sizingRoles(rule.selector, markupRoles);
        for (const role of new Set(roles)) {
          const issue = sizingIssue(prop, decl.value, role);
          if (issue) errors.push([decl, issue]);
        }
      }
    }
    if (!(spacing.test(prop) || radius.test(prop) || /^(?:font|font-size|font-weight|line-height)$/.test(prop))) return;
    const value = decl.value;
    for (const match of value.matchAll(/var\(\s*(--[\w-]+)/g)) {
      if (!names.has(match[1]) && !shared.has(match[1])) errors.push([decl, `undefined variable ${match[1]}`]);
    }
    // Ignore variable names while checking numeric dimensions.
    const literal = value.replace(/--[\w-]+/g, "");
    if ([...literal.matchAll(dimension)].some(([n]) => parseFloat(n) !== 0)) {
      errors.push([decl, "use a design token for dimensions"]);
    }
    if (prop === "font-weight" && /^\d+(?:\.\d+)?$/.test(value) ||
        prop === "line-height" && /^\d*\.?\d+$/.test(value) && Number(value) !== 0 ||
        prop === "font" && /(?:^|\s)(?:[1-9]00|[1-9]\d\d)(?=\s)|\/\s*\d*\.?\d+(?=\s|$)/.test(literal)) {
      errors.push([decl, "use a design token for typography"]);
    }
  });
  return errors;
}

function openingTags(source, tags) {
  return source.matchAll(new RegExp(`<(${tags})(?=[\\s/>])(?:[^>"']|"[^"]*"|'[^']*')*>`, "gi"));
}

function attributes([tag, name]) {
  return tag.slice(name.length + 1).matchAll(/([^\s/>=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|(\{[^}]*\}|[^\s>]+)))?/g);
}

function markupSizingRoles(source) {
  const roles = new Map();
  for (const tag of openingTags(source, `svg|${controlTags}`)) {
    const role = tag[1].toLowerCase() === "svg" ? "icon" : "control";
    for (const [, name, double, single, bare] of attributes(tag)) {
      const value = double ?? single ?? bare;
      if (name === "id" && value) roles.set(`#${value}`, role);
      if (role === "icon" && name === "class" && value) {
        for (const className of value.trim().split(/\s+/)) roles.set(`.${className}`, role);
      }
    }
  }
  return roles;
}

function checkSvgMarkup(source) {
  const issues = [];
  for (const tag of openingTags(source, "svg")) {
    for (const [attribute, rawName, double, single, bare] of attributes(tag)) {
      const name = rawName.toLowerCase();
      const value = double ?? single ?? bare ?? "";
      if (name === "width" || name === "height" ||
          name === "style" && /(?<![\w-])(?:min-?|max-?)?(?:width|height|(?:block|inline)-?size)["']?\s*:/i.test(value)) {
        issues.push([tag.index, attribute, "size inline SVGs with shared --icon-* tokens in CSS or utility classes"]);
      }
    }
  }
  return issues;
}

function checkUtilities(source) {
  const issues = [];
  const icons = [...openingTags(source, "svg")];
  for (const match of source.matchAll(/\btw:(?:[^\s"'`{}\[\]]|\[(?:[^\s\[\]]|\[[^\s\[\]]*\])*\])+/g)) {
    const utility = /(?:^|:)(?:!)?((?:min-|max-)?(?:h|w|size))-(.+?)!?$/.exec(match[0]);
    const arbitrary = /(?:^|:)!?\[((?:min-|max-)?(?:height|width|block-size|inline-size)):(.+)\]!?$/.exec(match[0]);
    if (!utility && !arbitrary) continue;
    const variant = match[0].slice(0, (utility ?? arbitrary).index);
    const role = /\[[^\]]*[^a-z0-9-]svg(?![a-z0-9-])/i.test(variant) ||
      icons.some((tag) => tag.index < match.index && match.index < tag.index + tag[0].length)
      ? "icon" : "control";
    const [, kind, rawValue] = utility ?? arbitrary;
    const prop = arbitrary ? kind : kind.replace(/\bh$/, "height").replace(/\bw$/, "width");
    const value = rawValue.replace(/^\[(.*)\]$/, "$1").replace(/^\((--[\w-]+)\)$/, "var($1)");
    const issue = /^(?:min-|max-)?size$/.test(prop)
      ? !semanticToken(value, role) && `use a shared --${role}-* sizing token`
      : sizingIssue(prop, value, role);
    if (issue) issues.push([match.index, match[0], issue]);
  }
  return issues;
}

// Assert the exact diagnostics so one missed case cannot hide behind a different failure.
const sampleRoles = markupSizingRoles('<svg class="brand-icon" /><button id="new-check">New check</button>');
const cssIssues = (css) => check(postcss.parse(css), new Set(), sampleRoles).map(([decl]) => decl.toString());
assert.deepEqual(cssIssues(`
  a { padding: 8px; font-size: 1rem; font-weight: 700; line-height: 1.5; border-radius: var(--missing); gap: var(--unit); }
  button, .primary { height: var(--space-8); }
  [data-slot="button"]:hover { min-block-size: 32px; }
  nav > a[aria-current] { min-height: var(--unknown); }
  button > svg { inline-size: 1em; }
  .icon { width: var(--control-sm); }
  #new-check { height: 12px; }
  .brand-icon { width: 21px; }
`), [
  "padding: 8px", "font-size: 1rem", "font-weight: 700", "line-height: 1.5",
  "border-radius: var(--missing)", "height: var(--space-8)", "min-block-size: 32px",
  "min-height: var(--unknown)", "inline-size: 1em", "width: var(--control-sm)", "height: 12px", "width: 21px",
]);
assert.deepEqual(cssIssues(`
  button { height: auto; min-height: var(--control-sm); }
  button::before { width: 1px; height: 1px; }
  button > span { max-height: 60vh; width: 12rem; }
  button svg { height: var(--icon-md); width: var(--icon-md); stroke-width: 1.8; }
  main { margin: clamp(var(--space-4), 5vw, var(--space-8)); min-height: 100dvh; }
`), []);
assert.deepEqual(checkSvgMarkup(`
  <svg viewBox="0 0 24 24" data-note="width=4" style="stroke-width: 2"><path stroke-width="2"/></svg>
  <svg width="12" height={12}><path /></svg>
  <svg style={{inlineSize: 16}}></svg>
`).map(([, subject]) => subject), ['width="12"', "height={12}", "style={{inlineSize: 16}"]);
assert.deepEqual(checkUtilities(`
  "tw:h-9 tw:focus:min-h-[32px] tw:size-8 tw:[&_svg:not([class*='size-'])]:size-4 tw:[height:24px]"
  <svg className="tw:w-4" viewBox="0 0 24 24" />
`).map(([, subject]) => subject), [
  "tw:h-9", "tw:focus:min-h-[32px]", "tw:size-8", "tw:[&_svg:not([class*='size-'])]:size-4",
  "tw:[height:24px]", "tw:w-4",
]);
assert.deepEqual(checkUtilities(`
  "tw:w-full tw:min-h-(--control-sm) tw:h-auto tw:size-[var(--control-md)] tw:[&_svg]:size-(--icon-sm)"
  'tw:[&_svg:not([class*='size-'])]:size-(--icon-sm)'
  <svg className="tw:w-(--icon-sm) tw:h-(--icon-sm)" viewBox="0 0 24 24" />
`), []);

let count = 0;
function report(path, line, column, subject, reason) {
  console.error(`${path}:${line}:${column} ${subject} — ${reason}`);
  count++;
}

const markupRoles = new Map(pages.flatMap((path) => [...markupSizingRoles(read(path))]));
for (const [path, html] of sources) {
  const source = read(path);
  const styles = html ? [...source.matchAll(/<style\b[^>]*>([\s\S]*?)<\/style>/gi)] : [];
  if (html && !styles.length) throw new Error(`No style block in ${path}`);
  const blocks = html ? styles.map((match) => [match[1], match.index + match[0].indexOf(">") + 1]) : [[source, 0]];
  for (const [css, offset] of blocks) {
    const root = postcss.parse(css, { from: fileURLToPath(new URL(path, import.meta.url)) });
    const lines = source.slice(0, offset).split("\n");
    for (const [decl, reason] of check(root, definitions(root), markupRoles)) {
      const { line, column } = decl.source.start;
      report(path, line + lines.length - 1, column + (line === 1 ? lines.at(-1).length : 0), decl.toString(), reason);
    }
  }
}

const uiPath = new URL("./src/", import.meta.url);
const components = readdirSync(uiPath, { recursive: true })
  .filter((path) => path.endsWith(".tsx"))
  .map((path) => `./src/${path.replaceAll("\\", "/")}`);
for (const path of [...pages, ...components]) {
  const source = read(path);
  const issues = checkSvgMarkup(source);
  if (path.endsWith(".tsx")) issues.push(...checkUtilities(source));
  for (const [offset, subject, reason] of issues) {
    const lines = source.slice(0, offset).split("\n");
    report(path, lines.length, lines.at(-1).length + 1, subject, reason);
  }
}
if (count) process.exitCode = 1;
else console.log("Design token checks passed.");
