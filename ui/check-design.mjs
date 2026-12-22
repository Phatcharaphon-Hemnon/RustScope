import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import postcss from "postcss";

const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8");
const tokens = postcss.parse(read("./src/tokens.css"));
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

function check(root, names) {
  const errors = [];
  root.walkDecls((decl) => {
    for (let parent = decl.parent; parent; parent = parent.parent) {
      if (parent.type === "atrule" && parent.name.toLowerCase() === "font-face") return;
    }
    const prop = decl.prop.toLowerCase();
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

// Guard the checker itself against silently accepting raw values or missing tokens.
const sample = postcss.parse("a { padding: 8px; font-size: 1rem; font-weight: 700; line-height: 1.5; border-radius: var(--missing); gap: var(--unit); }");
if (check(sample, new Set()).length !== 5 || !shared.has("--unit")) {
  throw new Error("Design lint self-test failed or shared tokens are missing");
}

let count = 0;
for (const [path, html] of sources) {
  let css = read(path);
  let offset = 0;
  if (html) {
    const match = /<style\b[^>]*>([\s\S]*?)<\/style>/i.exec(css);
    if (!match) throw new Error(`No style block in ${path}`);
    offset = css.slice(0, match.index + match[0].indexOf(">") + 1).split("\n").length - 1;
    css = match[1];
  }
  const root = postcss.parse(css, { from: fileURLToPath(new URL(path, import.meta.url)) });
  for (const [decl, reason] of check(root, definitions(root))) {
    const { line, column } = decl.source.start;
    console.error(`${path}:${line + offset}:${column} ${decl.prop}: ${decl.value} — ${reason}`);
    count++;
  }
}
if (count) process.exitCode = 1;
else console.log("Design token checks passed.");
