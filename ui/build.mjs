import { build } from "esbuild";
import { mkdir, readdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";

await mkdir("dist", { recursive: true });
const bundle = await build({
  entryPoints: ["src/workbench.tsx"],
  outfile: "dist/workbench.js",
  bundle: true,
  minify: true,
  format: "iife",
  platform: "browser",
  target: "es2020",
  jsx: "automatic",
  define: { "process.env.NODE_ENV": '"production"' },
  write: false,
  metafile: true,
  legalComments: "none",
});

const bundledPackages = new Set(["tailwindcss"]);
for (const input of Object.keys(bundle.metafile.inputs)) {
  const prefix = "node_modules/";
  const offset = input.lastIndexOf(prefix);
  if (offset < 0) continue;
  const [first, second] = input.slice(offset + prefix.length).split("/");
  bundledPackages.add(first.startsWith("@") ? `${first}/${second}` : first);
}

const notices = ["shadcn/ui\n" + await readFile("licenses/shadcn-ui.txt", "utf8")];
for (const name of [...bundledPackages].sort()) {
  const directory = join("node_modules", name);
  const manifest = JSON.parse(await readFile(join(directory, "package.json"), "utf8"));
  const files = (await readdir(directory)).filter(file => /^(license|notice)(\..*)?$/i.test(file)).sort();
  if (!files.length) throw new Error(`Missing license notice for ${name}`);
  const texts = await Promise.all(files.map(file => readFile(join(directory, file), "utf8")));
  notices.push(`${name} ${manifest.version}\n${texts.join("\n")}`);
}
const notice = notices.join("\n\n").replaceAll("*/", "* /");
await writeFile("dist/workbench.js", bundle.outputFiles[0].text + `\n/*!\n${notice}\n*/\n`);
