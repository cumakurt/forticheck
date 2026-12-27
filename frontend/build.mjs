import { build } from "esbuild";
import { copyFile, readdir, unlink } from "node:fs/promises";
import { basename, join } from "node:path";

const outdir = "../forticheck/portal/static";
const result = await build({
  entryPoints: { app: "src/main.tsx" },
  outdir,
  bundle: true,
  format: "esm",
  splitting: true,
  chunkNames: "fc-[name]-[hash]",
  minify: true,
  legalComments: "linked",
  metafile: true,
});
await copyFile("src/style.css", join(outdir, "app.css"));
// Purge only generated chunks from earlier builds.
const current = new Set(Object.keys(result.metafile.outputs).map((file) => basename(file)));
for (const file of await readdir(outdir)) {
  if (/^fc-[-\w]+-[A-Z0-9]{8}\.js(\.LEGAL\.txt)?$/.test(file) && !current.has(file)) {
    await unlink(join(outdir, file));
  }
}
