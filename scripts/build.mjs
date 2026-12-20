import { build as viteBuild } from "vite";
import { build as esbuild } from "esbuild";
import { resolve, dirname } from "path";
import { fileURLToPath } from "url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");

async function main() {
  // 1. Build popup, offscreen prover, and MV3 background service worker via Vite
  await viteBuild({ root });

  // 2. Build self-contained IIFE bundles for MV3 content scripts (MAIN + ISOLATED)
  await Promise.all([
    esbuild({
      entryPoints: [resolve(root, "src/content/inpage.ts")],
      bundle: true,
      format: "iife",
      target: "es2022",
      outfile: resolve(root, "dist/inpage.js"),
      minify: true,
    }),
    esbuild({
      entryPoints: [resolve(root, "src/content/index.ts")],
      bundle: true,
      format: "iife",
      target: "es2022",
      outfile: resolve(root, "dist/content.js"),
      minify: true,
    }),
  ]);

  console.log("Earth Wallet Extension built cleanly to dist/");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
