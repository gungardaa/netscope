// Build a test-only copy so fixture tools cannot enter the production registry.
import { cpSync, mkdirSync, copyFileSync } from "node:fs";
import { join } from "node:path";
const fixtureRoot = "playwright/.cache/catalog";
mkdirSync(fixtureRoot, { recursive: true });
cpSync("src", join(fixtureRoot, "src"), { recursive: true });
for (const file of ["tsconfig.json", "package.json", "postcss.config.mjs"])
  copyFileSync(file, join(fixtureRoot, file));
for (const file of ["catalog-entries.ts", "fixture-workspace.tsx"])
  copyFileSync(
    join("tests/fixtures", file),
    join(fixtureRoot, "src/lib/tools", file),
  );
