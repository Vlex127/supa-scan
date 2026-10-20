import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { parse } from "libpg-query";
import { scanRoot } from "../../cli/collect";
import { scanWith } from "../../lib/scanner/orchestrate";
import { collectBrowserFiles, type BrowserFile } from "../collect";

// Parity: the same fixture run through the CLI code path (collectFiles + runScan)
// and the browser code path (collectBrowserFiles + scanWith) must agree. The rule
// logic is literally shared, so the only ways this can diverge are the collector
// (scope / caps / path normalization) or the orchestration — exactly what UI-3 adds.

const FIXTURES = join(fileURLToPath(import.meta.url), "..", "..", "..", "..", "fixtures");

// Read a fixture directory into the browser collector's input shape, with paths
// relative to the fixture root — the same relative paths the CLI prints.
function readFixture(root: string): BrowserFile[] {
  const out: BrowserFile[] = [];
  const walk = (dir: string): void => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.isFile()) {
        const text = readFileSync(full, "utf8");
        out.push({
          path: relative(root, full).split("\\").join("/"),
          sizeBytes: statSync(full).size,
          readText: async () => text,
          readHead: async () => new Uint8Array(readFileSync(full).subarray(0, 8192)),
        });
      }
    }
  };
  walk(root);
  return out;
}

async function webScan(root: string) {
  const collection = await collectBrowserFiles(readFixture(root));
  const result = await scanWith(collection.files, parse);
  return { collection, result, complete: result.complete && !collection.inputIncomplete };
}

for (const fixture of ["insecure", "secure"]) {
  describe(`parity on fixtures/${fixture}`, () => {
    it("browser and CLI collect the identical file set", async () => {
      const cli = await scanRoot(join(FIXTURES, fixture));
      const web = await webScan(join(FIXTURES, fixture));
      expect(web.collection.files.map((f) => f.path)).toEqual(
        cli.collection.files.map((f) => f.path),
      );
    });

    it("browser and CLI produce byte-identical findings", async () => {
      const cli = await scanRoot(join(FIXTURES, fixture));
      const web = await webScan(join(FIXTURES, fixture));
      expect(web.result.findings).toEqual(cli.result.findings);
      expect(web.complete).toBe(cli.complete);
    });
  });
}

it("the insecure fixture yields findings; the secure fixture yields none (regression guard)", async () => {
  const insecure = await webScan(join(FIXTURES, "insecure"));
  const secure = await webScan(join(FIXTURES, "secure"));
  expect(insecure.result.findings.length).toBeGreaterThan(0);
  expect(insecure.complete).toBe(true);
  expect(secure.result.findings).toHaveLength(0);
  expect(secure.complete).toBe(true);
});
