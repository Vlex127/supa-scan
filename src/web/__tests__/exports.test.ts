import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { parse } from "libpg-query";
import { scanRoot } from "../../cli/collect";
import { formatJson, toSarif } from "../../cli/output";
import { scanWith } from "../../lib/scanner/orchestrate";
import { emptySkipCounts } from "../../lib/scanner/caps";
import type { ScannedFile } from "../../lib/scanner/types";
import { collectBrowserFiles, type BrowserFile } from "../collect";
import { viewFromScanResult } from "../report-view";
import { buildScanReport, reportFilename } from "../exports";
import { toMarkdown } from "../markdown";
import {
  makeJwt,
  payloadSegment,
  serviceRoleJwtPayload,
} from "../../../tests/helpers/build-token";

// UI-5 exports must (a) reproduce the CLI's bytes for the same scan — the browser is
// a different *transport*, not a different *serializer* — and (b) never surface a
// credential in any of the three formats.

const FIXTURES = join(fileURLToPath(import.meta.url), "..", "..", "..", "..", "fixtures");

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

describe("export parity with the CLI", () => {
  for (const fixture of ["insecure", "secure"]) {
    it(`browser JSON/SARIF are byte-identical to the CLI on fixtures/${fixture}`, async () => {
      const cli = await scanRoot(join(FIXTURES, fixture));
      const collection = await collectBrowserFiles(readFixture(join(FIXTURES, fixture)));
      const result = await scanWith(collection.files, parse);

      const cliReport = buildScanReport(cli.result, cli.collection);
      const webReport = buildScanReport(result, collection);

      expect(formatJson(webReport)).toBe(formatJson(cliReport));
      expect(toSarif(webReport)).toBe(toSarif(cliReport));
    });
  }
});

describe("buildScanReport", () => {
  it("without a collection (pasted SQL) is complete-only, with zeroed skip tallies", () => {
    const result = { complete: true, findings: [], parseFailures: [] };
    const report = buildScanReport(result);
    expect(report.complete).toBe(true);
    expect(report.skipped).toEqual([]);
    expect(report.skippedTotal).toBe(0);
    expect(report.skipCounts).toEqual(emptySkipCounts());
  });

  it("folds a dropped scannable file into incompleteness, like the CLI", () => {
    const result = { complete: true, findings: [], parseFailures: [] };
    const collection = {
      files: [] as ScannedFile[],
      skipped: [{ path: "big", reason: "size" as const }],
      skippedTotal: 1,
      skipCounts: { ...emptySkipCounts(), size: 1 },
      inputIncomplete: true,
    };
    const report = buildScanReport(result, collection);
    expect(report.complete).toBe(false);
    expect(report.skippedTotal).toBe(1);
    expect(report.skipCounts.size).toBe(1);
  });
});

describe("reportFilename", () => {
  it("is fixed and carries nothing from the input", () => {
    expect(reportFilename("json")).toBe("supa-scan-report.json");
    expect(reportFilename("sarif")).toBe("supa-scan-report.sarif");
    expect(reportFilename("md")).toBe("supa-scan-report.md");
  });
});

describe("no credential leaks into any export", () => {
  it("a runtime-built service_role token is absent from the model and all three exports", async () => {
    const payload = serviceRoleJwtPayload();
    const token = makeJwt({ alg: "HS256", typ: "JWT" }, payload);
    const segment = payloadSegment(payload);

    const files: ScannedFile[] = [
      {
        path: "app/client.ts",
        content: `"use client";\nimport { createClient } from "@supabase/supabase-js";\nconst supabase = createClient("https://x.supabase.co", "${token}");\n`,
      },
      { path: ".env.local", content: `SUPABASE_SERVICE_ROLE_KEY=${token}\nNEXT_PUBLIC_SUPABASE_URL=https://x.supabase.co\n` },
    ];

    const result = await scanWith(files, parse);
    const report = buildScanReport(result);
    const view = viewFromScanResult(result);

    // The scan must actually fire, or a "no leak" pass would be vacuous.
    expect(result.findings.some((f) => f.ruleId === "KEY_SERVICE_ROLE_CLIENT")).toBe(true);

    const json = formatJson(report);
    const sarif = toSarif(report);
    const markdown = toMarkdown(view);
    const model = JSON.stringify(view);

    for (const [name, output] of [
      ["json", json],
      ["sarif", sarif],
      ["markdown", markdown],
      ["model", model],
    ] as const) {
      expect(output, name).not.toContain(token);
      expect(output, name).not.toContain(segment);
      expect(output, name).not.toContain(payload.nonce);
    }
  });
});
