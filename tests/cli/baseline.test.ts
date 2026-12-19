import { afterEach, describe, expect, it } from "vitest";
import { mkdtempSync, rmSync, writeFileSync, readFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { isBaselined, loadBaseline, updateBaseline } from "../../src/cli/baseline";
import { fingerprintOf } from "../../src/cli/output";
import { UsageError } from "../../src/cli/collect";
import type { Finding } from "../../src/lib/scanner/types";

const tmpDirs: string[] = [];
function freshTmp(): string {
  const dir = mkdtempSync(join(tmpdir(), "supa-scan-baseline-"));
  tmpDirs.push(dir);
  return dir;
}
afterEach(() => {
  while (tmpDirs.length) rmSync(tmpDirs.pop() ?? "", { recursive: true, force: true });
});

function finding(over: Partial<Finding> = {}): Finding {
  return {
    ruleId: "RLS_DISABLED",
    severity: "high",
    file: "supabase/migrations/0001.sql",
    line: 4,
    object: "public.t",
    evidence: "Table public.t is created without ROW LEVEL SECURITY enabled",
    remediation: "fix it",
    ...over,
  };
}

function writeBaseline(dir: string, body: unknown): string {
  const path = join(dir, "baseline.json");
  writeFileSync(path, typeof body === "string" ? body : JSON.stringify(body));
  return path;
}

describe("loadBaseline", () => {
  it("loads the versioned object form", () => {
    const fp = fingerprintOf(finding());
    const b = loadBaseline(writeBaseline(freshTmp(), { version: 1, fingerprints: [fp] }));
    expect(b.fingerprints.has(fp)).toBe(true);
    expect(isBaselined(b, finding())).toBe(true);
  });

  it("accepts a bare array of fingerprints", () => {
    const b = loadBaseline(writeBaseline(freshTmp(), ["00112233", "44556677"]));
    expect(b.fingerprints.size).toBe(2);
  });

  it("rejects malformed files and bad entries", () => {
    const dir = freshTmp();
    expect(() => loadBaseline(writeBaseline(dir, "{oops"))).toThrow(UsageError);
    expect(() => loadBaseline(writeBaseline(dir, { version: 2, fingerprints: [] }))).toThrow(
      UsageError,
    );
    expect(() => loadBaseline(writeBaseline(dir, { fingerprints: "nope" }))).toThrow(UsageError);
    expect(() => loadBaseline(writeBaseline(dir, { fingerprints: ["not-hex!"] }))).toThrow(
      UsageError,
    );
    expect(() => loadBaseline(writeBaseline(dir, 42))).toThrow(UsageError);
    expect(() => loadBaseline(join(dir, "missing.json"))).toThrow(UsageError);
  });

  it("does not match a finding whose line moved (fingerprints are line-independent)", () => {
    const fp = fingerprintOf(finding());
    const b = loadBaseline(writeBaseline(freshTmp(), { version: 1, fingerprints: [fp] }));
    expect(isBaselined(b, finding({ line: 99 }))).toBe(true);
  });

  it("does not match a different finding", () => {
    const fp = fingerprintOf(finding());
    const b = loadBaseline(writeBaseline(freshTmp(), { version: 1, fingerprints: [fp] }));
    expect(isBaselined(b, finding({ file: "other.sql" }))).toBe(false);
    expect(isBaselined(null, finding())).toBe(false);
  });
});

describe("updateBaseline", () => {
  it("creates a baseline file with the current findings' fingerprints", () => {
    const dir = freshTmp();
    const path = join(dir, "base.json");
    const f1 = finding();
    const f2 = finding({ ruleId: "SECRET_COMMITTED", file: "src/a.ts", line: 9, object: undefined });
    updateBaseline(path, [f1, f2]);
    expect(existsSync(path)).toBe(true);
    const written = JSON.parse(readFileSync(path, "utf8"));
    expect(written.version).toBe(1);
    expect(written.fingerprints).toEqual(
      [fingerprintOf(f1), fingerprintOf(f2)].sort(),
    );
  });

  it("merges with an existing baseline without dropping entries", () => {
    const dir = freshTmp();
    const path = writeBaseline(dir, { version: 1, fingerprints: ["00112233"] });
    updateBaseline(path, [finding()]);
    const written = JSON.parse(readFileSync(path, "utf8"));
    expect(written.fingerprints).toContain("00112233");
    expect(written.fingerprints).toContain(fingerprintOf(finding()));
  });

  it("fails loudly on a malformed existing baseline instead of clobbering it", () => {
    const dir = freshTmp();
    const path = writeBaseline(dir, "{corrupt");
    expect(() => updateBaseline(path, [finding()])).toThrow(UsageError);
    expect(readFileSync(path, "utf8")).toBe("{corrupt");
  });
});
