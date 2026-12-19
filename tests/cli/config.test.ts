import { afterEach, describe, expect, it } from "vitest";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { isExcluded, loadConfig, mergeConfig } from "../../src/cli/config";
import { UsageError } from "../../src/cli/collect";

const tmpDirs: string[] = [];
function freshTmp(): string {
  const dir = mkdtempSync(join(tmpdir(), "supa-scan-config-"));
  tmpDirs.push(dir);
  return dir;
}
afterEach(() => {
  while (tmpDirs.length) rmSync(tmpDirs.pop() ?? "", { recursive: true, force: true });
});

function writeConfig(dir: string, body: unknown): string {
  const path = join(dir, ".supa-scan.json");
  writeFileSync(path, typeof body === "string" ? body : JSON.stringify(body));
  return path;
}

describe("loadConfig", () => {
  it("loads a full config", () => {
    const dir = freshTmp();
    const path = writeConfig(dir, {
      failOn: "high",
      disabledRules: ["POLICY_PERMISSIVE"],
      exclude: ["fixtures/", "legacy"],
      baseline: "base.json",
    });
    const c = loadConfig(path);
    expect(c.failOn).toBe("high");
    expect(c.disabledRules.has("POLICY_PERMISSIVE")).toBe(true);
    expect(c.exclude).toEqual(["fixtures", "legacy"]);
    expect(c.baseline).toBe("base.json");
  });

  it("defaults empty fields when keys are absent", () => {
    const dir = freshTmp();
    const c = loadConfig(writeConfig(dir, {}));
    expect(c.failOn).toBeUndefined();
    expect(c.disabledRules.size).toBe(0);
    expect(c.exclude).toEqual([]);
    expect(c.baseline).toBeUndefined();
  });

  it("rejects malformed JSON", () => {
    const dir = freshTmp();
    expect(() => loadConfig(writeConfig(dir, "{not json"))).toThrow(UsageError);
  });

  it("rejects non-object roots", () => {
    const dir = freshTmp();
    expect(() => loadConfig(writeConfig(dir, ["a"]))).toThrow(UsageError);
    expect(() => loadConfig(writeConfig(dir, "42"))).toThrow(UsageError);
  });

  it("rejects unknown keys", () => {
    const dir = freshTmp();
    expect(() => loadConfig(writeConfig(dir, { failOnn: "high" }))).toThrow(UsageError);
  });

  it("rejects an invalid failOn", () => {
    const dir = freshTmp();
    expect(() => loadConfig(writeConfig(dir, { failOn: "urgent" }))).toThrow(UsageError);
  });

  it("rejects PARSE_FAILED in disabledRules but allows real rules", () => {
    const dir = freshTmp();
    expect(() =>
      loadConfig(writeConfig(dir, { disabledRules: ["PARSE_FAILED"] })),
    ).toThrow(UsageError);
    const c = loadConfig(writeConfig(dir, { disabledRules: ["RLS_DISABLED", "SECRET_COMMITTED"] }));
    expect(c.disabledRules.size).toBe(2);
  });

  it("rejects unknown rule ids in disabledRules", () => {
    const dir = freshTmp();
    expect(() => loadConfig(writeConfig(dir, { disabledRules: ["NOT_A_RULE"] }))).toThrow(
      UsageError,
    );
  });

  it("rejects exclude entries that escape the root", () => {
    const dir = freshTmp();
    expect(() => loadConfig(writeConfig(dir, { exclude: ["../outside"] }))).toThrow(UsageError);
    expect(() => loadConfig(writeConfig(dir, { exclude: [".."] }))).toThrow(UsageError);
    expect(() => loadConfig(writeConfig(dir, { exclude: [""] }))).toThrow(UsageError);
    expect(() => loadConfig(writeConfig(dir, { exclude: "fixtures" }))).toThrow(UsageError);
  });

  it("normalizes exclude prefixes (./, slashes)", () => {
    const dir = freshTmp();
    const c = loadConfig(writeConfig(dir, { exclude: ["./fixtures/", "/legacy//"] }));
    expect(c.exclude).toEqual(["fixtures", "legacy"]);
  });

  it("rejects a missing file", () => {
    expect(() => loadConfig(join(freshTmp(), "nope.json"))).toThrow(UsageError);
  });
});

describe("isExcluded", () => {
  const ex = ["fixtures", "legacy/sql", "one.sql"];

  it("matches the prefix itself and everything beneath it", () => {
    expect(isExcluded(ex, "fixtures")).toBe(true);
    expect(isExcluded(ex, "fixtures/a/b.sql")).toBe(true);
    expect(isExcluded(ex, "legacy/sql/x.sql")).toBe(true);
  });

  it("does not match siblings or partial names", () => {
    expect(isExcluded(ex, "fixtures2/x.sql")).toBe(false);
    expect(isExcluded(ex, "legacy/other/x.sql")).toBe(false);
    expect(isExcluded(ex, "one.sql.bak")).toBe(false);
    expect(isExcluded(ex, "src/app.ts")).toBe(false);
  });

  it("matches an exact file path", () => {
    expect(isExcluded(ex, "one.sql")).toBe(true);
  });
});

describe("mergeConfig", () => {
  it("CLI values override file values; absent CLI values defer", () => {
    const file = loadConfig(
      writeConfig(freshTmp(), { failOn: "medium", baseline: "cfg-base.json" }),
    );
    const merged = mergeConfig(file, { failOn: "high" });
    expect(merged.failOn).toBe("high");
    expect(merged.baseline).toBe("cfg-base.json");
    const merged2 = mergeConfig(file, {});
    expect(merged2.failOn).toBe("medium");
  });
});
