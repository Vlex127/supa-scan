import { afterEach, describe, expect, it } from "vitest";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { run } from "../../src/cli/main";

const REPO_ROOT = fileURLToPath(new URL("../..", import.meta.url));

interface Captured {
  code: number;
  out: string;
  err: string;
}

async function capture(argv: string[]): Promise<Captured> {
  let out = "";
  let err = "";
  const code = await run(argv, {
    stdout: (chunk) => {
      out += chunk;
    },
    stderr: (chunk) => {
      err += chunk;
    },
  });
  return { code, out, err };
}

const tmpDirs: string[] = [];
function freshTmp(): string {
  const dir = mkdtempSync(join(tmpdir(), "supa-scan-main-"));
  tmpDirs.push(dir);
  return dir;
}
afterEach(() => {
  while (tmpDirs.length) rmSync(tmpDirs.pop() ?? "", { recursive: true, force: true });
});

describe("run (CLI end-to-end)", () => {
  it("exits 0 on the secure fixture with a complete, empty report", async () => {
    const { code, out } = await capture([join(REPO_ROOT, "fixtures", "secure")]);
    expect(code).toBe(0);
    const report = JSON.parse(out);
    expect(report.complete).toBe(true);
    expect(report.findings).toHaveLength(0);
  });

  it("exits 1 on the insecure fixture and reports the findings", async () => {
    const { code, out } = await capture([join(REPO_ROOT, "fixtures", "insecure")]);
    expect(code).toBe(1);
    const report = JSON.parse(out);
    expect(report.complete).toBe(true);
    const ruleIds = new Set(report.findings.map((f: { ruleId: string }) => f.ruleId));
    expect(ruleIds.has("RLS_DISABLED")).toBe(true);
    expect(report.summary.total).toBe(report.findings.length);
  });

  it("emits SARIF when asked, with exit 1 for findings", async () => {
    const { code, out } = await capture([
      "--format",
      "sarif",
      join(REPO_ROOT, "fixtures", "insecure"),
    ]);
    expect(code).toBe(1);
    const sarif = JSON.parse(out);
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs[0].results.length).toBeGreaterThan(0);
  });

  it("exits 2 on a usage error without printing a report", async () => {
    const { code, out, err } = await capture(["--format", "xml"]);
    expect(code).toBe(2);
    expect(out).toBe("");
    expect(err).toContain("invalid --format");
  });

  it("exits 2 when the root is not a directory", async () => {
    const { code, out } = await capture([join(tmpdir(), "definitely-not-here-xyz")]);
    expect(code).toBe(2);
    expect(out).toBe("");
  });

  it("exits 2 and flags incompleteness when a SQL file cannot be parsed", async () => {
    const dir = freshTmp();
    const migrations = join(dir, "supabase", "migrations");
    mkdirSync(migrations, { recursive: true });
    writeFileSync(join(migrations, "0001_ok.sql"), "create table public.t (id int);");
    writeFileSync(join(migrations, "0002_bad.sql"), "this is not valid sql ;");
    const { code, out, err } = await capture([dir]);
    expect(code).toBe(2);
    const report = JSON.parse(out);
    expect(report.complete).toBe(false);
    expect(report.parseFailures.length).toBeGreaterThan(0);
    expect(err).toContain("incomplete");
  });

  it("handles --version and --help", async () => {
    expect((await capture(["--version"])).code).toBe(0);
    const help = await capture(["--help"]);
    expect(help.code).toBe(0);
    expect(help.out).toContain("supa-scan");
  });
});

describe("run — config, suppression, formats (phase 3)", () => {
  function projectWith(sql: string): string {
    const dir = freshTmp();
    const migrations = join(dir, "supabase", "migrations");
    mkdirSync(migrations, { recursive: true });
    writeFileSync(join(migrations, "0001_init.sql"), sql);
    return dir;
  }

  it("honors .supa-scan.json failOn and disabledRules", async () => {
    // insecure fixture has high findings; config failOn=critical + disable the
    // only critical-capable rules is overkill — simpler: failOn critical means
    // high findings no longer gate (exit 0), findings still reported.
    const dir = freshTmp();
    writeFileSync(join(dir, ".supa-scan.json"), JSON.stringify({ failOn: "critical" }));
    const migrations = join(dir, "supabase", "migrations");
    mkdirSync(migrations, { recursive: true });
    writeFileSync(
      join(migrations, "0001.sql"),
      "create table public.audit_log (id int);",
    );
    const { code, out } = await capture([dir]);
    expect(code).toBe(0); // RLS_DISABLED is high — below the critical gate
    const report = JSON.parse(out);
    expect(report.findings.length).toBe(1);
    expect(report.findings[0].ruleId).toBe("RLS_DISABLED");
  });

  it("disabledRules drops findings entirely (not even suppressed)", async () => {
    const dir = projectWith("create table public.audit_log (id int);");
    writeFileSync(
      join(dir, ".supa-scan.json"),
      JSON.stringify({ disabledRules: ["RLS_DISABLED"] }),
    );
    const { code, out } = await capture([dir]);
    expect(code).toBe(0);
    const report = JSON.parse(out);
    expect(report.findings).toHaveLength(0);
    expect(report.suppressed ?? []).toHaveLength(0);
  });

  it("exclude prunes paths before reading — no findings, no skips", async () => {
    const dir = projectWith("create table public.audit_log (id int);");
    writeFileSync(join(dir, ".supa-scan.json"), JSON.stringify({ exclude: ["supabase"] }));
    const { code, out } = await capture([dir]);
    expect(code).toBe(0);
    const report = JSON.parse(out);
    expect(report.findings).toHaveLength(0);
    expect(report.skippedTotal ?? report.summary?.skipped ?? 0).toBe(0);
  });

  it("inline ignore suppresses a finding and reports it as suppressed", async () => {
    const dir = projectWith(
      "-- supa-scan: ignore RLS_DISABLED\ncreate table public.audit_log (id int);",
    );
    const { code, out } = await capture([dir]);
    expect(code).toBe(0);
    const report = JSON.parse(out);
    expect(report.findings).toHaveLength(0);
    expect(report.suppressed).toHaveLength(1);
    expect(report.suppressed[0].suppressedBy).toBe("inline-ignore");
    expect(report.suppressed[0].ruleId).toBe("RLS_DISABLED");
  });

  it("--update-baseline writes fingerprints; next run suppresses via --baseline", async () => {
    const dir = projectWith("create table public.audit_log (id int);");
    const baseline = join(dir, "base.json");
    const first = await capture([dir, "--update-baseline", baseline]);
    expect(first.code).toBe(1); // report unaffected by the update itself
    const second = await capture([dir, "--baseline", baseline]);
    expect(second.code).toBe(0);
    const report = JSON.parse(second.out);
    expect(report.findings).toHaveLength(0);
    expect(report.suppressed[0].suppressedBy).toBe("baseline");
    expect(report.suppressed[0].fingerprint).toMatch(/^[0-9a-f]{8}$/);
  });

  it("--output writes the report to a file and keeps stdout clean", async () => {
    const dir = projectWith("create table public.audit_log (id int);");
    const outFile = join(freshTmp(), "report.json");
    const { code, out, err } = await capture([dir, "--output", outFile]);
    expect(code).toBe(1);
    expect(out).toBe("");
    expect(err).toContain("wrote report");
    const report = JSON.parse(readFileSync(outFile, "utf8"));
    expect(report.findings).toHaveLength(1);
  });

  it("--format text produces a human-readable report", async () => {
    const dir = projectWith("create table public.audit_log (id int);");
    const { code, out } = await capture([dir, "--format", "text"]);
    expect(code).toBe(1);
    expect(out).toContain("supa-scan 0.1.0");
    expect(out).toContain("RLS_DISABLED");
    expect(out).toContain("public.audit_log");
    expect(out).toContain("complete: yes");
  });

  it("SARIF marks suppressed findings with suppressions, not as open results", async () => {
    const dir = projectWith(
      "-- supa-scan: ignore RLS_DISABLED\ncreate table public.audit_log (id int);",
    );
    const { code, out } = await capture([dir, "--format", "sarif"]);
    expect(code).toBe(0);
    const sarif = JSON.parse(out);
    const results = sarif.runs[0].results;
    expect(results).toHaveLength(1);
    expect(results[0].suppressions[0].kind).toBe("inSource");
  });

  it("a malformed .supa-scan.json fails closed with exit 2", async () => {
    const dir = projectWith("select 1;");
    writeFileSync(join(dir, ".supa-scan.json"), "{broken");
    const { code, out } = await capture([dir]);
    expect(code).toBe(2);
    expect(out).toBe("");
  });

  it("--config pointing at a missing file fails closed", async () => {
    const dir = projectWith("select 1;");
    const { code } = await capture([dir, "--config", join(dir, "nope.json")]);
    expect(code).toBe(2);
  });
});
