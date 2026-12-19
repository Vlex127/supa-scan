import { describe, expect, it } from "vitest";
import { handleScanTool, scanPath, scanSql, ToolInputError } from "../../src/mcp/tool";
import { resolve } from "node:path";

const INSECURE = resolve(__dirname, "../../fixtures/insecure");
const SECURE = resolve(__dirname, "../../fixtures/secure");

describe("scanSql", () => {
  it("parses SQL as a migration and reports schema findings", async () => {
    const result = await scanSql(
      "create table public.t(id int);\n" +
        "alter table public.t enable row level security;\n" +
        "create policy p on public.t for insert to anon with check (true);",
    );
    expect(result.verdict).toBe("findings");
    const report = result.report as {
      findings: { ruleId: string }[];
      summary: { total: number };
    };
    expect(report.summary.total).toBe(2);
    expect(report.findings.map((f) => f.ruleId)).toContain("POLICY_PERMISSIVE");
    expect(report.findings.map((f) => f.ruleId)).toContain("POLICY_ANON_WRITE");
  });

  it("treats a clean snippet as clean", async () => {
    const result = await scanSql("select 1;");
    expect(result.verdict).toBe("clean");
  });

  it("marks unparseable SQL incomplete, never clean", async () => {
    const result = await scanSql("this is (((not sql");
    expect(result.verdict).toBe("incomplete");
    const report = result.report as { complete: boolean; parseFailures: unknown[] };
    expect(report.complete).toBe(false);
    expect(report.parseFailures.length).toBeGreaterThan(0);
  });

  it("honors inline ignore comments", async () => {
    const result = await scanSql(
      "create table public.t(id int);\n" +
        "alter table public.t enable row level security;\n" +
        "-- supa-scan: ignore POLICY_PERMISSIVE,POLICY_ANON_WRITE\n" +
        "create policy p on public.t for insert to anon with check (true);",
    );
    expect(result.verdict).toBe("clean");
    const report = result.report as { suppressed: unknown[] };
    expect(report.suppressed).toHaveLength(2);
  });
});

describe("scanPath", () => {
  it("scans a project directory with the full CLI pipeline", async () => {
    const result = await scanPath(INSECURE);
    expect(result.verdict).toBe("findings");
    const report = result.report as { summary: { total: number } };
    expect(report.summary.total).toBeGreaterThan(0);
  });

  it("returns clean for the secure fixture", async () => {
    const result = await scanPath(SECURE);
    expect(result.verdict).toBe("clean");
  });

  it("throws ToolInputError for a missing directory", async () => {
    await expect(scanPath("/nonexistent/path/xyz")).rejects.toThrow(ToolInputError);
  });
});

describe("handleScanTool argument validation", () => {
  it("requires exactly one of path or sql", async () => {
    await expect(handleScanTool({})).rejects.toThrow(ToolInputError);
    await expect(handleScanTool({ path: INSECURE, sql: "select 1" })).rejects.toThrow(
      ToolInputError,
    );
  });

  it("rejects an invalid failOn severity", async () => {
    await expect(handleScanTool({ sql: "select 1", failOn: "bogus" })).rejects.toThrow(
      ToolInputError,
    );
  });

  it("accepts a valid failOn", async () => {
    const result = await handleScanTool({ sql: "select 1", failOn: "high" });
    expect(result.verdict).toBe("clean");
  });
});
