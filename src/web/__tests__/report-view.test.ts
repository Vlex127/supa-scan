import { describe, expect, it } from "vitest";
import {
  EMPTY_FILTER,
  ReportError,
  distinctRuleIds,
  filterFindings,
  groupByFile,
  parseReport,
  severityCounts,
  viewFromScanResult,
  type ViewFinding,
} from "../report-view";

// These tests exercise the normalized report model the UI renders. They feed
// parseReport hand-built JSON / SARIF payloads (the shapes the CLI emits) so the
// assertions do not drift with fixture files, and so adversarial input — the whole
// reason parsing is defensive — can be crafted inline.

function finding(overrides: Partial<ViewFinding> = {}): ViewFinding {
  return {
    ruleId: "RLS_DISABLED",
    severity: "high",
    file: "migrations/0001.sql",
    line: 3,
    evidence: "create table public.todos",
    remediation: "Enable row-level security.",
    ...overrides,
  };
}

describe("parseReport — CLI JSON", () => {
  it("reads an insecure report: findings, complete flag, object, parse failures, skipped", () => {
    const json = JSON.stringify({
      tool: { name: "supa-scan", version: "0.1.0" },
      complete: true,
      summary: {},
      findings: [
        {
          ruleId: "RLS_DISABLED",
          severity: "high",
          file: "migrations/0001_init.sql",
          line: 1,
          object: "public.todos",
          evidence: "create table public.todos",
          remediation: "ALTER TABLE public.todos ENABLE ROW LEVEL SECURITY;",
        },
        {
          ruleId: "KEY_SERVICE_ROLE_CLIENT",
          severity: "critical",
          file: "app/lib/supabase.ts",
          line: 4,
          evidence: "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY",
          remediation: "Never expose the service_role key to the client.",
        },
      ],
      parseFailures: [
        { ruleId: "PARSE_FAILED", severity: "medium", file: "migrations/0002.sql", line: 7, category: "unterminated_string" },
      ],
      skipped: [{ path: "assets/logo.png", reason: "binary" }],
    });

    const view = parseReport(json);
    expect(view.source).toBe("json");
    expect(view.complete).toBe(true);
    expect(view.findings).toHaveLength(2);
    expect(view.findings[0].object).toBe("public.todos");
    expect(view.findings[1].severity).toBe("critical");
    expect(view.parseFailures).toEqual([
      { file: "migrations/0002.sql", line: 7, category: "unterminated_string" },
    ]);
    expect(view.skipped).toEqual([{ path: "assets/logo.png", reason: "binary" }]);
    expect(view.notes).toEqual([]);
  });

  it("reads a clean secure report: zero findings, complete", () => {
    const view = parseReport(JSON.stringify({ complete: true, findings: [], parseFailures: [], skipped: [] }));
    expect(view.findings).toHaveLength(0);
    expect(view.complete).toBe(true);
  });

  it("an incomplete scan is reported as such, never folded into findings", () => {
    const view = parseReport(
      JSON.stringify({
        complete: false,
        findings: [],
        parseFailures: [{ file: "bad.sql", line: 1, category: "syntax_error" }],
        skipped: [],
      }),
    );
    expect(view.complete).toBe(false);
    expect(view.parseFailures).toHaveLength(1);
  });

  it("missing fields fall back to safe defaults rather than throwing", () => {
    const view = parseReport(JSON.stringify({ complete: "yes", findings: [{ evidence: 42 }, null, "junk"] }));
    expect(view.complete).toBe(false); // complete must be exactly true
    // the one object-shaped entry survives with defaults; non-objects are dropped
    expect(view.findings).toHaveLength(1);
    expect(view.findings[0]).toMatchObject({ ruleId: "UNKNOWN", severity: "info", file: "", line: 1 });
  });
});

describe("parseReport — SARIF 2.1.0", () => {
  function sarif(results: unknown[], invocation: Record<string, unknown>) {
    return JSON.stringify({
      version: "2.1.0",
      runs: [{ tool: { driver: { name: "supa-scan" } }, results, invocations: [invocation] }],
    });
  }

  it("recovers severity from security-severity (critical survives the lossy `level`)", () => {
    const view = parseReport(
      sarif(
        [
          {
            ruleId: "KEY_SERVICE_ROLE_CLIENT",
            level: "error", // SARIF collapses critical+high to "error"
            message: { text: "service_role key found. Rotate it." },
            properties: { "security-severity": "9.1" },
            locations: [
              { physicalLocation: { artifactLocation: { uri: "app/lib/supabase.ts" }, region: { startLine: 9 } } },
            ],
          },
        ],
        { executionSuccessful: true },
      ),
    );
    expect(view.source).toBe("sarif");
    expect(view.complete).toBe(true);
    expect(view.findings[0].severity).toBe("critical");
    expect(view.findings[0].file).toBe("app/lib/supabase.ts");
    expect(view.findings[0].line).toBe(9);
    // SARIF keeps evidence+remediation joined in one message; remediation is empty.
    expect(view.findings[0].evidence).toBe("service_role key found. Rotate it.");
    expect(view.findings[0].remediation).toBe("");
  });

  it("falls back to level when no score is present, and reads the incomplete flag", () => {
    const view = parseReport(
      sarif(
        [{ ruleId: "POLICY_PERMISSIVE", level: "warning", message: { text: "USING (true)" } }],
        { executionSuccessful: false },
      ),
    );
    expect(view.complete).toBe(false);
    expect(view.findings[0].severity).toBe("medium");
    expect(view.findings[0].line).toBe(1); // absent region → default
  });

  it("surfaces notifications as display notes", () => {
    const view = parseReport(
      sarif(
        [],
        {
          executionSuccessful: false,
          toolExecutionNotifications: [
            { descriptor: { id: "supa-scan/parse-failure" }, message: { text: "bad.sql: syntax error" } },
            { descriptor: { id: "supa-scan/file-skipped" }, message: { text: "3 file(s) skipped" } },
          ],
        },
      ),
    );
    expect(view.notes).toEqual(["bad.sql: syntax error", "3 file(s) skipped"]);
  });
});

describe("parseReport — malformed and adversarial input", () => {
  it("rejects empty, non-JSON, and non-object input with a ReportError", () => {
    expect(() => parseReport("")).toThrow(ReportError);
    expect(() => parseReport("   ")).toThrow(ReportError);
    expect(() => parseReport("not json at all {")).toThrow(ReportError);
    expect(() => parseReport("[1,2,3]")).toThrow(ReportError); // a bare array is not a report
    expect(() => parseReport("123")).toThrow(ReportError);
  });

  it("rejects a JSON object that is neither a supa-scan report nor SARIF", () => {
    expect(() => parseReport(JSON.stringify({ hello: "world" }))).toThrow(/Unrecognized report/);
  });

  it("carries hostile strings as inert data, never interpreting them", () => {
    const hostileEvidence = "<script>alert(1)</script> [x](javascript:alert(1))";
    const view = parseReport(
      JSON.stringify({
        complete: true,
        findings: [{ ruleId: "SECRET_COMMITTED", severity: "high", file: hostileEvidence, line: 1, evidence: hostileEvidence, remediation: hostileEvidence }],
      }),
    );
    const f = view.findings[0];
    expect(f.evidence).toBe(hostileEvidence); // verbatim
    expect(f.file).toBe(hostileEvidence);
    expect(f.ruleId).toBe("SECRET_COMMITTED");
    // parse produced a plain string field — no object, no executed value
    expect(typeof f.evidence).toBe("string");
  });

  it("drops findings whose entries are not objects", () => {
    const view = parseReport(JSON.stringify({ complete: true, findings: ["a", 1, null, { severity: "low" }] }));
    expect(view.findings).toHaveLength(1);
  });
});

describe("viewFromScanResult", () => {
  it("wraps a live scan into the shared view with source 'scan'", () => {
    const view = viewFromScanResult({ complete: true, findings: [finding()], parseFailures: [] });
    expect(view.source).toBe("scan");
    expect(view.complete).toBe(true);
    expect(view.findings).toHaveLength(1);
    expect(view.skipped).toEqual([]);
    expect(view.notes).toEqual([]);
  });

  it("folds a dropped-but-scannable file into an incomplete result with a tally note", () => {
    const view = viewFromScanResult(
      { complete: true, findings: [], parseFailures: [] },
      {
        files: [],
        skipped: [{ path: "big.sql", reason: "size" }],
        skippedTotal: 1,
        skipCounts: { size: 1, count: 0, binary: 0, symlink: 0, unreadable: 0 },
        inputIncomplete: true,
      },
    );
    expect(view.complete).toBe(false); // dropped input ⇒ never certified clean
    expect(view.skipped).toEqual([{ path: "big.sql", reason: "size" }]);
    expect(view.notes).toEqual(["1 file(s) skipped (size: 1)."]);
  });

  it("a complete scan with no skips stays complete and silent", () => {
    const view = viewFromScanResult(
      { complete: true, findings: [], parseFailures: [] },
      { files: [], skipped: [], skippedTotal: 0, skipCounts: { size: 0, count: 0, binary: 0, symlink: 0, unreadable: 0 }, inputIncomplete: false },
    );
    expect(view.complete).toBe(true);
    expect(view.notes).toEqual([]);
  });
});

describe("view-model helpers", () => {
  const mixed: ViewFinding[] = [
    finding({ ruleId: "RLS_DISABLED", severity: "high", file: "migrations/a.sql" }),
    finding({ ruleId: "POLICY_PERMISSIVE", severity: "medium", file: "migrations/a.sql" }),
    finding({ ruleId: "KEY_SERVICE_ROLE_CLIENT", severity: "critical", file: "src/b.ts" }),
  ];

  it("severityCounts ranks critical-first and omits zero buckets", () => {
    expect(severityCounts(mixed)).toEqual([
      { severity: "critical", n: 1 },
      { severity: "high", n: 1 },
      { severity: "medium", n: 1 },
    ]);
  });

  it("groupByFile preserves insertion order per file", () => {
    const groups = groupByFile(mixed);
    expect(groups.map(([file]) => file)).toEqual(["migrations/a.sql", "src/b.ts"]);
    expect(groups[0][1]).toHaveLength(2);
  });

  it("distinctRuleIds is sorted and de-duplicated", () => {
    const withDup = [...mixed, finding({ ruleId: "RLS_DISABLED" })];
    expect(distinctRuleIds(withDup)).toEqual([
      "KEY_SERVICE_ROLE_CLIENT",
      "POLICY_PERMISSIVE",
      "RLS_DISABLED",
    ]);
  });

  it("filterFindings: empty filter is a pass-through", () => {
    expect(filterFindings(mixed, EMPTY_FILTER)).toHaveLength(3);
  });

  it("filterFindings: severity, ruleId and path query compose with AND", () => {
    expect(filterFindings(mixed, { ...EMPTY_FILTER, severities: ["critical"] })).toHaveLength(1);
    expect(filterFindings(mixed, { ...EMPTY_FILTER, ruleIds: ["RLS_DISABLED", "POLICY_PERMISSIVE"] })).toHaveLength(2);
    expect(filterFindings(mixed, { ...EMPTY_FILTER, query: "src/" })).toHaveLength(1);
    expect(
      filterFindings(mixed, { severities: ["high"], ruleIds: ["POLICY_PERMISSIVE"], query: "" }),
    ).toHaveLength(0); // no finding is both high and POLICY_PERMISSIVE
  });

  it("filterFindings: query is case-insensitive and trimmed", () => {
    expect(filterFindings(mixed, { ...EMPTY_FILTER, query: "  A.SQL " })).toHaveLength(2);
  });
});
