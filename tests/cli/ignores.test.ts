import { describe, expect, it } from "vitest";
import { collectInlineIgnores, isInlineIgnored } from "../../src/cli/ignores";
import type { Finding } from "../../src/lib/scanner/types";

function finding(file: string, line: number, ruleId: Finding["ruleId"] = "RLS_DISABLED"): Finding {
  return {
    ruleId,
    severity: "high",
    file,
    line,
    evidence: "e",
    remediation: "r",
  };
}

const files = (entries: [string, string][]) =>
  entries.map(([path, content]) => ({ path, content }));

describe("collectInlineIgnores", () => {
  it("suppresses a finding on the line below a -- directive (SQL)", () => {
    const ignores = collectInlineIgnores(
      files([["a.sql", "create table t (id int);\n-- supa-scan: ignore RLS_DISABLED\nalter table t enable row level security;"]]),
    );
    // The directive covers its own line AND the next one (trailing comments
    // need same-line coverage; standalone comments never host findings anyway).
    expect(isInlineIgnored(ignores, finding("a.sql", 3))).toBe(true);
    expect(isInlineIgnored(ignores, finding("a.sql", 2))).toBe(true);
    expect(isInlineIgnored(ignores, finding("a.sql", 1))).toBe(false);
  });

  it("suppresses a finding on the SAME line as a trailing directive", () => {
    const ignores = collectInlineIgnores(
      files([["a.sql", "alter table t enable row level security; -- supa-scan: ignore RLS_DISABLED"]]),
    );
    expect(isInlineIgnored(ignores, finding("a.sql", 1))).toBe(true);
  });

  it("supports // and # comment styles", () => {
    const ignores = collectInlineIgnores(
      files([
        ["a.ts", "const x = 1; // supa-scan: ignore SECRET_COMMITTED"],
        [".env", "# supa-scan: ignore KEY_SERVICE_ROLE_CLIENT"],
      ]),
    );
    expect(isInlineIgnored(ignores, finding("a.ts", 1, "SECRET_COMMITTED"))).toBe(true);
    expect(isInlineIgnored(ignores, finding(".env", 1, "KEY_SERVICE_ROLE_CLIENT"))).toBe(true);
  });

  it("supports /* */ block comments and comma/space separated rule lists", () => {
    const ignores = collectInlineIgnores(
      files([["a.js", "/* supa-scan: ignore RLS_DISABLED, VIEW_NO_SECURITY_INVOKER */ const y = 2;"]]),
    );
    expect(isInlineIgnored(ignores, finding("a.js", 1, "RLS_DISABLED"))).toBe(true);
    expect(isInlineIgnored(ignores, finding("a.js", 1, "VIEW_NO_SECURITY_INVOKER"))).toBe(true);
    expect(isInlineIgnored(ignores, finding("a.js", 1, "SECRET_COMMITTED"))).toBe(false);
  });

  it('"all" suppresses every rule on the covered lines', () => {
    const ignores = collectInlineIgnores(
      files([["a.sql", "-- supa-scan: ignore all\ncreate table t (id int);"]]),
    );
    expect(isInlineIgnored(ignores, finding("a.sql", 2, "RLS_DISABLED"))).toBe(true);
    expect(isInlineIgnored(ignores, finding("a.sql", 2, "POLICY_PERMISSIVE"))).toBe(true);
  });

  it("ignores directives that name unknown rules without failing", () => {
    const ignores = collectInlineIgnores(
      files([["a.sql", "-- supa-scan: ignore NOT_A_RULE, ALSO_BAD\nselect 1;"]]),
    );
    expect(isInlineIgnored(ignores, finding("a.sql", 2))).toBe(false);
  });

  it("does not leak directives across files", () => {
    const ignores = collectInlineIgnores(
      files([
        ["a.sql", "-- supa-scan: ignore RLS_DISABLED\nselect 1;"],
        ["b.sql", "select 1;"],
      ]),
    );
    expect(isInlineIgnored(ignores, finding("b.sql", 1))).toBe(false);
  });

  it("a directive two lines up does NOT reach the finding", () => {
    const ignores = collectInlineIgnores(
      files([["a.sql", "-- supa-scan: ignore RLS_DISABLED\n\ncreate table t (id int);"]]),
    );
    expect(isInlineIgnored(ignores, finding("a.sql", 3))).toBe(false);
  });
});
