import { describe, expect, it } from "vitest";
import { escapeMarkdown, toMarkdown } from "../markdown";
import type { ReportView } from "../report-view";

// The Markdown export is rendered later by some Markdown viewer, so scanned/report
// text must not be able to inject a link, autolink, raw tag, table cell, code span,
// or a new block. These use the hostile strings the guide (§7) names.

describe("escapeMarkdown", () => {
  it("neutralizes an angle-bracket tag so it cannot be raw HTML", () => {
    const out = escapeMarkdown("<script>alert(1)</script>");
    expect(out).not.toContain("<script>");
    expect(out).toBe("\\<script\\>alert(1)\\</script\\>");
  });

  it("breaks a markdown link so javascript: is never a target", () => {
    const out = escapeMarkdown("[x](javascript:alert(1))");
    expect(out).toBe("\\[x\\](javascript:alert(1))");
    expect(out).not.toMatch(/(^|[^\\])\[[^\]]*\]\(/); // no unescaped [label](
  });

  it("escapes every backtick so none opens a code span or fence", () => {
    expect(escapeMarkdown("a`b``c")).not.toMatch(/(?<!\\)`/);
  });

  it("escapes pipes so a value cannot forge a table cell", () => {
    expect(escapeMarkdown("a|b|c")).toBe("a\\|b\\|c");
  });

  it("drops CR/LF/TAB and other control codes (input newlines can't open a block)", () => {
    expect(escapeMarkdown("a\nb")).toBe("ab");
    expect(escapeMarkdown("a\r\n\tb")).toBe("ab");
    expect(escapeMarkdown("a\u001b[31m")).toBe("a\\[31m"); // ESC dropped → CSI neutralized, `[` escaped
  });

  it("shows invisible directional controls rather than hiding them", () => {
    const out = escapeMarkdown("a\u202eb");
    expect(out).not.toContain("\u202e");
    expect(out).toContain("\\u202e");
  });
});

describe("toMarkdown", () => {
  const hostile: ReportView = {
    source: "scan",
    complete: false,
    findings: [
      {
        ruleId: "[x](javascript:alert(1))",
        severity: "high",
        file: "src/<script>.ts",
        line: 3,
        evidence: "value `evil` | pipe\n# Heading\n- fake item",
        remediation: "<img src=x onerror=alert(1)>",
        object: "obj\u202ename",
      },
    ],
    parseFailures: [{ file: "bad<script>.sql", line: 1, category: "syntax_error" }],
    skipped: [{ path: "big|file", reason: "size" }],
    notes: ["note with `backtick`"],
  };

  it("renders no raw angle bracket, script tag, or invisible control anywhere", () => {
    const md = toMarkdown(hostile);
    // Every `<`/`>` from input is escaped, so no unescaped `<` can start raw HTML.
    expect(md).not.toMatch(/(^|[^\\])</);
    expect(md).not.toContain("<script>");
    expect(md).not.toContain("\u202e");
    expect(md).not.toMatch(/(^|[^\\])\[[^\]]*\]\(/); // no forged link survives
  });

  it("keeps attacker text from starting a new block (heading / list item)", () => {
    const md = toMarkdown(hostile);
    expect(md).not.toMatch(/^# Heading/m);
    expect(md).not.toMatch(/^fake item/m);
  });

  it("keeps the trusted scaffolding: title, severity label, and incomplete status", () => {
    const md = toMarkdown(hostile);
    expect(md).toContain("# supa-scan report");
    expect(md).toContain("High"); // from SEVERITY_STYLE, not from input
    expect(md).toContain("INCOMPLETE");
    expect(md).toContain("syntax_error"); // the closed parse-failure category
  });

  it("reports the all-clear case without a findings section", () => {
    const clean: ReportView = {
      source: "json",
      complete: true,
      findings: [],
      parseFailures: [],
      skipped: [],
      notes: [],
    };
    const md = toMarkdown(clean);
    expect(md).toContain("No findings were produced");
    expect(md).toContain("loaded supa-scan JSON report");
    expect(md).toContain("Status: complete");
    expect(md).not.toContain("## Findings by file");
  });
});
