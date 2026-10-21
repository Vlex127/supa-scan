import { describe, expect, it } from "vitest";
import {
  RULE_METADATA,
  documentedRuleIds,
  implementedRuleIds,
  type RuleDescriptor,
} from "../rule-metadata";
import type { RuleId } from "../types";
import type { SkipReason } from "../caps";
import { formatJson, toSarif, type ScanReport } from "../../../cli/output";

// The rules reference (Web UI slice UI-4) renders straight from RULE_METADATA, so
// these tests are the contract that keeps it honest: every referenceable rule must
// actually have copy to show, and the new doc-only fields must never reach the
// scanner's own output. SARIF/CLI is the product surface — if a documentation
// string leaked into it, scanner output would change for a reason unrelated to a
// finding. These assertions fail loudly if that ever happens.

function emptyReport(): ScanReport {
  const skipCounts = Object.fromEntries(
    (["size", "count", "binary", "symlink", "unreadable"] as SkipReason[]).map((k) => [k, 0]),
  ) as Record<SkipReason, number>;
  return {
    complete: true,
    result: { complete: true, findings: [], parseFailures: [] },
    skipped: [],
    skippedTotal: 0,
    skipCounts,
  };
}

describe("documentedRuleIds", () => {
  it("is a non-empty subset of the implemented rules", () => {
    const implemented = new Set<string>(implementedRuleIds());
    const documented = documentedRuleIds();
    expect(documented.length).toBeGreaterThan(0);
    for (const id of documented) expect(implemented.has(id)).toBe(true);
  });

  it("excludes the diagnostic PARSE_FAILED rule", () => {
    expect(documentedRuleIds()).not.toContain("PARSE_FAILED");
  });

  it("lists exactly the implemented rules that carry both doc fields", () => {
    const expected = implementedRuleIds().filter((id) => {
      const d = RULE_METADATA[id];
      return d.remediation && d.examples;
    });
    expect(documentedRuleIds()).toEqual(expected);
  });
});

describe("rule documentation completeness", () => {
  it("gives every documented rule non-empty prose and differing examples", () => {
    for (const id of documentedRuleIds()) {
      const d = RULE_METADATA[id];
      for (const field of ["name", "shortDescription", "fullDescription", "remediation"] as const) {
        expect(d[field]?.trim(), `${id}.${field}`).toBeTruthy();
      }
      expect(d.examples?.insecure?.trim(), `${id}.examples.insecure`).toBeTruthy();
      expect(d.examples?.secure?.trim(), `${id}.examples.secure`).toBeTruthy();
      expect(d.examples?.secure).not.toBe(d.examples?.insecure);
    }
  });

  it("documents every implemented rule (no rule renders an empty page)", () => {
    expect(documentedRuleIds().sort()).toEqual(implementedRuleIds().slice().sort());
  });
});

describe("doc fields never leak into scanner output", () => {
  // A distinctive fragment from one rule's secure example. If the doc-only fields
  // ever spread into SARIF/JSON, this string would show up in the report.
  const LEAK_PROBE = "own todos";

  it("emits SARIF rules with only the serializer's own keys", () => {
    const sarif = JSON.parse(toSarif(emptyReport())) as {
      runs: { tool: { driver: { rules: Record<string, unknown>[] } } }[];
    };
    const rules = sarif.runs[0].tool.driver.rules;
    expect(rules).toHaveLength(implementedRuleIds().length);
    const allowed = new Set([
      "id",
      "name",
      "shortDescription",
      "fullDescription",
      "helpUri",
      "properties",
      "defaultConfiguration",
    ]);
    for (const rule of rules) {
      for (const key of Object.keys(rule)) expect(allowed.has(key), `${rule.id}.${key}`).toBe(true);
      expect(rule).not.toHaveProperty("remediation");
      expect(rule).not.toHaveProperty("examples");
    }
  });

  it("never contains documentation text in SARIF or JSON", () => {
    expect(toSarif(emptyReport())).not.toContain(LEAK_PROBE);
    expect(formatJson(emptyReport())).not.toContain(LEAK_PROBE);
  });

  it("keeps every descriptor's severity mapping intact (serializer unchanged)", () => {
    // Guard the one descriptor field the SARIF rules actually read for severity.
    for (const id of implementedRuleIds()) {
      const d = RULE_METADATA[id] as RuleDescriptor;
      expect(["critical", "high", "medium", "low", "info"]).toContain(d.defaultSeverity);
      expect(id as RuleId).toBeTruthy();
    }
  });
});
