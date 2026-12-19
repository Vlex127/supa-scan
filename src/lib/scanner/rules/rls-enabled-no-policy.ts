import type { SchemaRule } from "../types";
import { lastSegment } from "../util";

// Mirrors splinter 0008 / Security Advisor "RLS Enabled No Policy" (INFO): RLS
// is on but no policy exists, so the table is unreachable through the API —
// usually a migration that enabled RLS and forgot the policies, or vice versa.
// Not a vulnerability, but a lockout the author almost certainly did not intend.
// Policy-to-table matching uses the bare name because the state builder only
// tracks exposed-schema objects, where the bare name is the identity.
export const rlsEnabledNoPolicy: SchemaRule = (state) => {
  const tablesWithPolicies = new Set(state.policies.map((p) => lastSegment(p.table)));
  return state.tables
    .filter((t) => t.rlsEnabled && !tablesWithPolicies.has(lastSegment(t.qualified)))
    .map((t) => ({
      ruleId: "RLS_ENABLED_NO_POLICY" as const,
      severity: "info" as const,
      file: t.file,
      line: t.line,
      object: t.qualified,
      evidence: `Table ${t.qualified} has RLS enabled but no policies exist`,
      remediation:
        "Add at least one policy for the roles that must reach the table, or disable RLS " +
        "if the table is intentionally inaccessible. With RLS on and zero policies, every " +
        "role is denied — the table cannot be read or written through the API.",
    }));
};
