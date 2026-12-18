import type { SchemaRule } from "../types";

// user_metadata / raw_user_meta_data are writable by the signed-in user via
// supabase.auth.updateUser(); app_metadata is not. A policy that authorizes on
// user-controlled metadata lets any user grant themselves the role or tenant
// the predicate checks for — on reads and writes alike.
export const policyUserMetadata: SchemaRule = (state) =>
  state.policies
    .filter((p) => p.usingUserMetadata || p.withCheckUserMetadata)
    .map((p) => {
      const clause = p.usingUserMetadata && p.withCheckUserMetadata
        ? "USING and WITH CHECK"
        : p.usingUserMetadata
          ? "USING"
          : "WITH CHECK";
      return {
        ruleId: "POLICY_USER_METADATA" as const,
        severity: "high" as const,
        file: p.file,
        line: p.line,
        object: p.table,
        evidence: `Policy "${p.name}" ${clause.toLowerCase()} reads user-editable metadata on ${p.table}`,
        remediation:
          "Do not authorize on user_metadata or raw_user_meta_data — the user can rewrite them. " +
          "Move roles/tenants to app_metadata (server-writable only) or a table the user cannot " +
          "write, and read that in the policy instead.",
      };
    });
