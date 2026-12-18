import type { SchemaRule } from "../types";

// Postgres grants EXECUTE on every new function to PUBLIC, and Supabase's anon
// and authenticated roles inherit it — so any SECURITY DEFINER function in an
// exposed schema is callable through /rest/v1/rpc unless the migration revokes
// EXECUTE from PUBLIC. A DEFINER function runs as its owner and bypasses RLS
// entirely, so it must verify the caller itself (auth.uid()/jwt()/role(),
// request.jwt, current_user/session_user, or an explicit guard). Trigger
// functions are engine-invoked and cannot be called via RPC, so they are
// excluded by the state builder.
export const secdefNoAuthCheck: SchemaRule = (state) =>
  state.functions
    .filter(
      (f) =>
        f.securityDefiner &&
        !f.returnsTrigger &&
        !f.executeRevokedFromPublic &&
        !f.referencesAuthCheck,
    )
    .map((f) => ({
      ruleId: "SECDEF_NO_AUTH_CHECK" as const,
      severity: "high" as const,
      file: f.file,
      line: f.line,
      object: f.qualified,
      evidence: `SECURITY DEFINER function ${f.qualified} is executable via /rpc and never checks the caller`,
      remediation:
        "Verify the caller inside the function (e.g. `if auth.uid() is null then raise exception`), " +
        `or close it to the API: \`revoke execute on function ${f.qualified}(…) from public;\`. ` +
        "A DEFINER function bypasses row-level security, so an anonymous call runs with the owner's privileges.",
    }));
