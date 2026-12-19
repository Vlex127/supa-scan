import type { SchemaRule } from "../types";

// Mirrors splinter 0014 / Security Advisor "Extension in Public" (WARN): an
// extension installed in `public` exposes its tables, types and functions
// through PostgREST/GraphQL alongside application objects. Supabase's own
// guidance is `create extension ... with schema extensions` (or another
// non-exposed schema). The state builder resolves the schema at CREATE time —
// `SCHEMA public` explicitly, or the session default (`public` on a standard
// Supabase project) when unspecified — and tracks ALTER EXTENSION ... SET
// SCHEMA and DROP EXTENSION through replay.
export const extensionInPublic: SchemaRule = (state) =>
  state.extensions
    .filter((e) => e.schema === "public")
    .map((e) => ({
      ruleId: "EXTENSION_IN_PUBLIC" as const,
      severity: "medium" as const,
      file: e.file,
      line: e.line,
      object: e.name,
      evidence: `Extension ${e.name} is installed in the public schema`,
      remediation:
        `Move it out of the API surface: ALTER EXTENSION ${e.name} SET SCHEMA extensions; ` +
        "(create the extensions schema first if needed). Objects in public are exposed " +
        "through the REST/GraphQL API; dedicated schemas keep extension internals private.",
    }));
