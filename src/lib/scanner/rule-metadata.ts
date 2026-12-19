import type { RuleId, Severity } from "./types";

// A rule is either a check the scanner can actually perform (implemented), one
// still on the roadmap (planned), or a diagnostic that is never a "finding"
// (PARSE_FAILED). SARIF must only advertise rules that can fire — claiming a rule
// that never produces a result misleads code scanning — so output filters on
// `status === "implemented"`.
export type RuleStatus = "implemented" | "planned" | "diagnostic";

// Static, per-rule descriptors. These are authored here (never derived from the
// scanned repo), so they are safe to embed in SARIF rule metadata and the demo UI.
export interface RuleDescriptor {
  id: RuleId;
  name: string;
  shortDescription: string;
  fullDescription: string;
  // The highest severity this rule can emit, used for SARIF's security-severity
  // property and the rule's default level. A result's own severity is authoritative.
  defaultSeverity: Severity;
  status: RuleStatus;
  // Documentation-only fields that drive the Web UI rules reference (slice UI-4).
  // The CLI and SARIF serializers read none of these, so adding them cannot change
  // scanner output. They live here so the reference page and the SARIF rule share
  // one source and the prose is never duplicated.
  remediation?: string;
  examples?: { insecure: string; secure: string };
}

export const RULE_METADATA: Record<RuleId, RuleDescriptor> = {
  RLS_DISABLED: {
    id: "RLS_DISABLED",
    name: "Row-level security not enabled",
    shortDescription: "A public table is created without ROW LEVEL SECURITY.",
    fullDescription:
      "A table in an exposed schema (public, or unqualified) is never given ENABLE ROW LEVEL SECURITY. Without RLS the anon and authenticated roles can read and write every row through the API.",
    defaultSeverity: "high",
    status: "implemented",
    remediation:
      "Enable RLS on every exposed table and add at least one policy for the roles that must reach it.",
    examples: {
      insecure: `create table public.todos (
  id bigint generated always as identity primary key,
  title text
);`,
      secure: `create table public.todos (
  id bigint generated always as identity primary key,
  title text,
  user_id uuid references auth.users not null
);

alter table public.todos enable row level security;

create policy "own todos" on public.todos
  for select to authenticated
  using (auth.uid() = user_id);`,
    },
  },
  POLICY_PERMISSIVE: {
    id: "POLICY_PERMISSIVE",
    name: "Permissive policy predicate",
    shortDescription: "A write policy uses a constant-TRUE predicate.",
    fullDescription:
      "A write policy whose USING or WITH CHECK clause is the constant TRUE lets any matching role write every row. (A constant-TRUE predicate on a read-only policy is treated as legitimate public reference data and is not flagged.)",
    defaultSeverity: "high",
    status: "implemented",
    remediation:
      "Replace WITH CHECK (true) / USING (true) on a write policy with a predicate that checks the row's owner or another real condition.",
    examples: {
      insecure: `create policy "todos insert" on public.todos
  for insert to authenticated
  with check (true);`,
      secure: `create policy "todos insert" on public.todos
  for insert to authenticated
  with check (auth.uid() = user_id);`,
    },
  },
  POLICY_ANON_WRITE: {
    id: "POLICY_ANON_WRITE",
    name: "Anonymous write policy",
    shortDescription: "A write policy is reachable by anon or PUBLIC.",
    fullDescription:
      "An INSERT/UPDATE/DELETE/ALL policy granted to the anon or PUBLIC role lets anyone write rows without a session.",
    defaultSeverity: "high",
    status: "implemented",
    remediation:
      "Restrict write policies to authenticated (or specific) roles; grant anon only the reads that must be public.",
    examples: {
      insecure: `create policy "anon can post" on public.todos
  for insert to anon
  with check (true);`,
      secure: `create policy "owner can post" on public.todos
  for insert to authenticated
  with check (auth.uid() = user_id);`,
    },
  },
  POLICY_USER_METADATA: {
    id: "POLICY_USER_METADATA",
    name: "Policy trusts user-editable metadata",
    shortDescription: "A policy authorizes on user_metadata the user can rewrite.",
    fullDescription:
      "user_metadata (and auth.users.raw_user_meta_data) can be changed by the signed-in user via supabase.auth.updateUser(). A policy that reads a role, tenant, or flag from it lets any user forge that claim. app_metadata is server-writable only and is not flagged.",
    defaultSeverity: "high",
    status: "implemented",
    remediation:
      "Move authorization data to app_metadata or a table the user cannot write, and read that in the policy instead of user_metadata.",
    examples: {
      insecure: `create policy "admins read" on public.reports
  for select to authenticated
  using (((auth.jwt() -> 'user_metadata') ->> 'role') = 'admin');`,
      secure: `create policy "admins read" on public.reports
  for select to authenticated
  using (((auth.jwt() -> 'app_metadata') ->> 'role') = 'admin');`,
    },
  },
  VIEW_NO_SECURITY_INVOKER: {
    id: "VIEW_NO_SECURITY_INVOKER",
    name: "View without security_invoker",
    shortDescription: "A view is created without security_invoker.",
    fullDescription:
      "A view evaluated as its owner bypasses the underlying table's row-level security. Recreate it WITH (security_invoker=true).",
    defaultSeverity: "medium",
    status: "implemented",
    remediation:
      "Create views with WITH (security_invoker=true) so they respect the querying role's RLS policies.",
    examples: {
      insecure: `create view public.active_todos as
  select id, title from public.todos;`,
      secure: `create view public.active_todos
  with (security_invoker=true) as
  select id, title from public.todos;`,
    },
  },
  SECDEF_NO_SEARCH_PATH: {
    id: "SECDEF_NO_SEARCH_PATH",
    name: "SECURITY DEFINER without search_path",
    shortDescription: "A SECURITY DEFINER function does not pin search_path.",
    fullDescription:
      "A SECURITY DEFINER function with an unfixed search_path can be hijacked by a shadowing object earlier in the path. Add SET search_path = public, pg_temp or schema-qualify every reference.",
    defaultSeverity: "high",
    status: "implemented",
    remediation:
      "Add SET search_path = public, pg_temp to SECURITY DEFINER functions (and schema-qualify references).",
    examples: {
      insecure: `create function public.summarize()
  returns bigint language sql security definer as $$
  select count(*) from todos;
$$;`,
      secure: `create function public.summarize()
  returns bigint language sql security definer
  set search_path = public, pg_temp as $$
  select count(*) from public.todos;
$$;`,
    },
  },
  SECDEF_NO_AUTH_CHECK: {
    id: "SECDEF_NO_AUTH_CHECK",
    name: "SECURITY DEFINER without caller check",
    shortDescription: "A DEFINER function is RPC-callable and never verifies the caller.",
    fullDescription:
      "Postgres grants EXECUTE on new functions to PUBLIC, and Supabase's anon and authenticated roles inherit it, so a SECURITY DEFINER function in an exposed schema is callable through /rest/v1/rpc unless EXECUTE is revoked from PUBLIC. A DEFINER function bypasses row-level security, so it must check the caller itself (auth.uid()/jwt()/role(), request.jwt, current_user/session_user, or an explicit guard). Trigger functions cannot be called via RPC and are not flagged.",
    defaultSeverity: "high",
    status: "implemented",
    remediation:
      "Verify the caller inside the function, or revoke execute on the function from public so only intended callers remain.",
    examples: {
      insecure: `create function public.admin_count() returns bigint
  language sql security definer set search_path = public as $$
  select count(*) from public.audit_log;
$$;`,
      secure: `create function public.admin_count() returns bigint
  language plpgsql security definer set search_path = public as $$
  begin
    if (select auth.uid()) is null then
      raise exception 'not authorized';
    end if;
    return (select count(*) from public.audit_log);
  end;
$$;

revoke execute on function public.admin_count() from public;`,
    },
  },
  RLS_ENABLED_NO_POLICY: {
    id: "RLS_ENABLED_NO_POLICY",
    name: "RLS enabled with no policies",
    shortDescription: "A table has RLS on but zero policies — unreachable via the API.",
    fullDescription:
      "Row-level security is enabled on a table but no policy exists for it, so every role is denied: the table cannot be read or written through PostgREST. Usually a migration that enabled RLS and forgot the policies (or created them on a different table). Equivalent to splinter 0008 / Security Advisor 'RLS Enabled No Policy'.",
    defaultSeverity: "info",
    status: "implemented",
    remediation:
      "Add at least one policy for the roles that must reach the table, or disable RLS if the table is intentionally inaccessible.",
    examples: {
      insecure: `alter table public.audit_log enable row level security;
-- no create policy follows: every API call is denied`,
      secure: `alter table public.audit_log enable row level security;

create policy "admins read audit" on public.audit_log
  for select to authenticated
  using ((select auth.jwt()) ->> 'role' = 'admin');`,
    },
  },
  EXTENSION_IN_PUBLIC: {
    id: "EXTENSION_IN_PUBLIC",
    name: "Extension installed in public schema",
    shortDescription: "An extension's objects are exposed through the API surface.",
    fullDescription:
      "A CREATE EXTENSION resolved to the public schema — either explicitly (SCHEMA public) or by default, since public is the session's current schema on a standard Supabase project. Extension tables, types and functions then sit alongside application objects in the PostgREST/GraphQL surface. Equivalent to splinter 0014 / Security Advisor 'Extension in Public'. ALTER EXTENSION ... SET SCHEMA and DROP EXTENSION are tracked through migration replay.",
    defaultSeverity: "medium",
    status: "implemented",
    remediation:
      "Install into a dedicated schema: create extension if not exists pgcrypto with schema extensions; then alter extension pgcrypto set schema extensions if it already exists in public.",
    examples: {
      insecure: `create extension if not exists pgcrypto; -- lands in public`,
      secure: `create extension if not exists pgcrypto with schema extensions;`,
    },
  },
  KEY_SERVICE_ROLE_CLIENT: {
    id: "KEY_SERVICE_ROLE_CLIENT",
    name: "service_role key in client code",
    shortDescription: "A service_role key appears in code reachable by a client.",
    fullDescription:
      "The service_role key (or its sb_secret_/sbp_ successors) bypasses row-level security entirely and must never ship to a browser or mobile client. Detected via NEXT_PUBLIC_ variable names, references in \"use client\" files, and any JWT literal whose decoded payload has role: service_role.",
    defaultSeverity: "critical",
    status: "implemented",
    remediation:
      "Keep the service_role key on the server. Expose only the anon key to clients, and call privileged operations through a server route or edge function.",
    examples: {
      insecure: `// app/lib/supabase.ts
"use client";
const client = createClient(
  url,
  process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY,
);`,
      secure: `// app/lib/supabase.ts  (client) — anon key only
"use client";
const client = createClient(url, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY);

// the service_role key stays in server-side code / an edge function`,
    },
  },
  SECRET_COMMITTED: {
    id: "SECRET_COMMITTED",
    name: "Committed secret",
    shortDescription: "A scanned file appears to contain a credential.",
    fullDescription:
      "A service_role JWT, an sb_secret_/sbp_ Supabase key, a PEM private key, or a key-like assignment in a .env file carries a credential. Evidence is masked; the secret value is never echoed. This rule targets Supabase-specific formats; general secret scanning is gitleaks' job.",
    defaultSeverity: "high",
    status: "implemented",
    remediation:
      "Never commit credential values. Keep real secrets in the platform secret store and reference them by name; commit only .env.example templates with placeholders.",
    examples: {
      insecure: `# .env.local  (committed)
SUPABASE_SERVICE_ROLE_KEY=<paste from the dashboard>`,
      secure: `# .env.example  (placeholders only — real values live in the secret store)
SUPABASE_SERVICE_ROLE_KEY=`,
    },
  },
  PARSE_FAILED: {
    id: "PARSE_FAILED",
    name: "File could not be parsed",
    shortDescription: "A file the scanner could not analyze.",
    fullDescription:
      "The SQL parser rejected this file, so none of its contents were analyzed. Reported as a tool-execution notification, not a finding; the scan is marked incomplete.",
    defaultSeverity: "high",
    status: "diagnostic",
  },
};

export const SARIF_LEVEL: Record<Severity, "error" | "warning" | "note"> = {
  critical: "error",
  high: "error",
  medium: "warning",
  low: "note",
  info: "note",
};

export const SECURITY_SEVERITY: Record<Severity, string> = {
  critical: "9.1",
  high: "8.0",
  medium: "5.5",
  low: "3.5",
  info: "1.0",
};

export function implementedRuleIds(): RuleId[] {
  return (Object.keys(RULE_METADATA) as RuleId[]).filter(
    (id) => RULE_METADATA[id].status === "implemented",
  );
}

// The rules the Web UI reference documents, in a stable order (the declaration
// order above). A rule is referenceable only if it is implemented AND carries the
// doc fields, so the index and the per-rule pages can never render an empty shell.
export function documentedRuleIds(): RuleId[] {
  return implementedRuleIds().filter((id) => {
    const d = RULE_METADATA[id];
    return d.remediation !== undefined && d.examples !== undefined;
  });
}
