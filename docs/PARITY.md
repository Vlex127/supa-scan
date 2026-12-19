# Parity matrix: supa-scan vs splinter / Supabase Security Advisor

supa-scan and [splinter](https://github.com/supabase/splinter) (the engine behind
the Supabase **Security Advisor**) answer overlapping questions from opposite
directions:

| | supa-scan | splinter / Security Advisor |
|---|---|---|
| Input | Files in a repo (migrations + source) | A **live database** (catalog queries) |
| State | Replays `supabase/migrations/**` through the real Postgres parser | Reads `pg_catalog` — sees the *actual* deployed schema |
| Sees | Client code, env files, committed secrets, CI config | Dashboard-created objects, extensions, grants, realtime/storage internals |
| Runs | CI gate, browser (WASM), MCP, CLI — offline | `supabase db lint` against a linked project |
| Verdict | Deterministic per commit | Deterministic per live DB |

The two are **complementary, not substitutes**: Advisor catches what was created
outside migrations (dashboard, `supabase db push` drift, manual `psql`); supa-scan
catches what never reached a database (secrets in client code, pre-merge policy
changes) and gates PRs before deploy.

Lint names below are splinter's `lints/NNNN_*.sql` identifiers; Security Advisor
shows the same lints by name in the dashboard.

## Rule mapping

| supa-scan rule | splinter lint | Relationship |
|---|---|---|
| `RLS_DISABLED` | `0013_rls_disabled_in_public` | **Partial.** Theirs fires only on API-exposed schemas (`public`, `graphql`); ours flags any non-temp table without RLS — broader, can warn on internal schemas the API never exposes. Theirs also sees tables created outside migrations; ours does not. |
| `POLICY_PERMISSIVE` | `0024_rls_policy_always_true` | **Partial, different precision.** Theirs normalizes the policy text and string-matches `true`/`(true)`/`1=1` — it misses `TRUE`, `( true )`, `1=1 OR x`, and any boolean expression that is constant-true without looking like it. Ours evaluates the parsed boolean AST, so `USING (true OR false)`, `1=1`, nested parens all count. Ours also deliberately skips pure `SELECT` reads (the documented "public reference data" pattern); theirs flags `UPDATE`/`DELETE`/`ALL` quals and always-true `WITH CHECK` — roughly equivalent command coverage. |
| `POLICY_ANON_WRITE` | — | **No advisor equivalent.** Nearest is `0024` (always-true), but this rule fires on *any* write policy granted to `anon`/`PUBLIC`, permissive or not. Closest commercial analogs: rlsgate, thunkle. |
| `POLICY_USER_METADATA` | `0015_rls_references_user_metadata` | **Direct equivalent.** Same vuln class (`user_metadata`/`raw_user_meta_data` is user-editable). Ours detects via AST string-leaf scan across `USING`/`WITH CHECK` and tracks `ALTER POLICY`; theirs regex-matches policy text on the live DB. `app_metadata` correctly ignored by both. |
| `VIEW_NO_SECURITY_INVOKER` | `0010_security_definer_view` | **Direct equivalent.** View evaluated as owner, bypassing base-table RLS. Ours replays `CREATE VIEW`/`ALTER VIEW ... SET` options through migrations; theirs reads `pg_class.reloptions` live. |
| `SECDEF_NO_SEARCH_PATH` | `0011_function_search_path_mutable` | **Direct equivalent.** Theirs checks `proconfig` on live functions; ours parses `SET search_path` / `SET "search_path"` clauses in `CREATE FUNCTION`. Ours misses functions created outside migrations (dashboard, extensions); theirs misses nothing live but can't run pre-merge. |
| `SECDEF_NO_AUTH_CHECK` | `0028_anon_security_definer_function_executable`, `0029_authenticated_security_definer_function_executable` | **Partial overlap.** Advisor splits the finding by which role can execute; ours merges into one high finding. Theirs reads live EXECUTE ACLs; ours approximates statically: `PUBLIC` execute (the Postgres default `anon`/`authenticated` inherit) minus tracked `REVOKE ... FROM PUBLIC`, minus trigger functions, minus bodies containing an auth check (`auth.uid()`, `jwt()`, `request.jwt`, `current_user`, `RAISE EXCEPTION`). Divergence: a function revoked from `anon` but not `PUBLIC` still inherits via `authenticated`→`PUBLIC` — ours handles this correctly; per-role `GRANT`/`REVOKE` on non-PUBLIC roles is not tracked. `0031`/`0032` (dynamic-SQL definer functions) are a related advisor pair we do not split out. |
| `RLS_ENABLED_NO_POLICY` | `0008_rls_enabled_no_policy` | **Direct equivalent.** Both fire on RLS-on + zero policies at info level. Ours matches policies to tables by bare name over the replayed state (equivalent, since only exposed-schema objects are tracked); theirs joins `pg_policy` live. Expect noise on deliberate-lockdown patterns (RLS-on + `REVOKE ALL`) — that is why it is info. |
| `EXTENSION_IN_PUBLIC` | `0014_extension_in_public` | **Direct equivalent, one approximation.** Theirs reads `pg_extension`→namespace live. Ours resolves the schema at `CREATE EXTENSION` — explicit `SCHEMA` option, else `public` (the session default on a standard Supabase project; a project-wide `SET search_path` could differ — rare). `ALTER EXTENSION ... SET SCHEMA` and `DROP EXTENSION` are replayed. |
| `KEY_SERVICE_ROLE_CLIENT` | — | **Out of scope for Advisor** (it lints the database, not client code). Equivalent checks exist in rlsgate/thunkle. Ours scans source files for `service_role` key usage patterns. |
| `SECRET_COMMITTED` | — | **Out of scope for Advisor.** Generic committed-secret detection (env files, source) — closer to gitleaks/trufflehog territory, Supabase-specific patterns included. |

## Advisor lints supa-scan does not (yet) cover

Feasibility from static migration replay, in rough priority order:

| splinter lint | What it needs | Static feasibility |
|---|---|---|
| `0007_policy_exists_rls_disabled` | Policies exist but RLS off | **Covered in practice** — `RLS_DISABLED` already flags the table; a distinct message could help but adds little. |
| `0016_materialized_view_in_api` | Mat views in exposed schemas | **Medium** — need `CREATE MATERIALIZED VIEW` tracking (we track regular views only). |
| `0025_public_bucket_allows_listing` | Public storage bucket + permissive `storage.objects` policy | **Medium** — already on the steal-list from rlsgate analysis; needs storage-schema awareness. |
| `0002_auth_users_exposed` | View/matview over `auth.users` in API schema | **Medium** — view-dependency tracking; we have view definitions but not column-level lineage. |
| `0017_foreign_table_in_api` | Foreign tables in exposed schemas | **Medium** — `CREATE FOREIGN TABLE` / `IMPORT FOREIGN SCHEMA` parsing. |
| `0021_fkey_to_auth_unique` | FK referencing `auth.users` unique cols | **Harder** — needs FK graph + auth schema knowledge. |
| `0019_insecure_queue_exposed_in_api` | pgmq queues exposed | **Harder** — extension + queue catalog semantics. |
| `0023_sensitive_columns_exposed` | Column exposure annotations | **Partial** — needs Supabase column metadata conventions. |
| `0026`/`0027` pg_graphql exposure | GraphQL schema exposure | **Partial** — pg_graphql-specific. |
| `0018_unsupported_reg_types`, `0030_autovacuum_disabled`, `0001`–`0009`, `0020`, `0022` | Indexes, bloat, versions, reg types | **Out of scope or poor fit** — performance lints or live-catalog-only data (extension versions, bloat, index usage). |

## Honest limitations (both directions)

- **We cannot see the live DB.** Anything created outside committed migrations —
  dashboard table editor, `psql`, `supabase db push` of uncommitted SQL,
  extension-created objects — is invisible. Advisor sees it; we don't.
- **Advisor cannot see pre-merge or client-side.** Secrets in `.env`/source,
  policy changes in an unmerged PR, and CI gating are outside its model.
- **Our "always true" is provable; theirs is syntactic.** Conversely their
  catalog regexes catch policy shapes our AST normalization might rewrite
  differently — disagreements should be triaged, not assumed bugs.
