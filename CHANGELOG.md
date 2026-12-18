# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## Versioning policy

- **`fix`** — bug fixes, false-positive reductions, doc corrections. Never adds
  findings.
- **`feat`** — new rules, new output fields, new CLI flags. **New rules can add
  findings to existing projects and turn a previously green CI run red.** They
  ship as `minor` releases and are always listed under "New rules" below so
  upgrading is a deliberate act, not a surprise.
- **`breaking`** — removed rules, changed finding shape, changed exit-code
  semantics, dropped Node versions. `major` only (currently pre-1.0, so breaking
  changes may also ship as `0.x` minors with a clear note).

Pin accordingly: the GitHub Action is consumed by full commit SHA (Dependabot
bumps it); the CLI, once published to npm, is consumed by exact version.

## [Unreleased]

### Added

- **`POLICY_USER_METADATA`** (high) — flags policies whose `USING`/`WITH CHECK`
  reads `user_metadata`, `raw_user_meta_data`, or `raw_user_metadata`, claims the
  signed-in user can rewrite via `supabase.auth.updateUser()`. `app_metadata`
  (server-writable only) is not flagged. *New rule — may add findings.*
- **`SECDEF_NO_AUTH_CHECK`** (high) — flags `SECURITY DEFINER` functions that are
  executable via `/rpc` (Postgres grants `EXECUTE` to `PUBLIC` by default, which
  `anon`/`authenticated` inherit) and never verify the caller. Trigger functions
  are excluded; `REVOKE EXECUTE ... FROM PUBLIC` closes the finding, including
  across `CREATE OR REPLACE` (Postgres preserves the ACL). *New rule — may add
  findings.*
- SARIF results now carry `partialFingerprints` (`supa-scan/v1`), so GitHub code
  scanning deduplicates alerts across line shifts instead of re-opening them.
- `package.json` publish metadata (`engines`, `bin`, `files`, `repository`,
  keywords); the package is publishable — `next`/`react` moved to devDependencies
  so the npm tarball ships only the CLI engine (`libpg-query` is the sole runtime
  dependency).
- Release pipeline: `.github/workflows/release.yml` publishes to npm with
  provenance (or npm Trusted Publishing) and creates a GitHub Release on semver
  tags; CI now runs a Node 20/22 matrix, coverage, actionlint, and a composite
  Action self-test against `fixtures/insecure`.

### Fixed

- Schema state is now built **only** from schema-defining SQL: files under
  `supabase/migrations/**` or a top-level `migrations/` directory. Previously
  every `.sql` file was replayed, so `supabase/seed.sql`, dumps, and ad-hoc
  scripts could pollute schema state or fail the whole scan with `PARSE_FAILED`.
  Non-migration SQL is still collected as scannable input (skips still mark the
  scan incomplete) but is never parsed.
