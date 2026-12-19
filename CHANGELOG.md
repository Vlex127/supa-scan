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

Pin accordingly: the GitHub Action is consumed by full commit SHA or the moving
`v1` tag (Dependabot bumps both); there is no npm package.

## [Unreleased]

## [0.3.0] - 2026-12-19

### Added

- **Web UI redesign**: shadcn-style neutral theme (zinc CSS-variable tokens,
  light/dark), Geist fonts, card/badge/button primitives, hero section with
  CTAs, sticky header. Presentation only — scan logic, worker, CSP, and report
  handling unchanged.

### Fixed

- Upgraded Next.js 16.4.2 → 16.5.3 for a published security advisory flagged by
  the build-time version check. Same-major; no codemods.

## [0.2.0] - 2026-12-19

### Added

- **`.supa-scan.json` config file** at the scan root: `failOn`,
  `disabledRules` (any rule except `PARSE_FAILED`), `exclude` (root-relative
  path prefixes, pruned before reading — never counted as skips), and
  `baseline`. CLI flags override config values; malformed config exits 2.
- **Baselines**: `--update-baseline <file>` merges current findings'
  fingerprints (the same line-independent identity as SARIF
  `partialFingerprints`) into a JSON file; `--baseline <file>` or the config
  `baseline` field suppresses matches. Suppressed findings stay visible —
  `suppressed[]` in JSON, SARIF `suppressions` (`external`/`inSource`) — but
  never gate the exit code.
- **Inline ignores**: `-- supa-scan: ignore RULE_ID` (also `//`, `#`,
  `/* */`) suppresses findings on the directive's line or the next; comma
  lists and `all` supported.
- **`--format text`** human-readable report and **`--output <path>`** to write
  any format to a file.
- **MCP server** (`supa-scan-mcp`, stdio): exposes a `supa_scan` tool so coding
  agents and IDEs can scan a project (`path`) or raw SQL (`sql`) mid-session.
  `path` scans reuse the exact CLI pipeline (config, baselines, inline ignores);
  `sql` snippets are scanned as a synthetic migration so schema rules apply.
  Returns a `clean | findings | incomplete` verdict plus the full JSON report
  as `structuredContent`.
- **Golden corpus** (`corpus/` + `scripts/corpus.mjs`): seven real OSS Supabase
  projects pinned by SHA with expected-findings snapshots, completeness flags,
  and parse-failure counts. Manual network check, not CI.
- **Parity matrix** (`docs/PARITY.md`): every rule mapped to its splinter lint /
  Security Advisor equivalent, uncovered advisor lints with feasibility notes,
  and documented divergences.
- **`RLS_ENABLED_NO_POLICY`** (info) — flags tables with RLS enabled but zero
  policies (advisor `0008_rls_enabled_no_policy`): unreachable via the API,
  usually a forgotten `CREATE POLICY`. Fires on deliberate lockdown patterns
  too — informational by design. *New rule — may add findings.*
- **`EXTENSION_IN_PUBLIC`** (medium) — flags extensions resolved to the `public`
  schema (advisor `0014_extension_in_public`), explicitly or by session
  default. `ALTER EXTENSION ... SET SCHEMA` and `DROP EXTENSION` are tracked
  through migration replay. *New rule — may add findings.*

### Fixed

- Pasted-SQL scans (web UI and the MCP `sql` tool) previously used a synthetic
  `input.sql` path that the schema builder never parses — every pasted scan
  reported a vacuous clean result. Pasted SQL is now named like a migration
  (`supabase/migrations/0000_pasted.sql`) so it is parsed and schema rules run.
- Empty (or whitespace-only) migration files are now treated as no-ops instead
  of `PARSE_FAILED` — real projects commit empty placeholder migrations, and an
  empty file cannot hide findings. Found by the new golden corpus.
- UTF-16 files with a BOM are now decoded and scanned instead of dropped as
  binary — generated Supabase type files are sometimes UTF-16, and dropping
  them marked scans incomplete. UTF-16 without a BOM still drops (indistinguishable
  from a real binary blob). Applies to CLI and web collectors.
- `SECRET_COMMITTED` no longer flags **public-by-design** credentials in `.env`
  files: JWTs whose payload asserts `role: "anon"` (the public logged-out key,
  meant to be committed) and `sb_publishable_*` keys. Found via the golden
  corpus — two real projects had anon keys flagged. `authenticated`-role JWTs
  and all other secret-shaped assignments still fire.

## [0.1.0] - 2026-12-18

First tagged release: scanner engine + CLI, composite GitHub Action, client-side
web UI on GitHub Pages, and the release pipeline.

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
- Client-side **web UI** (GitHub Pages): the same engine and WASM parser run
  entirely in the browser — paste SQL or pick/drag a folder, export JSON/SARIF/
  Markdown. No upload, no server, strict CSP.
- SARIF results carry `partialFingerprints` (`supa-scan/v1`), so GitHub code
  scanning deduplicates alerts across line shifts instead of re-opening them.
- `package.json` publish metadata (`engines`, `bin`, `files`, `repository`,
  keywords); package stays `private` — distribution is the composite Action and
  the GitHub Pages web UI, not npm.
- Release pipeline: `.github/workflows/release.yml` creates a GitHub Release on
  semver tags and moves the major Action tag (`v1`); CI runs lint, typecheck,
  tests with coverage, actionlint, a composite Action self-test against
  `fixtures/insecure`, and a Node 20 smoke test of the built CLI.

### Fixed

- Schema state is built **only** from schema-defining SQL: files under
  `supabase/migrations/**` or a top-level `migrations/` directory. Previously
  every `.sql` file was replayed, so `supabase/seed.sql`, dumps, and ad-hoc
  scripts could pollute schema state or fail the whole scan with `PARSE_FAILED`.
  Non-migration SQL is still collected as scannable input (skips still mark the
  scan incomplete) but is never parsed.
