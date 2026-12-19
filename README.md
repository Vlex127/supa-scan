# supa-scan

A **pre-deploy, CI-friendly static security scanner for Supabase projects**. It
parses a project's SQL migrations with the real PostgreSQL parser (libpg-query,
compiled to WebAssembly), replays those migrations **in order** to build the
final schema state, then runs a fixed allowlist of security rules over that state
and emits **structured findings**.

The point is **timing and surface**. Supabase already ships a database
**Security Advisor** that flags several of these issues on a *live* database.
supa-scan instead runs **before deploy, in CI, against source and migrations** —
and catches things a live-DB linter cannot see, such as a `service_role` key baked
into a client bundle or a Supabase secret committed to the repo.

## Status

Shipped and verified end to end: the scanner **engine** and **CLI** (an ordered
schema-state builder from a real AST, eleven rules — nine SQL, two source/env),
JSON and SARIF output, deterministic and hostile-input-safe file collection, CI
exit codes, a **reusable composite GitHub Action** (`action.yml`), and the repo's
own CI (lint · typecheck · test · a scan gate on the clean `fixtures/secure`).

It is demonstrated against a real project too: the intentionally-insecure
[`Vlex127/supa-scan-demo`](https://github.com/Vlex127/supa-scan-demo) is scanned
by this Action on every push, and its **Security → Code scanning** tab shows the
alerts (a `critical` service-role key in a client bundle, through to the
SQL-policy findings). A **client-side-only web UI** — the same engine in the browser,
with nothing uploaded — is live at
[`vlex127.github.io/supa-scan`](https://scan.vincentiwuno.me/); see
[Web UI](#web-ui).

## What it checks (v1)

| Rule | Severity | Detects |
| --- | --- | --- |
| `RLS_DISABLED` | high | A `public` (or unqualified) table with no `ENABLE ROW LEVEL SECURITY`. |
| `POLICY_PERMISSIVE` | high / medium | A **write** policy whose `USING`/`WITH CHECK` is the constant `true`. High when granted to `anon`/`PUBLIC`, medium when authenticated-only. A `true` predicate on a *read-only* policy is treated as legitimate public reference data and is **not** flagged. |
| `POLICY_ANON_WRITE` | high | A write policy (`INSERT`/`UPDATE`/`DELETE`/`ALL`) reachable by `anon` or `PUBLIC`. |
| `POLICY_USER_METADATA` | high | A policy whose `USING`/`WITH CHECK` reads `user_metadata`, `raw_user_meta_data`, or `raw_user_metadata` — claims the signed-in user can rewrite via `supabase.auth.updateUser()`. `app_metadata` (server-writable only) is not flagged. |
| `VIEW_NO_SECURITY_INVOKER` | medium | A view created without `security_invoker` (runs as its owner, bypassing the base table's RLS). |
| `SECDEF_NO_SEARCH_PATH` | high | A `SECURITY DEFINER` function without a fixed `search_path` (hijackable via a shadowing object). |
| `SECDEF_NO_AUTH_CHECK` | high | A `SECURITY DEFINER` function in an exposed schema that is executable via `/rpc` (the Postgres default grants `EXECUTE` to `PUBLIC`, which `anon`/`authenticated` inherit) and never verifies the caller — no `auth.uid()`/`jwt()`/`role()`, `request.jwt`, `current_user`/`session_user`, or explicit guard. Trigger functions can't be called via RPC and are excluded; `REVOKE EXECUTE ... FROM PUBLIC` closes the finding. |
| `RLS_ENABLED_NO_POLICY` | info | RLS is enabled but the table has zero policies — unreachable via the API (advisor `0008`). Usually a forgotten `CREATE POLICY`; also fires on deliberate lockdown patterns, so it is informational. |
| `EXTENSION_IN_PUBLIC` | medium | An extension resolved to the `public` schema — explicitly or by default — exposing its objects through the API surface (advisor `0014`). `ALTER EXTENSION ... SET SCHEMA` and `DROP EXTENSION` are tracked through replay. |
| `KEY_SERVICE_ROLE_CLIENT` | **critical** / high | A `service_role` credential in client-reachable code: a `NEXT_PUBLIC_*` name mentioning `SERVICE_ROLE`/`SECRET` (high), a service-role reference inside a `"use client"` module (high), or a JWT literal whose **decoded payload** asserts `role: service_role` (critical). |
| `SECRET_COMMITTED` | high | Supabase-specific committed secrets: an `sb_secret_*`/`sbp_*` key, a PEM private-key block, or a service-role JWT in a `.env` file **or `.env` template**; plus a key-like assignment in a **real** `.env` (templates skip that generic check so placeholders stay quiet). Public-by-design values are exempt: `role: anon` JWTs and `sb_publishable_*` keys. Evidence is **masked** — never the secret. |

The `critical` tier is reserved for a confirmed `service_role` credential in client
code (a full RLS bypass). Severity order is `critical > high > medium > low > info`.

The nine SQL rules run on the parsed, ordered schema state. The two source rules
run on raw **text** (`.ts`/`.tsx`/`.js`/`.jsx`/`.mjs`/`.cjs`/`.json` and `.env*`)
and scope themselves; they decode JWT payloads with the standard `atob` +
`TextDecoder` globals (present in Node 20+ and the browser) and **never** verify
signatures (a leaked key is dangerous whatever its signature). Long lines are
scanned in **overlapping chunks** rather than skipped, so a credential can't hide
past an arbitrary cut. The `anon` key is the public, logged-out role and is never
flagged — `sb_publishable_*` and a `role: anon` payload are expected.

Rules are a fixed allowlist of pure functions. There is no `eval`, no dynamic
dispatch of scanned content, and no network access at scan time.

## Usage

Build the CLI once, then run it against a project directory:

```bash
pnpm build:cli
node dist/cli/bin.js [scan] [options] [root]

node dist/cli/bin.js                      # scan the current dir, JSON to stdout
node dist/cli/bin.js --format sarif .     # SARIF 2.1.0 for GitHub code scanning
node dist/cli/bin.js --format text .      # human-readable table
node dist/cli/bin.js --fail-on high .     # exit 1 only on high-or-worse findings
node dist/cli/bin.js --output report.sarif --format sarif .
node dist/cli/bin.js --help               # full help
```

### Config file, baselines, and inline ignores

A `.supa-scan.json` at the scan root tunes the run (CLI flags always win):

```json
{
  "failOn": "high",
  "disabledRules": ["POLICY_PERMISSIVE"],
  "exclude": ["fixtures/", "legacy/migrations/"],
  "baseline": ".supa-scan-baseline.json"
}
```

- `exclude` entries are root-relative path prefixes — excluded input is never
  read and never counts as a skip.
- `disabledRules` accepts any rule id **except `PARSE_FAILED`** (the
  fail-closed signal can't be switched off).
- **Baselines** accept known findings so CI gates on *new* issues only.
  `--update-baseline <file>` merges the current findings' fingerprints
  (line-independent, the same identity SARIF `partialFingerprints` uses) into a
  JSON baseline; `--baseline <file>` or the config `baseline` field suppresses
  matches. Suppressed findings are still reported — under `suppressed` in JSON,
  with SARIF `suppressions` (`external` for baseline, `inSource` for inline) —
  but never affect the exit code.
- **Inline ignores** live in the scanned files themselves, on the finding's
  line or the line above it:

  ```sql
  -- supa-scan: ignore POLICY_PERMISSIVE
  ```

  `//`, `#`, and `/* ... */` comment styles work too, rule lists are
  comma-separated, and `all` suppresses every rule on that line.

Exit codes: **0** clean (no finding at or above `--fail-on`), **1** one or more
findings at or above the gate, **2** usage error, tool error, **or an incomplete
scan**. Incomplete outranks findings: if a scannable file was skipped (oversized,
over count, a symlink we don't follow, or unreadable) or a file failed to parse,
the scan is `complete: false`, surfaces in SARIF via
`invocations[].toolExecutionNotifications` with `executionSuccessful: false`, and
exits 2 rather than reporting a false-clean pass.

## GitHub Action

A reusable **composite Action** ships at the repo root (`action.yml`) so supa-scan
runs in CI without you wiring the build yourself. It installs from the committed
lockfile with `--frozen-lockfile --ignore-scripts`, builds the CLI, scans your
project, uploads a **SARIF** report to GitHub **code scanning**, and fails the run
on findings at or above your threshold.

```yaml
jobs:
  supa-scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write # required to upload SARIF to code scanning
      actions: read # required by the codeql-action SARIF uploader
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: Vlex127/supa-scan@49cf6e98ed33b87c15bb6ef85942b099caef6e85
        with:
          path: . # project root to scan, relative to the workspace (default: repo root)
          fail-on: high # critical | high | medium | low | info (default: high)
          sarif: supa-scan-results.sarif # SARIF filename written to the workspace
```

The Action is **self-contained**: it builds the scanner from its own checkout
(`github.action_path`), so it reads no secrets and reaches no network at scan
time beyond installing its pinned dependencies. SARIF is uploaded with
`if: always()`, so results are recorded even when the scan exits non-zero, and the
run fails *after* the upload — a clean gate never hides the report.

Pin the Action by **full commit SHA**, not a mutable tag, and confirm it resolves
to the commit you expect (`gh api repos/Vlex127/supa-scan/git/refs/<ref>`). The
SHA above is the current `action.yml`; Dependabot opens bump PRs for it.

See it working end to end on the intentionally-insecure
[`Vlex127/supa-scan-demo`](https://github.com/Vlex127/supa-scan-demo): that repo's
Security → Code scanning tab is populated by this exact Action.

## Web UI

A **client-side-only** web interface runs the same engine **entirely in your
browser**: <https://scan.vincentiwuno.me/>.

It reads your SQL/source files locally (paste, pick, or drag a folder), then parses
and scans them with the **same WebAssembly PostgreSQL parser and the same rule code**
the CLI uses — no server, no API route, no upload, no stored scans — and renders
findings you can filter and export as **JSON, SARIF, or Markdown**. The `/rules`
pages are the per-rule reference, generated from the same descriptors that back the
SARIF output, so the prose and the engine cannot drift.

**"Your code never leaves your browser" — check it, don't trust it.** The app makes no
network calls at scan time beyond loading its own assets from the same origin:

- DevTools → **Network**, cleared, then scan: after the page load the only entry is
  this site's own `libpg-query.wasm`. No request goes to any other host; there are no
  analytics, telemetry, or external fonts.
- A strict **Content-Security-Policy** sets `connect-src 'self'`, so any cross-origin
  `fetch`/`XHR` is a browser-enforced failure. The claim is guaranteed by the platform,
  not just asserted in prose.
- It runs **offline after first load**: load the page, disconnect, and a scan still
  completes.
- Scanned text is rendered as **plain text**, never injected as HTML, and the
  `service_role`/secret rules **mask** evidence (a length and the matched claim, never
  the bytes), so an on-screen finding does not echo a credential.

**Limits.** It is a static analyzer over the files you hand it — it never connects to a
Supabase project, so dashboard and out-of-band changes are invisible (full scope notes
in [Scope, secrets, and what "committed" means](#scope-secrets-and-what-committed-means)
and [Limitations](#limitations)). The browser scan shares the CLI's caps (per-file size
and total file count); a dropped scannable file marks the report **incomplete** rather
than passing a clean result silently. Everything lives in the tab — refresh and it is
gone.

The static export is built and published by a SHA-pinned GitHub Actions workflow
([`.github/workflows/deploy-pages.yml`](.github/workflows/deploy-pages.yml)).

## MCP server

`supa-scan-mcp` exposes the scanner to MCP clients (coding agents, IDEs) over
stdio, so an agent can scan mid-session instead of waiting for CI. It is the
same engine and the same rules — a `path` scan drives the real CLI pipeline, so
`.supa-scan.json`, baselines, and inline ignores apply identically.

```jsonc
// e.g. .mcp.json / claude_desktop_config.json / your client's MCP config
{
  "mcpServers": {
    "supa-scan": {
      "command": "node",
      "args": ["/path/to/supa-scan/dist/mcp/server.js"]
    }
  }
}
```

One tool, `supa_scan`, with two mutually exclusive inputs:

- **`path`** — scan a project directory. Full rule set; honors repo config.
- **`sql`** — scan a raw SQL snippet. The snippet is treated as a migration, so
  schema rules (RLS, policies, SECURITY DEFINER, views) apply to it directly.

Optional `failOn` (`critical`…`info`) sets the severity floor for the verdict.
Every call returns `structuredContent` with a `verdict`
(`clean | findings | incomplete` — `incomplete` means the input could not be
fully analyzed and must never be read as clean) plus the full JSON report, the
same shape `supa-scan --format json` emits.

## Scope, secrets, and what "committed" means

The scanner reports on **the files it is given**. It reads only the working
directory you point it at — it runs no git, opens no database, and reaches no
network. In CI, where a checkout contains only tracked files, "the files it is
given" equals "the committed files." To restrict a local run to tracked files,
pass them explicitly (e.g. via `git ls-files -z`) rather than scanning a dirty
tree that still holds an ignored `.env`.

`SECRET_COMMITTED` targets **Supabase-specific credential formats** (service-role
JWTs, `sb_secret_*`/`sbp_*` keys, `.env` assignments) because a Supabase scanner
should catch the keys that bypass its RLS. It is **not** a general secret scanner —
for the broad case (AWS keys, GitHub tokens, arbitrary passwords) run **gitleaks**
or rely on GitHub's push protection alongside supa-scan.

## Supply chain

- **Exact pins.** Direct dependencies are pinned to exact versions (no ranges).
- **Committed lockfile.** `pnpm-lock.yaml` is checked in; CI installs with
  `pnpm install --frozen-lockfile`.
- **No dependency build scripts.** `pnpm-workspace.yaml` sets `allowBuilds` to
  `false` for the only packages that would run install-time scripts (`sharp`,
  `unrs-resolver`), and installs are run with `--ignore-scripts`.
- **Vetted additions.** New packages are checked (publisher, release history,
  install scripts, download count) before they are added. `libpg-query` was
  chosen because it is Postgres' own parser compiled to WASM with no install-time
  build step.
- **Audit status.** `pnpm audit --prod` is **clean** — the shipped/runtime
  dependency graph has no known vulnerabilities. The one advisory in the full
  tree is `braces <=3.0.3` (a stack-exhaustion DoS) reached only through
  `eslint-config-next → … → micromatch → braces`, a **dev-only linting**
  dependency that is not on the scanner's runtime or scan path. There is **no
  patched release** of `braces` (3.0.3 is the latest), so no override is
  possible; it is tracked here and re-audited on each dependency bump.
- **Release age gate (off, revisit 2026-10-29).** `minimumReleaseAge` was evaluated
  as a first-moment supply-chain guard and **tested against a clean checkout**:
  with `minimumReleaseAge: 20160` (14 days) and `minimumReleaseAgeExclude` for
  `next`, `@next/*`, and `electron-to-chromium`, `pnpm install` still fails with
  `ERR_PNPM_MINIMUM_RELEASE_AGE_VIOLATION` on **42 lockfile entries** — not the
  excluded ones but the transitive build toolchain Next pulls in: `@babel/*`,
  `@rolldown/*` (1.2.14, published 2026-10-14), `@oxc-project/*`, and
  `@typescript-eslint/*` (8.71.2). Exempting those is the bulk of the dev tree,
  which defeats the gate, so the policy is **left off** rather than ship a config
  that breaks `pnpm install` from a clean checkout. **Reminder:** re-enable it on or
  after **2026-10-29**, once these pins age past the 14-day window; until then the
  exact-pins + committed-lockfile + `--ignore-scripts` posture above is the guard.

## Limitations

- **Static analysis only.** supa-scan reads source; it never connects to or
  inspects a database, executes code, or runs queries. It flags risky *patterns*,
  not confirmed runtime exploits.
- **What counts as schema state.** Findings are derived only from schema-defining
  SQL: files under `supabase/migrations/**` (any depth), or a top-level
  `migrations/` directory when the scan root is the Supabase project itself.
  Everything else — `supabase/seed.sql`, dumps, ad-hoc scripts — is collected but
  **never parsed**, so seed data can't pollute the schema and a broken
  `notes.sql` can't fail the scan. It is still collected as a scannable file,
  so an oversized or unreadable one still marks the scan incomplete.
- **Dashboard and out-of-band changes are invisible.** Any change made in the
  Supabase dashboard, applied directly to a live database, or kept outside the
  migration paths above is not seen by a static scan. A clean result means "the
  scanned files look correct," not "the deployed database is safe."
- **Unparseable files are never silently skipped.** A file the parser cannot read
  (e.g. a newer grammar than libpg-query supports) is reported as a `PARSE_FAILED`
  entry — its file, the line at the parser's cursor, and a **fixed category**
  (`syntax_error`, `unterminated_string`, …) — and the scan is marked **incomplete**;
  the scanner will not certify input it could not analyze. The parser's own message
  is never carried: Postgres interpolates the offending token (an unterminated string
  echoes its contents), so a raw message could surface attacker text or a credential
  sitting in broken SQL.
- **Not a replacement for RLS itself or the Security Advisor.** Enabling RLS on a
  table with no policies denies access by default (safe but possibly broken);
  correct policies still need authoring. Use supa-scan in CI **alongside** the
  live Security Advisor.
- **Only scannable files are read.** The collector reads `.sql`, source
  (`.ts`/`.tsx`/`.js`/`.jsx`/`.mjs`/`.cjs`), `.json` config, and `.env*` **including
  `.env.example`-style templates** (a template can still hold a real credential), and
  it **excludes vendored and generated files** — `node_modules`/`vendor` dirs,
  lockfiles, `*.min.js`, and source maps — which never count toward a scan. It sizes
  each read file (default 1 MiB) and caps the file count (default 5000); a skipped
  **scannable** file marks the scan incomplete rather than passing silently.
- **Secrets are masked, never echoed.** The source rules report the claim
  (`role: service_role`, the matched format, the variable name) and a **length**;
  the credential value is never placed in evidence, JSON, or SARIF. Control and
  bidirectional/zero-width characters in scanned text are neutralized on output so
  attacker-controlled strings cannot spoof a terminal or reorder displayed code.
- **Long lines are chunk-scanned, not skipped.** A source line longer than the chunk
  window (8192 chars) is scanned in overlapping windows (4096-char overlap), so no
  line is silently skipped and any credential no longer than the overlap is always
  covered whole in some window. Real Supabase secrets and JWTs are far shorter than
  that; only a >8 KB token could in principle straddle a window — not a credible
  credential.

## Development

Requires Node.js 20+.

```bash
pnpm install --frozen-lockfile   # install from the committed lockfile
pnpm test                        # run the engine + CLI test suite
pnpm typecheck                   # tsc --noEmit
pnpm lint                        # eslint
pnpm build:cli                   # compile the CLI to dist/ (CommonJS)
node dist/cli/bin.js fixtures/insecure   # scan a sample project (exit 1)
pnpm build                       # next build
node scripts/corpus.mjs          # golden-corpus check (needs network + build:cli)
```

### Golden corpus

`corpus/manifest.json` pins seven real OSS Supabase projects by commit SHA.
`node scripts/corpus.mjs` downloads each tarball, scans it with the built CLI,
and diffs normalized findings (`ruleId`/`severity`/`file`/`object`) plus the
`complete` flag against `corpus/expected/<name>.json`. It is a manual check —
network-dependent, so CI runs the in-repo fixtures instead — but it is the
false-negative tripwire: a rule regression or engine change that alters real-
world output shows up as a diff. `--update` regenerates snapshots after
intentional changes.

### vs splinter / Security Advisor

[docs/PARITY.md](docs/PARITY.md) maps every rule to its splinter lint /
Security Advisor equivalent (or explains why none exists), lists the advisor
lints we don't cover yet with static-feasibility notes, and documents where
the two tools genuinely diverge — they are complements: Advisor sees the live
DB, supa-scan sees the repo and the PR.

## License

Released under the [MIT License](LICENSE). See [SECURITY.md](SECURITY.md) for the
authorized-use policy and how to report a vulnerability.

## About this build

This project was built with **AI-assisted development**: an AI pair-programmed
the modules, tests, and docs alongside me, and where AI assistance was used the
commit carries a `Co-Authored-By` trailer. The design decisions, security
posture, and trust boundaries are mine to explain and defend — the value here is
the architecture and the verification, not the keystrokes.
