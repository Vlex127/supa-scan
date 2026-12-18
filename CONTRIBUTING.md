# Contributing

## Development

Requires Node.js 20+ and pnpm 11 (via Corepack).

```bash
pnpm install --frozen-lockfile --ignore-scripts
pnpm lint && pnpm typecheck && pnpm test
pnpm test:coverage   # engine/CLI/web coverage report (coverage/)
pnpm build:cli       # compile the CLI to dist/ (CommonJS)
node dist/cli/bin.js fixtures/insecure   # manual scan (exit 1 expected)
```

## Adding a rule

Rules are pure functions in `src/lib/scanner/rules/`, registered in
`orchestrate.ts` — no dynamic dispatch. A complete rule addition touches:

1. `types.ts` — add the ID to `RULE_IDS` and any new state fields.
2. `schema.ts` — only if the rule needs new schema-state signals.
3. `rules/<name>.ts` — the rule itself.
4. `rule-metadata.ts` — descriptor **with** `remediation` + `examples` (these
   drive the web `/rules` reference and SARIF metadata).
5. Tests in `src/lib/scanner/__tests__/engine.test.ts` and, where relevant, the
   `fixtures/` projects.
6. README rule table + CHANGELOG entry.

**New rules ship as `minor` releases and can turn existing users' CI red** —
that's deliberate (a missed finding is worse), but it is why the CHANGELOG
lists every new rule under "New rules". See the versioning policy there.

## Releasing

1. Ensure `main` is green and `CHANGELOG.md` has an `[x.y.z]` entry.
2. Bump `version` in `package.json` (semver; new rules = minor).
3. `git tag v<x.y.z> && git push origin v<x.y.z>`.
4. `.github/workflows/release.yml` verifies, publishes to npm with provenance
   (needs `NPM_TOKEN` or npm Trusted Publishing configured), creates the GitHub
   Release, and moves the major tag (`v1` for `v1.x.y`).

The GitHub Action is consumed by full commit SHA; the moving `v1` tag is a
convenience for casual users — Dependabot bumps both.
