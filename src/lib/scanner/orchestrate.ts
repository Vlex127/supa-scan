import type { Finding, ParseQuery, ScanResult, ScannedFile, SchemaRule, TextRule } from "./types";
import { buildSchema } from "./schema";
import { rlsDisabled } from "./rules/rls-disabled";
import { policyPermissive } from "./rules/policy-permissive";
import { policyAnonWrite } from "./rules/policy-anon-write";
import { policyUserMetadata } from "./rules/policy-user-metadata";
import { viewNoInvoker } from "./rules/view-no-invoker";
import { secdefNoSearchPath } from "./rules/secdef-no-search-path";
import { secdefNoAuthCheck } from "./rules/secdef-no-auth-check";
import { rlsEnabledNoPolicy } from "./rules/rls-enabled-no-policy";
import { extensionInPublic } from "./rules/extension-in-public";
import { keyServiceRoleClient } from "./rules/key-service-role-client";
import { secretCommitted } from "./rules/secret-committed";

// The registered SQL rule set. Adding a check means adding a pure function here;
// there is no dynamic loading, no eval, and no string-keyed dispatch of scanned
// content. Schema rules run on the parsed state; text rules run on raw file text.
const SCHEMA_RULES: SchemaRule[] = [
  rlsDisabled,
  policyPermissive,
  policyAnonWrite,
  policyUserMetadata,
  viewNoInvoker,
  secdefNoSearchPath,
  secdefNoAuthCheck,
  rlsEnabledNoPolicy,
  extensionInPublic,
];

// Source/env rules. Each scopes itself (see scope.ts) so it only inspects the file
// types it understands; SQL files pass through untouched.
const TEXT_RULES: TextRule[] = [keyServiceRoleClient, secretCommitted];

const SEVERITY_ORDER: Record<Finding["severity"], number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

function byFileThenLine<T extends { file: string; line: number }>(a: T, b: T): number {
  return a.file.localeCompare(b.file) || a.line - b.line;
}

// The parser-independent scan core. It takes the files and the parser to run them
// through, and returns findings. The CLI (./index.ts) supplies Node's libpg-query;
// the browser Worker supplies its WASM adapter. Keeping the rule wiring here — and
// the parser import outside — means the whole engine bundles for the browser
// without dragging in any Node-only module. The result separates real findings from
// files that could not be parsed, and is only `complete` when nothing was skipped.
export async function scanWith(
  files: ScannedFile[],
  parseQuery: ParseQuery,
): Promise<ScanResult> {
  const { state, parseFailures } = await buildSchema(files, parseQuery);
  const findings = [
    ...SCHEMA_RULES.flatMap((rule) => rule(state)),
    ...TEXT_RULES.flatMap((rule) => rule(files)),
  ].sort(
    (a, b) =>
      SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] || byFileThenLine(a, b),
  );
  return {
    complete: parseFailures.length === 0,
    findings,
    parseFailures: parseFailures.sort(byFileThenLine),
  };
}
