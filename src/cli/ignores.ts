import type { Finding, RuleId } from "../lib/scanner/types";
import { RULE_IDS } from "../lib/scanner/types";

// Inline ignore directives: a comment that suppresses findings on its own line
// or the following one, e.g.
//   -- supa-scan: ignore POLICY_PERMISSIVE        (SQL line comment)
//   // supa-scan: ignore KEY_SERVICE_ROLE_CLIENT  (JS/TS line comment)
//   # supa-scan: ignore SECRET_COMMITTED          (env / shell / yaml)
//   /* supa-scan: ignore RLS_DISABLED */          (single-line block comment)
//
// The directive text is matched on the RAW file content — the parser strips
// comments before rules run, so this is the only place they survive. A finding
// is suppressed when a directive sits on the finding's own line (trailing
// comment) or the line directly above it (eslint-disable-next-line style).
//
// This is deliberately a line-local mechanism: it cannot suppress a finding in
// a file the user did not write the directive into, and `all` plus explicit IDs
// are the only accepted targets. Unknown rule names in a directive are ignored
// rather than erroring — a comment must never be able to fail a scan.

const RULE_SET = new Set<string>(RULE_IDS);
const DIRECTIVE_RE = /(?:--|\/\/|#|\/\*)\s*supa-scan:\s*ignore\s+([^\n*]+)/;

interface IgnoreMap {
  // file path -> line number -> set of suppressed rule ids ("*" = all rules)
  byFile: Map<string, Map<number, Set<string>>>;
}

function parseTargets(raw: string): Set<string> {
  const targets = new Set<string>();
  for (const token of raw.split(/[\s,]+/)) {
    const t = token.trim();
    if (t === "") continue;
    if (t === "all" || t === "*") {
      targets.add("*");
      continue;
    }
    if (RULE_SET.has(t)) targets.add(t);
    // Unknown names are dropped silently — see the header comment.
  }
  return targets;
}

// Scan collected file contents once and index every directive by (file, line).
// Line numbers are 1-based to match Finding.line.
export function collectInlineIgnores(files: { path: string; content: string }[]): IgnoreMap {
  const byFile = new Map<string, Map<number, Set<string>>>();
  for (const file of files) {
    const lines = file.content.split("\n");
    let fileMap: Map<number, Set<string>> | undefined;
    for (let i = 0; i < lines.length; i++) {
      const m = DIRECTIVE_RE.exec(lines[i]);
      if (!m) continue;
      const targets = parseTargets(m[1]);
      if (targets.size === 0) continue;
      if (!fileMap) {
        fileMap = new Map();
        byFile.set(file.path, fileMap);
      }
      // A directive covers its own line (trailing comment) and the next line.
      for (const line of [i + 1, i + 2]) {
        let set = fileMap.get(line);
        if (!set) {
          set = new Set();
          fileMap.set(line, set);
        }
        for (const t of targets) set.add(t);
      }
    }
  }
  return { byFile };
}

export function isInlineIgnored(ignores: IgnoreMap, finding: Finding): boolean {
  const lineMap = ignores.byFile.get(finding.file);
  if (!lineMap) return false;
  const targets = lineMap.get(finding.line);
  if (!targets) return false;
  return targets.has("*") || targets.has(finding.ruleId);
}

// Re-exported so callers can name the diagnostic id without importing types.ts.
export type { RuleId };
