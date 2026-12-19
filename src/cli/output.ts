import type {
  Finding,
  ParseErrorCategory,
  ParseFailure,
  ScanResult,
  Severity,
} from "../lib/scanner/types";
import type { SkippedFile, SkipReason } from "./collect";
import {
  RULE_METADATA,
  SARIF_LEVEL,
  SECURITY_SEVERITY,
  implementedRuleIds,
  type RuleDescriptor,
} from "../lib/scanner/rule-metadata";
import { sanitizeText } from "./escape";

export const TOOL_NAME = "supa-scan";
export const TOOL_VERSION = "0.1.0";

// The single input both serializers render. `complete` is the CLI's EFFECTIVE
// completeness (no parse failures AND no dropped scannable file); a scan that
// could not finish is never reported as clean. `skipped` is a bounded sample;
// `skippedTotal` / `skipCounts` carry the full tally.
export interface ScanReport {
  complete: boolean;
  result: ScanResult;
  skipped: SkippedFile[];
  skippedTotal: number;
  skipCounts: Record<SkipReason, number>;
  // Findings accepted via baseline or inline ignore. They are reported but
  // never gate the exit code; `result.findings` holds only active findings.
  // Optional so the browser report builder (src/web/exports.ts) stays valid —
  // the web UI has no suppression mechanisms and simply omits the field.
  suppressed?: SuppressedFinding[];
}

export interface SuppressedFinding {
  finding: Finding;
  via: "baseline" | "inline-ignore";
}

const SKIP_REASONS: readonly SkipReason[] = ["size", "count", "binary", "symlink", "unreadable"];
const NOTIFY_CAP = 50; // enumerated parse-failure notifications before a rollup

// Fixed, human-readable phrasing for each parse-failure category. The map's keys are
// the closed ParseErrorCategory set, so a notification never interpolates parser-
// supplied text (which can echo a quoted credential sitting in broken SQL).
const PARSE_CATEGORY_PHRASE: Record<ParseErrorCategory, string> = {
  syntax_error: "syntax error",
  unterminated_string: "unterminated quoted string",
  unterminated_comment: "unterminated block comment",
  unterminated_dollar_quote: "unterminated dollar-quoted string",
  invalid_input: "invalid input syntax",
  parse_error: "could not be parsed",
};

interface Summary {
  total: number;
  bySeverity: Record<Severity, number>;
  byRule: Record<string, number>;
  parseFailures: number;
  skipped: number;
  skipCounts: Record<string, number>;
  suppressed: number;
}

function summarize(report: ScanReport): Summary {
  const bySeverity: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const byRule: Record<string, number> = {};
  for (const f of report.result.findings) {
    bySeverity[f.severity] += 1;
    byRule[f.ruleId] = (byRule[f.ruleId] ?? 0) + 1;
  }
  const skipCounts: Record<string, number> = {};
  for (const reason of SKIP_REASONS) skipCounts[reason] = report.skipCounts[reason] ?? 0;
  return {
    total: report.result.findings.length,
    bySeverity,
    byRule: Object.fromEntries(Object.keys(byRule).sort().map((k) => [k, byRule[k]])),
    parseFailures: report.result.parseFailures.length,
    skipped: report.skippedTotal,
    skipCounts,
    suppressed: report.suppressed?.length ?? 0,
  };
}

function emitFinding(f: Finding): Record<string, unknown> {
  const out: Record<string, unknown> = {
    ruleId: f.ruleId,
    severity: f.severity,
    file: sanitizeText(f.file),
    line: f.line,
  };
  if (f.object !== undefined) out.object = sanitizeText(f.object);
  out.evidence = sanitizeText(f.evidence);
  out.remediation = sanitizeText(f.remediation);
  return out;
}

function emitParseFailure(p: ParseFailure): Record<string, unknown> {
  return {
    ruleId: p.ruleId,
    severity: p.severity,
    file: sanitizeText(p.file),
    line: p.line,
    // `category` is from a closed allowlist (never parser-supplied text), so it is
    // emitted as-is; the file path is still sanitized because it comes from input.
    category: p.category,
  };
}

// Deterministic, human/CI JSON report. Incomplete scans surface here as both the
// `complete` flag and the parseFailures / skip tallies, so JSON consumers get the
// full diagnostic picture even though SARIF carries them in notifications.
export function formatJson(report: ScanReport): string {
  const payload = {
    tool: { name: TOOL_NAME, version: TOOL_VERSION },
    complete: report.complete,
    summary: summarize(report),
    findings: report.result.findings.map(emitFinding),
    parseFailures: report.result.parseFailures.map(emitParseFailure),
    skipped: report.skipped.map((s) => ({
      path: sanitizeText(s.path),
      reason: s.reason,
    })),
    suppressed: (report.suppressed ?? []).map((s) => ({
      ...emitFinding(s.finding),
      suppressedBy: s.via,
      fingerprint: fingerprintOf(s.finding),
    })),
  };
  return `${JSON.stringify(payload, null, 2)}\n`;
}

// A stable per-finding fingerprint for SARIF partialFingerprints, so GitHub
// code scanning deduplicates an alert across line shifts instead of opening a
// new one every time an edit moves the finding. The basis deliberately excludes
// the line number: rule + file + object + evidence identifies the same
// underlying issue wherever it lands (evidence carries the policy/function name
// for schema rules, so two findings on one table still hash differently).
// FNV-1a keeps this dependency-free and identical in the CLI and the browser
// bundle (this module is shared by both via src/web/exports.ts).
// Exported for the baseline module: the fingerprint is the stable identity a
// baseline file stores, and it must be computed identically in every context.
export function fingerprintOf(f: Finding): string {
  const basis = [f.ruleId, f.file, f.object ?? "", f.evidence].join("|");
  let hash = 0x811c9dc5;
  for (let i = 0; i < basis.length; i++) {
    hash ^= basis.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash.toString(16).padStart(8, "0");
}

function sarifRule(descriptor: RuleDescriptor): Record<string, unknown> {
  return {
    id: descriptor.id,
    name: descriptor.name,
    shortDescription: { text: descriptor.shortDescription },
    fullDescription: { text: descriptor.fullDescription },
    helpUri: "https://supabase.com/docs/guides/database/postgres/row-level-security",
    properties: {
      "security-severity": SECURITY_SEVERITY[descriptor.defaultSeverity],
      tags: ["security", "supabase"],
    },
    defaultConfiguration: { level: SARIF_LEVEL[descriptor.defaultSeverity] },
  };
}

function parseFailureNotification(p: ParseFailure): Record<string, unknown> {
  return {
    descriptor: { id: "supa-scan/parse-failure" },
    level: "error",
    message: { text: sanitizeText(`${p.file}: ${PARSE_CATEGORY_PHRASE[p.category]}`) },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: sanitizeText(p.file), uriBaseId: "%SRCROOT%" },
        },
      },
    ],
  };
}

function skipNotification(report: ScanReport): Record<string, unknown> | null {
  if (report.skippedTotal === 0) return null;
  const tally = SKIP_REASONS.map((r) => `${r}: ${report.skipCounts[r] ?? 0}`).join(", ");
  const sample = report.skipped
    .slice(0, 10)
    .map((s) => `${s.path} (${s.reason})`)
    .join("; ");
  const more = report.skippedTotal > 10 ? `; +${report.skippedTotal - 10} more` : "";
  return {
    descriptor: { id: "supa-scan/file-skipped" },
    level: "warning",
    message: {
      text: sanitizeText(
        `${report.skippedTotal} file(s) skipped (${tally}). Examples: ${sample}${more}`,
      ),
    },
  };
}

// SARIF 2.1.0. Ordinary `results` are findings only, referencing implemented
// rules. An incomplete scan is NOT faked as a finding — it is reported through
// the spec's own channel: runs[].invocations[].toolExecutionNotifications, with
// executionSuccessful:false. Rules the scanner cannot yet fire are excluded from
// the descriptor list, so code scanning never advertises a rule that produces no
// result. No secret values appear (the engine masks them), and every scanned
// string is control/bidi sanitized.
export function toSarif(report: ScanReport): string {
  const rules = implementedRuleIds();
  const ruleIndex = new Map(rules.map((id, i) => [id, i] as const));

  const sarifResult = (f: Finding, suppressions?: Record<string, unknown>[]) => {
    const properties: Record<string, unknown> = {
      "security-severity": SECURITY_SEVERITY[f.severity],
    };
    if (f.object !== undefined) properties.object = sanitizeText(f.object);
    const result: Record<string, unknown> = {
      ruleId: f.ruleId,
      ruleIndex: ruleIndex.get(f.ruleId),
      level: SARIF_LEVEL[f.severity],
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: sanitizeText(f.file), uriBaseId: "%SRCROOT%" },
            region: { startLine: f.line },
          },
        },
      ],
      message: { text: sanitizeText(`${f.evidence} ${f.remediation}`) },
      partialFingerprints: { "supa-scan/v1": fingerprintOf(f) },
      properties,
    };
    // SARIF suppressions: code scanning renders these as dismissed/suppressed
    // alerts rather than open ones. "inSource" = an inline ignore comment in
    // the file; "external" = the baseline file accepted it out-of-band.
    if (suppressions) result.suppressions = suppressions;
    return result;
  };

  const results = report.result.findings.map((f) => sarifResult(f));
  for (const s of report.suppressed ?? []) {
    results.push(
      sarifResult(s.finding, [
        {
          kind: s.via === "baseline" ? "external" : "inSource",
          justification: sanitizeText(
            s.via === "baseline" ? "accepted in supa-scan baseline" : "supa-scan inline ignore",
          ),
        },
      ]),
    );
  }

  const failures = report.result.parseFailures;
  const notifications: Record<string, unknown>[] = failures
    .slice(0, NOTIFY_CAP)
    .map(parseFailureNotification);
  if (failures.length > NOTIFY_CAP) {
    notifications.push({
      descriptor: { id: "supa-scan/parse-failure" },
      level: "error",
      message: { text: `+${failures.length - NOTIFY_CAP} further parse failures (see JSON report)` },
    });
  }
  const skip = skipNotification(report);
  if (skip) notifications.push(skip);

  const invocation: Record<string, unknown> = { executionSuccessful: report.complete };
  if (notifications.length > 0) invocation.toolExecutionNotifications = notifications;

  const log = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: TOOL_NAME,
            version: TOOL_VERSION,
            informationUri: "https://github.com/Vlex127/supa-scan",
            rules: rules.map((id) => sarifRule(RULE_METADATA[id])),
          },
        },
        results,
        invocations: [invocation],
      },
    ],
  };
  return `${JSON.stringify(log, null, 2)}\n`;
}

// --- text format -----------------------------------------------------------

const TEXT_RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

function bySeverityThenLocation(a: Finding, b: Finding): number {
  return (
    TEXT_RANK[b.severity] - TEXT_RANK[a.severity] ||
    a.file.localeCompare(b.file) ||
    a.line - b.line ||
    a.ruleId.localeCompare(b.ruleId)
  );
}

function padEnd(s: string, width: number): string {
  return s.length >= width ? s : s + " ".repeat(width - s.length);
}

// Human-readable report for terminal use. Same information as JSON, laid out
// for a person: severity-first ordering, aligned columns, suppressed findings
// in their own section so "accepted" never hides among "open". Every scanned
// string passes through sanitizeText — this output goes straight to a tty.
export function formatText(report: ScanReport): string {
  const findings = [...report.result.findings].sort(bySeverityThenLocation);
  const suppressed = [...(report.suppressed ?? [])].sort((a, b) =>
    bySeverityThenLocation(a.finding, b.finding),
  );
  const summary = summarize(report);

  const lines: string[] = [];
  const sevCounts = (["critical", "high", "medium", "low", "info"] as const)
    .filter((s) => summary.bySeverity[s] > 0)
    .map((s) => `${summary.bySeverity[s]} ${s}`)
    .join(", ");
  lines.push(
    `${TOOL_NAME} ${TOOL_VERSION} — ${summary.total} finding${summary.total === 1 ? "" : "s"}` +
      (sevCounts ? ` (${sevCounts})` : "") +
      (report.complete ? "" : " — INCOMPLETE SCAN"),
  );
  if (suppressed.length > 0) {
    const byVia = { baseline: 0, "inline-ignore": 0 };
    for (const s of suppressed) byVia[s.via] += 1;
    const parts = [
      byVia.baseline > 0 ? `${byVia.baseline} baseline` : "",
      byVia["inline-ignore"] > 0 ? `${byVia["inline-ignore"]} inline ignore` : "",
    ].filter(Boolean);
    lines.push(`  ${suppressed.length} suppressed (${parts.join(", ")}) — reported, not gated`);
  }
  lines.push("");

  if (findings.length > 0) {
    const ruleW = Math.min(28, Math.max(4, ...findings.map((f) => f.ruleId.length)));
    const objW = Math.min(30, Math.max(6, ...findings.map((f) => (f.object ?? "-").length)));
    const sevW = 9;
    lines.push(
      `${padEnd("SEVERITY", sevW)}${padEnd("RULE", ruleW + 2)}${padEnd("OBJECT", objW + 2)}LOCATION`,
    );
    for (const f of findings) {
      lines.push(
        `${padEnd(f.severity.toUpperCase(), sevW)}${padEnd(f.ruleId, ruleW + 2)}` +
          `${padEnd(sanitizeText(f.object ?? "-"), objW + 2)}${sanitizeText(f.file)}:${f.line}`,
      );
      lines.push(`  ${sanitizeText(f.evidence)}`);
      lines.push(`  fix: ${sanitizeText(f.remediation)}`);
    }
    lines.push("");
  }

  if (suppressed.length > 0) {
    lines.push("SUPPRESSED (accepted — not gated):");
    for (const s of suppressed) {
      const f = s.finding;
      lines.push(
        `  ${padEnd(s.via, 13)}${padEnd(f.severity.toUpperCase(), 9)}${padEnd(f.ruleId, 30)}` +
          `${sanitizeText(f.file)}:${f.line}  fingerprint ${fingerprintOf(f)}`,
      );
    }
    lines.push("");
  }

  lines.push(
    `parse failures: ${report.result.parseFailures.length}` +
      ` · skipped files: ${report.skippedTotal}` +
      ` · complete: ${report.complete ? "yes" : "NO"}`,
  );
  return `${lines.join("\n")}\n`;
}
