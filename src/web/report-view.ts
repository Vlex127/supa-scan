import type { Severity } from "../lib/scanner/types";
import type { WebCollection } from "./collect";

// The normalized shape the web UI renders, whether findings come from a live
// in-browser scan or from a report file the CLI produced (JSON or SARIF). Report
// files are attacker-controlled, so everything here is parsed defensively: unknown
// fields fall back to safe defaults and no scanned string is ever interpreted —
// values are carried as data and rendered as plain React text downstream.

export interface ViewFinding {
  ruleId: string;
  severity: Severity;
  file: string;
  line: number;
  evidence: string;
  remediation: string;
  object?: string;
}

export interface ViewParseFailure {
  file: string;
  line: number;
  category: string;
}

export interface ReportView {
  source: "json" | "sarif" | "scan";
  complete: boolean;
  findings: ViewFinding[];
  parseFailures: ViewParseFailure[];
  skipped: { path: string; reason: string }[];
  // Diagnostics a SARIF report carries only as free-text notifications (parse
  // failures beyond structure, file-skip tallies). Shown in the incomplete banner.
  notes: string[];
}

export class ReportError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ReportError";
  }
}

const SEVERITIES: readonly Severity[] = ["critical", "high", "medium", "low", "info"];

export function isSeverity(value: unknown): value is Severity {
  return (SEVERITIES as readonly unknown[]).includes(value);
}

function asObj(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function asArray(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

function str(source: Record<string, unknown> | null, key: string): string {
  const value = source?.[key];
  return typeof value === "string" ? value : "";
}

function num(source: Record<string, unknown> | null, key: string, fallback: number): number {
  const value = source?.[key];
  return typeof value === "number" && Number.isFinite(value) ? value : fallback;
}

// security-severity (0–10 string) → Severity, mirroring the CLI's own map. This is
// authoritative over SARIF's coarse `level`, which collapses critical and high to
// "error". Absent or unparseable → fall through to the caller's level-based guess.
function severityFromScore(value: unknown): Severity | null {
  const score = typeof value === "string" ? Number(value) : typeof value === "number" ? value : NaN;
  if (!Number.isFinite(score)) return null;
  if (score >= 9) return "critical";
  if (score >= 7) return "high";
  if (score >= 4) return "medium";
  if (score >= 2) return "low";
  return "info";
}

function severityFromLevel(level: string): Severity {
  if (level === "error") return "high";
  if (level === "warning") return "medium";
  return "info";
}

// ── JSON (CLI --format json) ────────────────────────────────────────────────
function fromJson(data: Record<string, unknown>): ReportView {
  const findings = asArray(data.findings)
    .map((raw) => {
      const f = asObj(raw);
      if (!f) return null;
      const finding: ViewFinding = {
        ruleId: str(f, "ruleId") || "UNKNOWN",
        severity: isSeverity(f.severity) ? f.severity : "info",
        file: str(f, "file"),
        line: num(f, "line", 1),
        evidence: str(f, "evidence"),
        remediation: str(f, "remediation"),
      };
      const object = typeof f.object === "string" ? f.object : undefined;
      if (object !== undefined) finding.object = object;
      return finding;
    })
    .filter((f): f is ViewFinding => f !== null);

  const parseFailures = asArray(data.parseFailures).map((raw) => {
    const p = asObj(raw);
    return {
      file: str(p, "file"),
      line: num(p, "line", 1),
      category: str(p, "category") || "parse_error",
    };
  });

  const skipped = asArray(data.skipped).map((raw) => {
    const s = asObj(raw);
    return { path: str(s, "path"), reason: str(s, "reason") };
  });

  return {
    source: "json",
    complete: data.complete === true,
    findings,
    parseFailures,
    skipped,
    notes: [],
  };
}

// ── SARIF 2.1.0 (CLI --format sarif) ────────────────────────────────────────
function fromSarif(data: Record<string, unknown>): ReportView {
  const runs = asArray(data.runs);
  const run = asObj(runs[0]) ?? {};
  const invocation = asObj(asArray(run.invocations)[0]) ?? {};
  const complete = invocation.executionSuccessful !== false;

  const findings = asArray(run.results)
    .map((raw) => {
      const r = asObj(raw);
      if (!r) return null;
      const properties = asObj(r.properties);
      const location = asObj(asArray(r.locations)[0]);
      const physical = asObj(location?.physicalLocation);
      const artifact = asObj(physical?.artifactLocation);
      const region = asObj(physical?.region);
      const message = asObj(r.message);

      const level = str(r, "level");
      const severity = severityFromScore(properties?.["security-severity"]) ?? severityFromLevel(level);

      const finding: ViewFinding = {
        ruleId: str(r, "ruleId") || "UNKNOWN",
        severity,
        file: str(artifact, "uri"),
        line: num(region, "startLine", 1),
        // SARIF stores evidence and remediation joined into one message text; keep
        // it whole. The remediation split only exists in the JSON report.
        evidence: str(message, "text"),
        remediation: "",
      };
      const object = typeof properties?.object === "string" ? properties.object : undefined;
      if (object !== undefined) finding.object = object;
      return finding;
    })
    .filter((f): f is ViewFinding => f !== null);

  const notes = asArray(invocation.toolExecutionNotifications)
    .map((raw) => str(asObj(asObj(raw)?.message), "text"))
    .filter((text) => text !== "");

  return { source: "sarif", complete, findings, parseFailures: [], skipped: [], notes };
}

export function parseReport(text: string): ReportView {
  const trimmed = text.trim();
  if (trimmed === "") throw new ReportError("The file is empty.");
  let data: unknown;
  try {
    data = JSON.parse(trimmed);
  } catch {
    throw new ReportError("This is not valid JSON. Load a supa-scan .json or .sarif report.");
  }
  const obj = asObj(data);
  if (!obj) throw new ReportError("Expected a report object, got " + typeof data + ".");
  if (Array.isArray(obj.runs)) return fromSarif(obj);
  if ("findings" in obj && "complete" in obj) return fromJson(obj);
  throw new ReportError("Unrecognized report: not a supa-scan JSON or SARIF file.");
}

// ── Live scan → view (shared renderer input) ────────────────────────────────
export function viewFromScanResult(
  result: {
    complete: boolean;
    findings: ViewFinding[];
    parseFailures: ViewParseFailure[];
  },
  collection?: WebCollection,
): ReportView {
  // A dropped scannable file (oversize, count, binary, unreadable) makes the scan
  // incomplete even when nothing failed to parse — the same rule the CLI applies.
  const complete = result.complete && !(collection?.inputIncomplete ?? false);
  const notes: string[] = [];
  if (collection && collection.skippedTotal > 0) {
    const tally = Object.entries(collection.skipCounts)
      .filter(([, n]) => n > 0)
      .map(([reason, n]) => `${reason}: ${n}`)
      .join(", ");
    notes.push(`${collection.skippedTotal} file(s) skipped (${tally}).`);
  }
  return {
    source: "scan",
    complete,
    findings: result.findings,
    parseFailures: result.parseFailures,
    skipped: collection ? collection.skipped : [],
    notes,
  };
}

// ── Pure view-model helpers (unit-tested, no DOM) ───────────────────────────
export const SEVERITY_RANK: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

export interface ReportFilter {
  severities: Severity[];
  ruleIds: string[];
  query: string;
}

export const EMPTY_FILTER: ReportFilter = { severities: [], ruleIds: [], query: "" };

export function filterFindings(findings: ViewFinding[], filter: ReportFilter): ViewFinding[] {
  const query = filter.query.trim().toLowerCase();
  const severities = new Set(filter.severities);
  const ruleIds = new Set(filter.ruleIds);
  return findings.filter((finding) => {
    if (severities.size > 0 && !severities.has(finding.severity)) return false;
    if (ruleIds.size > 0 && !ruleIds.has(finding.ruleId)) return false;
    if (query !== "" && !finding.file.toLowerCase().includes(query)) return false;
    return true;
  });
}

export function groupByFile(findings: ViewFinding[]): [string, ViewFinding[]][] {
  const groups = new Map<string, ViewFinding[]>();
  for (const finding of findings) {
    const bucket = groups.get(finding.file);
    if (bucket) bucket.push(finding);
    else groups.set(finding.file, [finding]);
  }
  return [...groups.entries()];
}

export function severityCounts(findings: ViewFinding[]): { severity: Severity; n: number }[] {
  const tally = new Map<Severity, number>();
  for (const finding of findings) {
    tally.set(finding.severity, (tally.get(finding.severity) ?? 0) + 1);
  }
  return [...tally.entries()]
    .map(([severity, n]) => ({ severity, n }))
    .sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity]);
}

export function distinctRuleIds(findings: ViewFinding[]): string[] {
  return [...new Set(findings.map((f) => f.ruleId))].sort();
}
