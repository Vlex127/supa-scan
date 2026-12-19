import { runScan } from "../lib/scanner";
import { run } from "../cli/main";
import { formatJson, type ScanReport } from "../cli/output";
import { collectInlineIgnores, isInlineIgnored } from "../cli/ignores";
import { emptySkipCounts } from "../lib/scanner/caps";
import type { ScanResult, ScannedFile, Severity } from "../lib/scanner/types";
import { computeExitCode, countAtOrAbove, isSeverity } from "../cli/exit";

// The supa_scan tool's argument surface. Exactly one of `path` (scan a project
// directory — full rule set, .supa-scan.json config, baselines and inline
// ignores all apply exactly as they do for the CLI) or `sql` (scan a raw SQL
// string — text rules plus schema rules only when the SQL is shaped like
// migrations; a bare blob is treated like the web UI's pasted input).
export interface ScanToolArgs {
  path?: string;
  sql?: string;
  failOn?: string;
}

export interface ToolResult {
  // "clean" | "findings" | "incomplete" for path scans (the CLI exit code,
  // translated); for sql scans "complete" | "incomplete".
  verdict: string;
  // The JSON-serializable report — same shape the CLI's --format json emits.
  report: unknown;
  // Human-readable one-liner for clients that only show text content.
  summary: string;
}

export class ToolInputError extends Error {}

function summarizeReport(report: Record<string, unknown>): string {
  const summary = (report.summary ?? {}) as Record<string, unknown>;
  const total = summary.total ?? 0;
  const complete = report.complete === true;
  const suppressed = summary.suppressed ?? 0;
  const base = `${total} finding${total === 1 ? "" : "s"}`;
  const sup = suppressed ? `, ${suppressed} suppressed` : "";
  return `${base}${sup} — ${complete ? "complete" : "INCOMPLETE"} scan`;
}

// Scan raw SQL text. The snippet is named like a migration so the engine parses
// it and builds schema state from it — the same treatment a real file under
// supabase/migrations/ gets. (A bare `input.sql` would be collected but never
// parsed, producing a vacuous clean report.) Inline ignore comments are
// honored for parity with file scans.
export async function scanSql(sql: string, failOn: Severity = "info"): Promise<ToolResult> {
  const file: ScannedFile = { path: "supabase/migrations/0000_pasted.sql", content: sql };
  const result: ScanResult = await runScan([file]);

  const ignores = collectInlineIgnores([file]);
  const active = [];
  const suppressed = [];
  for (const f of result.findings) {
    if (isInlineIgnored(ignores, f)) suppressed.push({ finding: f, via: "inline-ignore" as const });
    else active.push(f);
  }

  const report: ScanReport = {
    complete: result.complete,
    result: { ...result, findings: active },
    skipped: [],
    skippedTotal: 0,
    skipCounts: emptySkipCounts(),
    suppressed,
  };
  const payload = JSON.parse(formatJson(report)) as Record<string, unknown>;
  const gateHits = countAtOrAbove(active, failOn);
  const exit = computeExitCode(result.complete, gateHits);
  const verdict = exit === 0 ? "clean" : exit === 1 ? "findings" : "incomplete";
  return { verdict, report: payload, summary: summarizeReport(payload) };
}

// Scan a project directory by driving the real CLI pipeline in-process: config
// discovery, excludes, baseline, inline ignores, formats — identical semantics,
// no duplicated logic. The CLI's exit code becomes the verdict.
export async function scanPath(root: string, failOn?: Severity): Promise<ToolResult> {
  const argv: string[] = [root, "--format", "json"];
  if (failOn !== undefined) argv.push("--fail-on", failOn);

  let out = "";
  let err = "";
  const code = await run(argv, {
    stdout: (chunk) => {
      out += chunk;
    },
    stderr: (chunk) => {
      err += chunk;
    },
  });

  let payload: Record<string, unknown> | undefined;
  try {
    payload = JSON.parse(out) as Record<string, unknown>;
  } catch {
    payload = undefined;
  }

  // Exit 2 with no JSON means usage/tool error — surface stderr as the error.
  if (payload === undefined) {
    throw new ToolInputError(err.trim() || `supa-scan exited ${code}`);
  }
  const verdict = code === 0 ? "clean" : code === 1 ? "findings" : "incomplete";
  return { verdict, report: payload, summary: summarizeReport(payload) };
}

export async function handleScanTool(args: ScanToolArgs): Promise<ToolResult> {
  const hasPath = typeof args.path === "string" && args.path.trim() !== "";
  const hasSql = typeof args.sql === "string" && args.sql.trim() !== "";
  if (hasPath === hasSql) {
    throw new ToolInputError("provide exactly one of `path` (project directory) or `sql` (raw SQL)");
  }
  let failOn: Severity | undefined;
  if (args.failOn !== undefined) {
    if (!isSeverity(args.failOn)) {
      throw new ToolInputError(
        `invalid failOn: ${args.failOn} (expected critical, high, medium, low or info)`,
      );
    }
    failOn = args.failOn;
  }
  return hasPath ? scanPath(args.path as string, failOn) : scanSql(args.sql as string, failOn);
}
