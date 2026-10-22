import { sanitizeText } from "../cli/escape";
import type { ReportView, ViewFinding } from "./report-view";
import { SEVERITY_STYLE } from "../app/severity-style";

// Markdown export. Unlike JSON (a data format where a hostile string is inert), a
// Markdown report is rendered somewhere later, so every string that originated from
// the scanned project or a loaded report is treated as untrusted and escaped before
// it lands in the document. Scaffolding words and severity labels are ours, so they
// are emitted as-is.

// Two layers, in order:
//  1. sanitizeText — drop C0/DEL/C1 (this removes CR/LF, so every value is a single
//     line and can never start a new block or smuggle a terminal escape) and show
//     invisible directional/zero-width characters as \uXXXX rather than hiding them.
//  2. markdown escapes — backslash the characters that could open a code span or
//     fence, an autolink/raw-HTML tag, a link, or a table cell: \ ` < > | [ ]
//     (`*`/`_`/`#` only style text and cannot inject, so they are left readable; a
//     link needs an unescaped `[..](..)` and `<..>`, both broken here).
export function escapeMarkdown(text: string): string {
  return sanitizeText(text).replace(/[\\`<>|[\]]/g, (c) => "\\" + c);
}

function sourceLabel(source: ReportView["source"]): string {
  if (source === "scan") return "live in-browser scan";
  if (source === "json") return "loaded supa-scan JSON report";
  return "loaded supa-scan SARIF report";
}

// The severity label is derived from a value already narrowed to a real Severity
// (report-view clamps anything else), so SEVERITY_STYLE lookups are total and safe.
function findingLine(finding: ViewFinding): string {
  const label = SEVERITY_STYLE[finding.severity].label;
  // Everything from the report is escaped and rendered inline as plain text — never
  // in a code span or fence — so a stray backtick cannot open or break one.
  const object = finding.object ? ` · ${escapeMarkdown(finding.object)}` : "";
  const evidence = finding.evidence ? `  \n  ${escapeMarkdown(finding.evidence)}` : "";
  const remediation = finding.remediation ? `  \n  Fix: ${escapeMarkdown(finding.remediation)}` : "";
  return `- **${label}** — ${escapeMarkdown(finding.ruleId)} at line ${finding.line}${object}${evidence}${remediation}`;
}

function groupByPath(findings: ViewFinding[]): Map<string, ViewFinding[]> {
  const groups = new Map<string, ViewFinding[]>();
  for (const finding of findings) {
    const bucket = groups.get(finding.file);
    if (bucket) bucket.push(finding);
    else groups.set(finding.file, [finding]);
  }
  return groups;
}

export function toMarkdown(view: ReportView): string {
  const lines: string[] = [];
  lines.push("# supa-scan report");
  lines.push("");
  lines.push(`Source: ${sourceLabel(view.source)}`);
  lines.push(`Status: ${view.complete ? "complete" : "INCOMPLETE — a clean result here does not mean a clean project"}`);
  lines.push(`Findings: ${view.findings.length}`);
  lines.push("");

  if (view.findings.length > 0) {
    lines.push("## Findings by file");
    lines.push("");
    for (const [file, findings] of groupByPath(view.findings)) {
      lines.push(`### ${escapeMarkdown(file)}`);
      lines.push("");
      for (const finding of findings) lines.push(findingLine(finding));
      lines.push("");
    }
  } else {
    lines.push("No findings were produced for the input in this report.");
    lines.push("");
  }

  if (!view.complete) {
    const incomplete: string[] = [];
    if (view.parseFailures.length > 0) {
      incomplete.push(`${view.parseFailures.length} file(s) could not be parsed`);
    }
    if (view.skipped.length > 0 || view.notes.length > 0) {
      incomplete.push("input was skipped or the scan did not finish");
    }
    lines.push("## Incomplete");
    lines.push("");
    for (const reason of incomplete) lines.push(`- ${escapeMarkdown(reason)}`);
    for (const note of view.notes) lines.push(`- ${escapeMarkdown(note)}`);
    lines.push("");
  }

  if (view.parseFailures.length > 0) {
    lines.push("## Parse failures");
    lines.push("");
    for (const failure of view.parseFailures) {
      lines.push(`- ${escapeMarkdown(failure.file)}:${failure.line} (${escapeMarkdown(failure.category)})`);
    }
    lines.push("");
  }

  if (view.skipped.length > 0) {
    lines.push("## Skipped files");
    lines.push("");
    for (const skipped of view.skipped) {
      lines.push(`- ${escapeMarkdown(skipped.path)} (${escapeMarkdown(skipped.reason)})`);
    }
    lines.push("");
  }

  return `${lines.join("\n")}\n`;
}
