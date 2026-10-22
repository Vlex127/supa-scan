import type { ScanResult } from "../lib/scanner/types";
import { emptySkipCounts } from "../lib/scanner/caps";
import type { ScanReport } from "../cli/output";
import type { WebCollection } from "./collect";

// Build the CLI's own `ScanReport` from an in-browser scan so the reused
// `formatJson` / `toSarif` serializers emit byte-identical output to the CLI (parity
// is asserted in exports.test.ts). This mirrors `src/cli/main.ts` exactly: effective
// completeness folds in any dropped scannable file, and the skip tally is carried
// through, never re-derived here.
//
// A pasted-SQL scan has no collection (nothing was skipped by scope/caps), so it
// defaults to a complete-only report — still a valid supa-scan report, just with no
// skip tallies.
export function buildScanReport(result: ScanResult, collection?: WebCollection): ScanReport {
  return {
    complete: result.complete && !(collection?.inputIncomplete ?? false),
    result,
    skipped: collection?.skipped ?? [],
    skippedTotal: collection?.skippedTotal ?? 0,
    skipCounts: collection?.skipCounts ?? emptySkipCounts(),
  };
}

// Fixed, derived-from-nothing filename: nothing from the scanned project or the user
// reaches the download name (which could carry path separators or hostile bytes).
export function reportFilename(extension: "json" | "sarif" | "md"): string {
  return `supa-scan-report.${extension}`;
}

// Serialize → Blob → in-memory object URL → programmatic download, then revoke. The
// bytes live only as this page's Blob; `connect-src 'self'` is never exercised
// because a blob download is not a fetch — no request leaves the browser.
export function downloadText(filename: string, text: string, mime: string): void {
  if (typeof document === "undefined") return; // never on the server render
  const blob = new Blob([text], { type: `${mime};charset=utf-8` });
  const url = URL.createObjectURL(blob);
  try {
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = filename;
    anchor.rel = "noopener";
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
  } finally {
    // Revoke on the next task so the click has read the URL before it dies
    // (Chromium/Safari release the blob only after the navigation is initiated).
    setTimeout(() => URL.revokeObjectURL(url), 0);
  }
}
