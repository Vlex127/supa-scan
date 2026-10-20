// File-collection limits and skip vocabulary, shared by the Node CLI collector
// (src/cli/collect.ts) and the browser collector (src/web/collect.ts). It carries
// no Node or browser APIs, so both sides import the same numbers and reasons and
// can never drift: the caps the demo enforces are exactly the caps the CLI does.

export interface Caps {
  maxFiles: number;
  maxFileSizeBytes: number;
}

// Conservative hostile-input limits. A Supabase project's tracked migrations and
// source are small text files; anything past these bounds is either noise
// (vendored code, blobs) or an attempt to exhaust the scanner's memory / time.
export const DEFAULT_CAPS: Caps = {
  maxFiles: 5000,
  maxFileSizeBytes: 1024 * 1024, // 1 MiB per file
};

export type SkipReason = "size" | "count" | "binary" | "symlink" | "unreadable";

export interface SkippedFile {
  path: string;
  reason: SkipReason;
}

// Bounded sample of skipped files retained for display. A hostile tree with
// millions of files must not make us retain millions of skip records — the caps
// that drop those files would otherwise be defeated by the bookkeeping itself.
export const MAX_SKIP_SAMPLE = 1000;

export const SKIP_REASONS: readonly SkipReason[] = [
  "size",
  "count",
  "binary",
  "symlink",
  "unreadable",
];

export function emptySkipCounts(): Record<SkipReason, number> {
  return { size: 0, count: 0, binary: 0, symlink: 0, unreadable: 0 };
}

// Directory names never descended into, by either collector. Shared so the browser
// demo cannot end up reading node_modules while the CLI skips it (or vice versa).
export const EXCLUDED_DIRS: ReadonlySet<string> = new Set([
  "node_modules",
  "vendor",
  "third_party",
  ".git",
  ".next",
  ".turbo",
]);
