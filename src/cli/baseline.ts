import { existsSync, readFileSync, writeFileSync } from "node:fs";
import type { Finding } from "../lib/scanner/types";
import { fingerprintOf } from "./output";
import { UsageError } from "./collect";

// Baseline files accept known findings so a scan can gate on NEW issues only.
// The accepted set is the SARIF partialFingerprint (rule + file + object +
// evidence, line-independent) — the same stable identity GitHub code scanning
// dedupes on, so a baseline entry survives line shifts exactly like the alert
// it suppresses.
//
// Format (JSON):
//   { "version": 1, "fingerprints": ["1a2b3c4d", ...] }
// A bare array of fingerprint strings is also accepted for hand-authoring.

export interface Baseline {
  fingerprints: Set<string>;
}

export function fingerprintOfFinding(f: Finding): string {
  return fingerprintOf(f);
}

function isFingerprintString(v: unknown): v is string {
  return typeof v === "string" && /^[0-9a-f]{8}$/.test(v);
}

export function loadBaseline(path: string): Baseline {
  let raw: string;
  try {
    raw = readFileSync(path, "utf8");
  } catch {
    throw new UsageError(`baseline file is not readable: ${path}`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new UsageError(`baseline file is not valid JSON: ${path}`);
  }

  let list: unknown;
  if (Array.isArray(parsed)) {
    list = parsed;
  } else if (parsed !== null && typeof parsed === "object") {
    const obj = parsed as Record<string, unknown>;
    if (obj.version !== undefined && obj.version !== 1) {
      throw new UsageError(`unsupported baseline version in ${path} (expected 1)`);
    }
    list = obj.fingerprints;
  } else {
    throw new UsageError(`baseline file must be a JSON object or array: ${path}`);
  }
  if (!Array.isArray(list)) {
    throw new UsageError(`baseline "fingerprints" must be an array: ${path}`);
  }
  const fingerprints = new Set<string>();
  for (const entry of list) {
    if (!isFingerprintString(entry)) {
      throw new UsageError(`baseline contains a non-fingerprint entry in ${path}`);
    }
    fingerprints.add(entry);
  }
  return { fingerprints };
}

export function isBaselined(baseline: Baseline | null, f: Finding): boolean {
  return baseline !== null && baseline.fingerprints.has(fingerprintOf(f));
}

// Merge the current findings' fingerprints into the baseline on disk. Union
// semantics: an existing acceptance is never silently dropped just because the
// finding did not appear in this run (e.g. a file was temporarily excluded).
export function updateBaseline(path: string, findings: Finding[]): void {
  const existing = new Set<string>();
  // Merge into an existing baseline (a malformed one still fails loudly rather
  // than being silently clobbered); a missing file just starts a new baseline —
  // `update` is how a baseline is created in the first place.
  if (existsSync(path)) {
    for (const fp of loadBaseline(path).fingerprints) existing.add(fp);
  }
  for (const f of findings) existing.add(fingerprintOf(f));
  const sorted = [...existing].sort();
  const payload = { version: 1, fingerprints: sorted };
  writeFileSync(path, `${JSON.stringify(payload, null, 2)}\n`, "utf8");
}
