import { readFileSync } from "node:fs";
import { isRuleId, RULE_IDS, type RuleId } from "../lib/scanner/types";
import type { Severity } from "../lib/scanner/types";
import { isSeverity } from "./exit";
import { UsageError } from "./collect";

// `.supa-scan.json` at the scan root (or passed via --config). Precedence is
// defaults < config file < CLI flags — a flag always wins so CI can override a
// checked-in config without editing it.
//
//   {
//     "failOn": "high",
//     "disabledRules": ["POLICY_PERMISSIVE"],
//     "exclude": ["fixtures/", "legacy/migrations/"],
//     "baseline": ".supa-scan-baseline.json"
//   }
//
// `exclude` entries are root-relative path prefixes: "fixtures" skips the
// directory and everything under it, "a/b.sql" skips that one file. Excluded
// input is "not our input" — it is never read and never marks the scan
// incomplete (unlike a skipped scannable file).
//
// PARSE_FAILED is deliberately not a valid disabledRules entry: it is the
// fail-closed signal, not a finding, and disabling it would let an incomplete
// scan report clean.

export interface ScanConfig {
  failOn?: Severity;
  disabledRules: Set<RuleId>;
  exclude: string[];
  baseline?: string;
}

export const DEFAULT_CONFIG: ScanConfig = {
  disabledRules: new Set(),
  exclude: [],
};

const CONFIG_KEYS = new Set(["failOn", "disabledRules", "exclude", "baseline"]);
const DISABLEABLE = new Set<string>(RULE_IDS.filter((id) => id !== "PARSE_FAILED"));

function fail(message: string): never {
  throw new UsageError(`invalid .supa-scan config: ${message}`);
}

function normalizeExcludeEntry(entry: unknown, path: string): string {
  if (typeof entry !== "string" || entry.trim() === "") {
    fail(`exclude entries must be non-empty strings (${path})`);
  }
  // Root-relative prefix: strip leading ./ and /, trailing slashes. A leading
  // "**/" or glob syntax is intentionally unsupported — prefixes only, so the
  // matcher stays a plain string comparison with no regex surface.
  let p = (entry as string).trim();
  while (p.startsWith("./")) p = p.slice(2);
  p = p.replace(/^\/+/, "").replace(/\/+$/, "");
  if (p === "" || p.includes("..")) {
    fail(`exclude entry must be a safe relative path inside the root: ${JSON.stringify(entry)}`);
  }
  return p;
}

export function loadConfig(path: string): ScanConfig {
  let raw: string;
  try {
    raw = readFileSync(path, "utf8");
  } catch {
    throw new UsageError(`config file is not readable: ${path}`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    fail(`${path} is not valid JSON`);
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    fail(`${path} must contain a JSON object`);
  }
  const obj = parsed as Record<string, unknown>;
  for (const key of Object.keys(obj)) {
    if (!CONFIG_KEYS.has(key)) fail(`unknown key "${key}"`);
  }

  const config: ScanConfig = { disabledRules: new Set(), exclude: [] };

  if (obj.failOn !== undefined) {
    if (typeof obj.failOn !== "string" || !isSeverity(obj.failOn)) {
      fail(`failOn must be one of critical|high|medium|low|info`);
    }
    config.failOn = obj.failOn;
  }

  if (obj.disabledRules !== undefined) {
    if (!Array.isArray(obj.disabledRules)) fail(`disabledRules must be an array`);
    for (const entry of obj.disabledRules) {
      if (typeof entry !== "string" || !DISABLEABLE.has(entry)) {
        fail(`disabledRules entry must be a known rule id (not PARSE_FAILED): ${JSON.stringify(entry)}`);
      }
      config.disabledRules.add(entry as RuleId);
    }
  }

  if (obj.exclude !== undefined) {
    if (!Array.isArray(obj.exclude)) fail(`exclude must be an array of path prefixes`);
    config.exclude = obj.exclude.map((e) => normalizeExcludeEntry(e, path));
  }

  if (obj.baseline !== undefined) {
    if (typeof obj.baseline !== "string" || obj.baseline.trim() === "") {
      fail(`baseline must be a non-empty path string`);
    }
    config.baseline = obj.baseline;
  }

  return config;
}

// Does an exclude prefix cover this root-relative path? "fixtures" covers the
// directory itself (pruning the whole subtree during traversal) and every path
// beneath it; "a/b.sql" covers exactly that file.
export function isExcluded(exclude: readonly string[], relPath: string): boolean {
  for (const prefix of exclude) {
    if (relPath === prefix || relPath.startsWith(`${prefix}/`)) return true;
  }
  return false;
}

// Merge CLI-supplied overrides over the file config. `cli` fields that are
// undefined defer to the config value.
export function mergeConfig(
  file: ScanConfig,
  cli: { failOn?: Severity; baseline?: string },
): ScanConfig {
  return {
    failOn: cli.failOn ?? file.failOn,
    disabledRules: file.disabledRules,
    exclude: file.exclude,
    baseline: cli.baseline ?? file.baseline,
  };
}

export function isRuleDisabled(config: ScanConfig, id: RuleId): boolean {
  return config.disabledRules.has(id);
}

export { isRuleId };
