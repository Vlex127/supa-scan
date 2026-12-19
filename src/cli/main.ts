import { existsSync, writeFileSync } from "node:fs";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { USAGE, parseArgs } from "./args";
import { UsageError, DEFAULT_CAPS, scanRoot, type Caps } from "./collect";
import {
  TOOL_NAME,
  TOOL_VERSION,
  formatJson,
  formatText,
  toSarif,
  type ScanReport,
  type SuppressedFinding,
} from "./output";
import { computeExitCode, countAtOrAbove } from "./exit";
import { sanitizeText } from "./escape";
import { DEFAULT_CONFIG, isExcluded, loadConfig, mergeConfig } from "./config";
import { collectInlineIgnores, isInlineIgnored } from "./ignores";
import { isBaselined, loadBaseline, updateBaseline } from "./baseline";
import type { Finding } from "../lib/scanner/types";

export interface Io {
  stdout: (chunk: string) => void;
  stderr: (chunk: string) => void;
}

const DEFAULT_IO: Io = {
  stdout: (chunk) => process.stdout.write(chunk),
  stderr: (chunk) => process.stderr.write(chunk),
};

// Resolve a path that may come from the config file (relative to the config's
// directory) or a CLI flag (relative to the cwd, like every other CLI path).
function resolveReportedPath(path: string, baseDir: string): string {
  return isAbsolute(path) ? path : resolve(baseDir, path);
}

// Drive one CLI invocation and return the process exit code. All filesystem and
// process interaction is isolated here; output building and exit logic are pure.
export async function run(
  argv: readonly string[],
  io: Io = DEFAULT_IO,
  caps: Caps = DEFAULT_CAPS,
): Promise<0 | 1 | 2> {
  const parsed = parseArgs(argv);

  if (parsed.kind === "help") {
    io.stdout(USAGE);
    return 0;
  }
  if (parsed.kind === "version") {
    io.stdout(`${TOOL_NAME} ${TOOL_VERSION}\n`);
    return 0;
  }
  if (parsed.kind === "usageError") {
    io.stderr(`${parsed.message}\n\n${USAGE}`);
    return 2;
  }

  const { root, format, output, baseline: cliBaseline, updateBaseline: cliUpdate, config: cliConfig } =
    parsed.options;

  try {
    // --- config: <root>/.supa-scan.json unless --config points elsewhere -----
    const rootDir = resolve(root);
    const configPath = cliConfig !== undefined ? resolve(cliConfig) : join(rootDir, ".supa-scan.json");
    let fileConfig = DEFAULT_CONFIG;
    if (cliConfig !== undefined) {
      fileConfig = loadConfig(configPath); // explicit --config must exist
    } else if (existsSync(configPath)) {
      fileConfig = loadConfig(configPath);
    }
    const config = mergeConfig(fileConfig, { failOn: parsed.options.failOn });
    const failOn = config.failOn ?? "info";
    const configDir = cliConfig !== undefined ? dirname(configPath) : rootDir;

    // --- scan ------------------------------------------------------------------
    const exclude =
      config.exclude.length > 0 ? (rel: string) => isExcluded(config.exclude, rel) : undefined;
    const outcome = await scanRoot(root, caps, exclude);
    const collection = outcome.collection;

    // --- suppression: disabled rules drop entirely; inline ignores and the
    //     baseline move findings to `suppressed` (reported, never gated) --------
    const reported: Finding[] = [];
    const suppressed: SuppressedFinding[] = [];
    for (const f of outcome.result.findings) {
      if (config.disabledRules.has(f.ruleId)) continue;
      reported.push(f);
    }

    const ignores = collectInlineIgnores(collection.files);
    // Baseline path provenance matters: a CLI flag resolves against the cwd,
    // a config "baseline" field against the config file's directory.
    const baselinePath =
      cliBaseline !== undefined
        ? resolve(cliBaseline)
        : fileConfig.baseline !== undefined
          ? resolveReportedPath(fileConfig.baseline, configDir)
          : undefined;

    const active: Finding[] = [];
    for (const f of reported) {
      if (isInlineIgnored(ignores, f)) {
        suppressed.push({ finding: f, via: "inline-ignore" });
      } else {
        active.push(f);
      }
    }

    // Baseline matching needs the fingerprint; load once if configured.
    const baseline = baselinePath !== undefined ? loadBaseline(baselinePath) : null;
    const finalActive: Finding[] = [];
    for (const f of active) {
      if (isBaselined(baseline, f)) {
        suppressed.push({ finding: f, via: "baseline" });
      } else {
        finalActive.push(f);
      }
    }
    // Keep output order deterministic: suppressed sorted alongside actives by
    // the serializers; here we preserve engine order within each bucket.

    const result = {
      complete: outcome.result.complete,
      findings: finalActive,
      parseFailures: outcome.result.parseFailures,
    };

    // --- --update-baseline: merge this scan's (non-disabled) fingerprints ------
    if (cliUpdate !== undefined) {
      const updatePath = resolve(cliUpdate);
      updateBaseline(updatePath, reported);
      io.stderr(`supa-scan: updated baseline ${sanitizeText(updatePath)} (${reported.length} fingerprint(s) considered)\n`);
    }

    const report: ScanReport = {
      complete: outcome.complete,
      result,
      skipped: collection.skipped,
      skippedTotal: collection.skippedTotal,
      skipCounts: collection.skipCounts,
      suppressed,
    };
    const gateHits = countAtOrAbove(finalActive, failOn);
    const exit = computeExitCode(outcome.complete, gateHits);

    const text =
      format === "sarif" ? toSarif(report) : format === "text" ? formatText(report) : formatJson(report);
    if (output !== undefined) {
      writeFileSync(resolve(output), text, "utf8");
      io.stderr(`supa-scan: wrote report to ${sanitizeText(output)}\n`);
    } else {
      io.stdout(text);
    }

    if (!outcome.complete) {
      const notes: string[] = [];
      if (outcome.result.parseFailures.length > 0) {
        notes.push(`${outcome.result.parseFailures.length} file(s) could not be parsed`);
      }
      if (collection.inputIncomplete) {
        notes.push("a scannable file was skipped (size, count, symlink, or unreadable)");
      }
      io.stderr(`supa-scan: scan is incomplete — ${notes.join("; ")} (exit 2)\n`);
    }
    return exit;
  } catch (error) {
    if (error instanceof UsageError) {
      io.stderr(`${sanitizeText(error.message)}\n`);
      return 2;
    }
    io.stderr(`supa-scan: ${sanitizeText(String(error))}\n`);
    return 2;
  }
}

// Re-exported so callers can reuse the default caps without importing collect.
export { DEFAULT_CAPS };
