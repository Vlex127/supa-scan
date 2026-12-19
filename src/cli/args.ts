import type { Severity } from "../lib/scanner/types";
import { isSeverity } from "./exit";

export interface RunOptions {
  root: string;
  format: "json" | "sarif" | "text";
  // Undefined when --fail-on was not passed: the config file / default decides.
  failOn?: Severity;
  output?: string;
  baseline?: string;
  updateBaseline?: string;
  config?: string;
}

export type ParsedArgs =
  | { kind: "run"; options: RunOptions }
  | { kind: "help" }
  | { kind: "version" }
  | { kind: "usageError"; message: string };

export const USAGE = `supa-scan [scan] [options] [root]

A pre-deploy, CI-friendly static security scanner for Supabase projects.

Options:
  --format json|sarif|text
                        Output format (default: json).
  --fail-on <severity>  Minimum severity that triggers exit 1:
                        critical|high|medium|low|info
                        (default: info — any finding fails the gate).
  --output <path>       Write the report to a file instead of stdout.
  --baseline <path>     Suppress findings whose fingerprint is in the baseline
                        file (JSON: {"version":1,"fingerprints":[...]}).
  --update-baseline <path>
                        Merge this scan's finding fingerprints into the
                        baseline file (creates it if missing). The baseline
                        applies on the NEXT run; this report is unaffected.
  --config <path>       Use this config file instead of <root>/.supa-scan.json.
  -h, --help            Show this help and exit 0.
  --version             Print the version and exit 0.

Config file (.supa-scan.json at the scan root):
  { "failOn": "high", "disabledRules": ["RULE_ID"],
    "exclude": ["path/prefix"], "baseline": "file.json" }
  CLI flags override config values. Excluded paths are never read.

Inline ignores (in scanned files, same line or the line above a finding):
  -- supa-scan: ignore RULE_ID     SQL line comment
  // supa-scan: ignore RULE_ID      JS/TS line comment
  # supa-scan: ignore RULE_ID       env/shell/yaml comment
  /* supa-scan: ignore RULE_ID */   single-line block comment
  Use "all" instead of a rule id to suppress every rule on that line.

Arguments:
  root                  Directory to scan (default: the current directory).

Exit codes:
  0  clean (no finding at or above --fail-on)
  1  one or more findings at or above --fail-on
  2  usage error, tool error, or an incomplete scan
`;

function usageError(message: string): ParsedArgs {
  return { kind: "usageError", message };
}

const VALUE_FLAGS = new Set([
  "--format",
  "--fail-on",
  "--output",
  "--baseline",
  "--update-baseline",
  "--config",
]);

export function parseArgs(argv: readonly string[]): ParsedArgs {
  let root: string | undefined;
  let format: "json" | "sarif" | "text" = "json";
  let failOn: Severity | undefined;
  let output: string | undefined;
  let baseline: string | undefined;
  let updateBaseline: string | undefined;
  let config: string | undefined;

  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];

    if (token === "scan") continue; // tolerate the `supa-scan scan` form
    if (token === "-h" || token === "--help") return { kind: "help" };
    if (token === "--version") return { kind: "version" };

    if (token.startsWith("-")) {
      const eq = token.indexOf("=");
      const name = eq >= 0 ? token.slice(0, eq) : token;

      if (!VALUE_FLAGS.has(name)) {
        return usageError(`unknown option: ${name}`);
      }

      let value: string | undefined;
      if (eq >= 0) {
        value = token.slice(eq + 1);
        if (value === "") return usageError(`${name} requires a value`);
      } else {
        const next = argv[i + 1];
        if (next === undefined) return usageError(`${name} requires a value`);
        value = next;
        i++;
      }

      switch (name) {
        case "--format":
          if (value !== "json" && value !== "sarif" && value !== "text") {
            return usageError(`invalid --format: ${value} (expected json, sarif or text)`);
          }
          format = value;
          break;
        case "--fail-on":
          if (!isSeverity(value)) {
            return usageError(
              `invalid --fail-on: ${value} (expected critical, high, medium, low or info)`,
            );
          }
          failOn = value;
          break;
        case "--output":
          output = value;
          break;
        case "--baseline":
          baseline = value;
          break;
        case "--update-baseline":
          updateBaseline = value;
          break;
        case "--config":
          config = value;
          break;
      }
      continue;
    }

    if (root !== undefined) return usageError(`unexpected argument: ${token}`);
    root = token;
  }

  if (baseline !== undefined && updateBaseline !== undefined) {
    return usageError("--baseline and --update-baseline cannot be used together");
  }

  return {
    kind: "run",
    options: {
      root: root ?? ".",
      format,
      failOn,
      output,
      baseline,
      updateBaseline,
      config,
    },
  };
}
