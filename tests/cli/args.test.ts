import { describe, expect, it } from "vitest";
import { parseArgs, type RunOptions } from "../../src/cli/args";

function runOpts(argv: string[]): RunOptions {
  const parsed = parseArgs(argv);
  if (parsed.kind !== "run") throw new Error(`expected run, got ${parsed.kind}`);
  return parsed.options;
}

describe("parseArgs", () => {
  it("defaults root to '.', format json, fail-on unset (defers to config)", () => {
    const opts = runOpts([]);
    expect(opts.root).toBe(".");
    expect(opts.format).toBe("json");
    expect(opts.failOn).toBeUndefined();
  });

  it("takes a positional root", () => {
    expect(runOpts(["apps/web"]).root).toBe("apps/web");
  });

  it("tolerates the `scan` subcommand", () => {
    const opts = runOpts(["scan", "proj"]);
    expect(opts.root).toBe("proj");
    expect(opts.format).toBe("json");
    expect(opts.failOn).toBeUndefined();
  });

  it("parses --format both with space and with equals", () => {
    expect(runOpts(["--format", "sarif"]).format).toBe("sarif");
    expect(runOpts(["--format=sarif"]).format).toBe("sarif");
  });

  it("parses --fail-on both with space and with equals", () => {
    expect(runOpts(["--fail-on", "high"]).failOn).toBe("high");
    expect(runOpts(["--fail-on=low"]).failOn).toBe("low");
    expect(runOpts(["--fail-on", "critical"]).failOn).toBe("critical");
  });

  it("recognizes help and version", () => {
    expect(parseArgs(["--help"]).kind).toBe("help");
    expect(parseArgs(["-h"]).kind).toBe("help");
    expect(parseArgs(["--version"]).kind).toBe("version");
  });

  it("flags an unknown option", () => {
    const parsed = parseArgs(["--wat"]);
    expect(parsed.kind).toBe("usageError");
  });

  it("flags an invalid --format value", () => {
    expect(parseArgs(["--format", "xml"]).kind).toBe("usageError");
  });

  it("flags an invalid --fail-on value", () => {
    expect(parseArgs(["--fail-on", "urgent"]).kind).toBe("usageError");
    expect(parseArgs(["--fail-on", "Critical"]).kind).toBe("usageError");
  });

  it("flags a missing option value", () => {
    expect(parseArgs(["--format"]).kind).toBe("usageError");
    expect(parseArgs(["--format="]).kind).toBe("usageError");
  });

  it("flags a second positional argument", () => {
    expect(parseArgs(["a", "b"]).kind).toBe("usageError");
  });

  it("parses --format text", () => {
    expect(runOpts(["--format", "text"]).format).toBe("text");
    expect(runOpts(["--format=text"]).format).toBe("text");
  });

  it("flags an invalid --format value including near-misses", () => {
    expect(parseArgs(["--format", "txt"]).kind).toBe("usageError");
    expect(parseArgs(["--format", "TEXT"]).kind).toBe("usageError");
  });

  it("parses --output, --baseline, --update-baseline and --config", () => {
    const opts = runOpts([
      "--output",
      "report.txt",
      "--baseline",
      "base.json",
      "--config",
      "cfg.json",
    ]);
    expect(opts.output).toBe("report.txt");
    expect(opts.baseline).toBe("base.json");
    expect(opts.config).toBe("cfg.json");
    expect(runOpts(["--update-baseline", "b.json"]).updateBaseline).toBe("b.json");
    expect(runOpts(["--output=r.txt"]).output).toBe("r.txt");
  });

  it("rejects --baseline together with --update-baseline", () => {
    expect(parseArgs(["--baseline", "a.json", "--update-baseline", "b.json"]).kind).toBe(
      "usageError",
    );
  });
});
