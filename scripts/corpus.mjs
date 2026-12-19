#!/usr/bin/env node
// Golden-corpus check: downloads each pinned project from corpus/manifest.json,
// scans it with the built CLI (dist/cli/bin.js), and diffs the normalized
// findings against corpus/expected/<name>.json.
//
//   node scripts/corpus.mjs           # verify — exit 1 on any diff
//   node scripts/corpus.mjs --update  # regenerate expected snapshots
//
// Requires `pnpm build:cli` first. This hits the network (codeload tarballs),
// so it is a manual/periodic check — CI runs the in-repo fixtures instead.
// Findings are normalized to {ruleId, severity, file, object} so line shifts
// and evidence wording don't churn the snapshots; rule, severity, location
// file, and object identity are what must stay stable. The snapshot also pins
// `complete` and the parse-failure count — an incomplete real-world scan is a
// first-class signal, not noise.

import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync, mkdirSync, existsSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const MANIFEST = JSON.parse(readFileSync(join(ROOT, "corpus/manifest.json"), "utf8"));
const EXPECTED_DIR = join(ROOT, "corpus/expected");
const CLI = join(ROOT, "dist/cli/bin.js");
const UPDATE = process.argv.includes("--update");

if (!existsSync(CLI)) {
  console.error("dist/cli/bin.js not found — run `pnpm build:cli` first.");
  process.exit(2);
}

function normalize(report) {
  return {
    complete: report.complete === true,
    parseFailures: (report.parseFailures ?? []).length,
    findings: (report.findings ?? [])
      .map((f) => ({ ruleId: f.ruleId, severity: f.severity, file: f.file, object: f.object }))
      .sort((a, b) =>
        a.ruleId.localeCompare(b.ruleId) ||
        a.file.localeCompare(b.file) ||
        String(a.object).localeCompare(String(b.object)) ||
        a.severity.localeCompare(b.severity),
      ),
  };
}

function key(f) {
  return `${f.ruleId}|${f.severity}|${f.file}|${f.object}`;
}

let failures = 0;
const tmp = mkdtempSync(join(tmpdir(), "supa-scan-corpus-"));

try {
  for (const project of MANIFEST.projects) {
    const tarball = join(tmp, `${project.name}.tar.gz`);
    const dest = join(tmp, project.name);
    mkdirSync(dest, { recursive: true });

    process.stdout.write(`== ${project.name} (${project.repo}@${project.sha.slice(0, 8)}) ... `);
    execFileSync(
      "curl",
      ["-sfL", `https://codeload.github.com/${project.repo}/tar.gz/${project.sha}`, "-o", tarball],
      { stdio: ["ignore", "ignore", "inherit"] },
    );
    execFileSync("tar", ["-xzf", tarball, "-C", dest, "--strip-components=1"]);

    let report;
    try {
      const out = execFileSync("node", [CLI, dest, "--format", "json"], {
        encoding: "utf8",
        maxBuffer: 64 * 1024 * 1024,
      });
      report = JSON.parse(out);
    } catch (error) {
      // Exit 1 (findings) is expected; the JSON is still on stdout. execFileSync
      // throws on non-zero exit but keeps stdout on error.stdout.
      const stdout = error.stdout?.toString() ?? "";
      try {
        report = JSON.parse(stdout);
      } catch {
        console.log(`SCAN ERROR (exit ${error.status}): ${stdout.slice(0, 200)}`);
        failures++;
        continue;
      }
    }

    const actual = normalize(report);
    const expectedPath = join(EXPECTED_DIR, `${project.name}.json`);

    if (UPDATE) {
      mkdirSync(EXPECTED_DIR, { recursive: true });
      writeFileSync(expectedPath, JSON.stringify(actual, null, 2) + "\n");
      console.log(
        `${actual.findings.length} findings${actual.complete ? "" : `, INCOMPLETE (${actual.parseFailures} parse failures)`} (snapshot written)`,
      );
      continue;
    }

    if (!existsSync(expectedPath)) {
      console.log(`NO SNAPSHOT — run with --update (${actual.findings.length} findings found)`);
      failures++;
      continue;
    }
    const expected = JSON.parse(readFileSync(expectedPath, "utf8"));
    const metaDiff =
      expected.complete !== actual.complete || expected.parseFailures !== actual.parseFailures;
    const expectedKeys = new Set(expected.findings.map(key));
    const actualKeys = new Set(actual.findings.map(key));
    const missing = expected.findings.filter((f) => !actualKeys.has(key(f)));
    const added = actual.findings.filter((f) => !expectedKeys.has(key(f)));

    if (!metaDiff && missing.length === 0 && added.length === 0) {
      console.log(
        `OK — ${actual.findings.length} findings${actual.complete ? "" : `, incomplete (${actual.parseFailures} parse failures)`}`,
      );
    } else {
      failures++;
      console.log(
        `DIFF — expected ${expected.findings.length} findings (complete=${expected.complete}), got ${actual.findings.length} (complete=${actual.complete})`,
      );
      if (metaDiff) {
        console.log(
          `  ! completeness changed: complete ${expected.complete}→${actual.complete}, parseFailures ${expected.parseFailures}→${actual.parseFailures}`,
        );
      }
      for (const f of missing) console.log(`  - missing: ${key(f)}`);
      for (const f of added) console.log(`  + added:   ${key(f)}`);
    }
  }
} finally {
  rmSync(tmp, { recursive: true, force: true });
}

process.exit(failures === 0 ? 0 : 1);
