import { parse } from "libpg-query";
import type { ScanResult, ScannedFile } from "./types";
import { scanWith } from "./orchestrate";

// The Node/CLI engine entry. It binds the shared scan core to the real Postgres
// parser and keeps the exact `runScan(files)` shape the CLI and tests use. The
// browser does not import this file — its Worker imports ./orchestrate directly and
// supplies a WASM parser — so the Node-only `libpg-query` binding stays out of the
// web bundle.
export async function runScan(files: ScannedFile[]): Promise<ScanResult> {
  return scanWith(files, parse);
}

export { scanWith } from "./orchestrate";
export * from "./types";
