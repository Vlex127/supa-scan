"use client";

import { useCallback, useMemo, useRef, useState, type DragEvent, type ReactNode } from "react";
import Link from "next/link";
import type { ScanResult, ScannedFile, Severity } from "../lib/scanner/types";
import { SEVERITY_STYLE } from "./severity-style";
import { RULE_METADATA, documentedRuleIds, implementedRuleIds } from "../lib/scanner/rule-metadata";
import { DEFAULT_CAPS } from "../lib/scanner/caps";
import {
  collectBrowserFiles,
  filesFromDataTransfer,
  toBrowserFiles,
  type BrowserFile,
  type WebCollection,
} from "../web/collect";
import {
  EMPTY_FILTER,
  ReportError,
  distinctRuleIds,
  filterFindings,
  groupByFile,
  parseReport,
  severityCounts,
  viewFromScanResult,
  type ReportFilter,
  type ReportView,
  type ViewFinding,
} from "../web/report-view";
import { formatJson, toSarif, type ScanReport } from "../cli/output";
import { buildScanReport, downloadText, reportFilename } from "../web/exports";
import { toMarkdown } from "../web/markdown";

// Hard time limit for a scan. If the parser or a large input hangs, the worker is
// terminated and the result is reported as incomplete rather than freezing the tab.
const SCAN_TIMEOUT_MS = 30_000;

const SAMPLE_SQL = `create table public.todos (
  id bigint generated always as identity primary key,
  title text,
  body text,
  user_id uuid references auth.users (id)
);

create policy "todos are public"
  on public.todos for insert
  to public
  with check (true);

create view public.active_todos as
  select id, title from public.todos;

create or replace function public.summarize()
  returns bigint
  language sql
  security definer
as $$
  select count(*) from public.todos;
$$;`;

type Mode = "scan" | "report";

// The panel below renders a single normalized `ReportView`, whether it came from a
// live in-browser scan or a report file the CLI produced. The two input paths only
// differ in how they populate that view (and the file-count caption).
export default function ScanPage() {
  const [mode, setMode] = useState<Mode>("scan");
  const [sql, setSql] = useState("");
  const [scanning, setScanning] = useState(false);
  const [status, setStatus] = useState("");
  const [view, setView] = useState<ReportView | null>(null);
  const [error, setError] = useState<string | null>(null);
  // Scan-only caption ("across N scanned files"); null for a loaded report.
  const [scannedFiles, setScannedFiles] = useState<number | null>(null);
  const [filter, setFilter] = useState<ReportFilter>(EMPTY_FILTER);
  // The authoritative CLI-shaped report for a LIVE scan (source of JSON/SARIF
  // exports, byte-identical to the CLI). null for a loaded report — you already
  // hold that file, and re-serializing a loaded SARIF would be lossy.
  const [report, setReport] = useState<ScanReport | null>(null);
  const workerRef = useRef<Worker | null>(null);

  const switchMode = useCallback((next: Mode) => {
    if (next === mode) return;
    workerRef.current?.terminate();
    setMode(next);
    setView(null);
    setError(null);
    setScannedFiles(null);
    setFilter(EMPTY_FILTER);
    setReport(null);
    setScanning(false);
    setStatus("");
  }, [mode]);

  // Run a set of already-collected files through the engine in a Worker. A dropped
  // folder passes its collection so skipped-file tallies fold into the result; pasted
  // SQL has none. Everything stays in memory — files never leave the browser.
  const submitFiles = useCallback((files: ScannedFile[], collection?: WebCollection) => {
    workerRef.current?.terminate();
    const worker = new Worker(new URL("../web/scan.worker.ts", import.meta.url), {
      type: "module",
    });
    workerRef.current = worker;
    setScanning(true);
    setStatus("Scanning…");
    setError(null);

    const timer = setTimeout(() => {
      worker.terminate();
      setScanning(false);
      setStatus("");
      setError("Scan timed out after 30s; the input may be too large.");
    }, SCAN_TIMEOUT_MS);

    worker.onmessage = (event: MessageEvent<
      | { id: number; ok: true; result: ScanResult }
      | { id: number; ok: false; error: string }
    >) => {
      clearTimeout(timer);
      setScanning(false);
      setStatus("");
      const msg = event.data;
      if (msg.ok) {
        setView(viewFromScanResult(msg.result, collection));
        setReport(buildScanReport(msg.result, collection));
        setScannedFiles(files.length);
        setFilter(EMPTY_FILTER);
      } else {
        setReport(null);
        setError(msg.error);
      }
      worker.terminate();
    };

    worker.onerror = (event) => {
      clearTimeout(timer);
      setScanning(false);
      setStatus("");
      setError(event.message || "The scan worker failed to load.");
      worker.terminate();
    };

    worker.postMessage({ id: 1, files });
  }, []);

  const scanPastedSql = useCallback(() => {
    // Named like a migration so the engine parses it and builds schema state —
    // a bare input.sql is never parsed and would report a vacuous clean scan.
    submitFiles([{ path: "supabase/migrations/0000_pasted.sql", content: sql }]);
  }, [sql, submitFiles]);

  // Collect scannable files client-side (scope + caps, reading nothing it would
  // drop), then scan the survivors. Incomplete input (a dropped scannable file) is
  // carried through the collection so the banner can list the reasons.
  const scanFiles = useCallback(
    async (inputs: BrowserFile[]) => {
      if (inputs.length === 0) {
        setError("No files were provided.");
        return;
      }
      setScanning(true);
      setStatus("Reading files…");
      let collection: WebCollection;
      try {
        collection = await collectBrowserFiles(inputs);
      } catch {
        setScanning(false);
        setStatus("");
        setError("Could not read the selected files.");
        return;
      }
      setScanning(false);
      setStatus("");
      if (collection.files.length === 0) {
        // Nothing scannable — surface the (possibly incomplete) result anyway.
        const emptyResult = { complete: true, findings: [], parseFailures: [] };
        setView(viewFromScanResult(emptyResult, collection));
        setReport(buildScanReport(emptyResult, collection));
        setScannedFiles(0);
        setFilter(EMPTY_FILTER);
        return;
      }
      submitFiles(collection.files, collection);
    },
    [submitFiles],
  );

  const openReport = useCallback(async (file: File) => {
    setError(null);
    try {
      // Read entirely client-side; the bytes never leave the browser (see CSP
      // connect-src 'self'). text() decodes without any upload or network fetch.
      const text = await file.text();
      setView(parseReport(text));
      // A loaded report is already a file; no browser ScanReport to re-export as
      // JSON/SARIF (a round-trip through the normalized view would be lossy).
      setReport(null);
      setScannedFiles(null);
      setFilter(EMPTY_FILTER);
    } catch (err) {
      setView(null);
      setReport(null);
      setError(err instanceof ReportError ? err.message : "Could not read that file.");
    }
  }, []);

  return (
    <div className="flex min-h-full flex-col">
      <Header />
      <main className="mx-auto flex w-full max-w-6xl flex-1 flex-col gap-10 px-6 pb-16 pt-12">
        <Hero />
        <div className="grid gap-8 lg:grid-cols-[1.4fr_1fr]">
          <div className="flex flex-col gap-6">
            <ModeTabs mode={mode} onChange={switchMode} />
            {mode === "scan" ? (
              <ScanCard
                sql={sql}
                setSql={setSql}
                onScanSql={scanPastedSql}
                onPickFiles={(list) => {
                  if (list) void scanFiles(toBrowserFiles(Array.from(list)));
                }}
                onDrop={(event) => {
                  event.preventDefault();
                  void filesFromDataTransfer(event.dataTransfer)
                    .then(scanFiles)
                    .catch(() => setError("Could not read the dropped files."));
                }}
                busy={scanning}
                status={status}
                sqlDisabled={scanning || sql.trim() === ""}
              />
            ) : (
              <ReportCard onOpen={openReport} />
            )}
            <ReportPanel view={view} error={error} scannedFiles={scannedFiles} filter={filter} setFilter={setFilter} />
            {view && <ExportBar view={view} report={report} />}
          </div>
          <aside className="flex flex-col gap-4">
            <PrivacyNote mode={mode} />
            <WhatItChecks />
            <Limitations />
          </aside>
        </div>
      </main>
      <SiteFooter />
    </div>
  );
}

function ShieldIcon({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className={className} aria-hidden>
      <path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z" />
      <path d="m9 12 2 2 4-4" />
    </svg>
  );
}

function GithubIcon({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" fill="currentColor" className={className} aria-hidden>
      <path d="M12 .5C5.65.5.5 5.65.5 12c0 5.08 3.29 9.39 7.86 10.91.58.11.79-.25.79-.55v-2.15c-3.2.7-3.87-1.36-3.87-1.36-.52-1.33-1.28-1.68-1.28-1.68-1.04-.71.08-.7.08-.7 1.15.08 1.76 1.19 1.76 1.19 1.03 1.75 2.69 1.25 3.34.95.11-.74.4-1.25.72-1.53-2.55-.29-5.24-1.28-5.24-5.68 0-1.26.45-2.28 1.19-3.09-.12-.29-.52-1.46.11-3.05 0 0 .97-.31 3.18 1.18a11.1 11.1 0 0 1 5.79 0c2.21-1.49 3.18-1.18 3.18-1.18.63 1.59.23 2.76.11 3.05.74.81 1.19 1.83 1.19 3.09 0 4.41-2.7 5.38-5.26 5.67.41.36.78 1.05.78 2.13v3.16c0 .31.21.67.8.55A11.51 11.51 0 0 0 23.5 12C23.5 5.65 18.35.5 12 .5Z" />
    </svg>
  );
}

function Header() {
  return (
    <header className="sticky top-0 z-10 border-b border-border bg-background/80 backdrop-blur">
      <div className="mx-auto flex h-14 max-w-6xl items-center justify-between px-6">
        <Link href="/" className="flex items-center gap-2 font-semibold tracking-tight">
          <ShieldIcon className="h-5 w-5" />
          supa-scan
        </Link>
        <nav className="flex items-center gap-1">
          <Badge>Runs in your browser</Badge>
          <a
            href="https://github.com/Vlex127/supa-scan"
            target="_blank"
            rel="noreferrer"
            className="ml-1 inline-flex h-8 items-center gap-1.5 rounded-md px-3 text-sm font-medium text-muted-foreground transition-colors hover:bg-accent hover:text-foreground"
          >
            <GithubIcon className="h-4 w-4" />
            GitHub
          </a>
        </nav>
      </div>
    </header>
  );
}

function Badge({ children }: { children: ReactNode }) {
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full border border-border bg-muted px-2.5 py-0.5 text-xs font-medium text-muted-foreground">
      {children}
    </span>
  );
}

function Hero() {
  return (
    <section className="flex flex-col items-start gap-5">
      <Badge>Static security scanner for Supabase</Badge>
      <h1 className="max-w-2xl text-4xl font-semibold leading-tight tracking-tight sm:text-5xl">
        Find Supabase security misconfigurations before they ship.
      </h1>
      <p className="max-w-2xl text-base leading-7 text-muted-foreground">
        supa-scan parses your SQL with the real PostgreSQL parser, replays migrations in
        order to build the final schema state, and checks a fixed set of rules — missing
        row-level security, permissive policies, views that bypass RLS,{" "}
        <code className="rounded bg-muted px-1 py-0.5 font-mono text-[0.85em]">SECURITY DEFINER</code>{" "}
        functions, and leaked{" "}
        <code className="rounded bg-muted px-1 py-0.5 font-mono text-[0.85em]">service_role</code>{" "}
        keys. Same engine as the CLI, the GitHub Action, and the MCP server. Nothing is uploaded.
      </p>
      <div className="flex flex-wrap gap-2">
        <a
          href="#scanner"
          className="inline-flex h-9 items-center rounded-md bg-primary px-4 text-sm font-medium text-primary-foreground transition-colors hover:bg-primary/90"
        >
          Scan now
        </a>
        <Link
          href="/rules"
          className="inline-flex h-9 items-center rounded-md border border-input bg-background px-4 text-sm font-medium transition-colors hover:bg-accent"
        >
          Rules reference
        </Link>
      </div>
    </section>
  );
}

function ModeTabs({ mode, onChange }: { mode: Mode; onChange: (next: Mode) => void }) {
  return (
    <div
      role="tablist"
      aria-label="Input mode"
      className="inline-flex w-fit items-center rounded-lg border border-border bg-muted p-1"
    >
      {(["scan", "report"] as const).map((value) => (
        <button
          key={value}
          role="tab"
          type="button"
          aria-selected={mode === value}
          onClick={() => onChange(value)}
          className={`rounded-md px-3 py-1.5 text-sm font-medium outline-none transition-colors focus-visible:ring-2 focus-visible:ring-ring ${
            mode === value
              ? "bg-background text-foreground shadow-sm"
              : "text-muted-foreground hover:text-foreground"
          }`}
        >
          {value === "scan" ? "Scan in browser" : "Open a report"}
        </button>
      ))}
    </div>
  );
}

function PrivacyNote({ mode }: { mode: Mode }) {
  return (
    <section className="rounded-xl border border-border bg-card p-5 text-sm shadow-sm">
      <div className="flex items-center gap-2">
        <ShieldIcon className="h-4 w-4 text-muted-foreground" />
        <h2 className="font-semibold">Your code never leaves your browser</h2>
      </div>
      <p className="mt-2 leading-6 text-muted-foreground">
        {mode === "scan" ? (
          <>
            The scan runs in a Web Worker against a copy of the parser compiled to
            WebAssembly. There is no server, no upload, and no storage of what you scan.
          </>
        ) : (
          <>
            The report file is read in memory by this page and rendered — it is never
            uploaded, and nothing about your findings is stored.
          </>
        )}
      </p>
      <p className="mt-2 leading-6 text-muted-foreground">
        Verify it: open DevTools → Network, clear it, then act. You will see the page&apos;s
        own files load once, and{" "}
        <span className="font-medium text-foreground">nothing after that</span> — no
        request ever carries your SQL.
      </p>
    </section>
  );
}

const CAPS_NOTE = `Up to ${DEFAULT_CAPS.maxFiles.toLocaleString("en-US")} files · ${
  DEFAULT_CAPS.maxFileSizeBytes / 1024 / 1024
} MiB each. node_modules, .git, .next, vendored and binary files are skipped.`;

const inputClass =
  "w-full rounded-md border border-input bg-transparent px-3 py-2 text-sm outline-none transition-colors placeholder:text-muted-foreground focus-visible:ring-2 focus-visible:ring-ring";

const primaryButton =
  "inline-flex h-9 items-center justify-center rounded-md bg-primary px-4 text-sm font-medium text-primary-foreground transition-colors hover:bg-primary/90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-background disabled:pointer-events-none disabled:opacity-50";

const outlineButton =
  "inline-flex h-9 items-center justify-center rounded-md border border-input bg-background px-4 text-sm font-medium transition-colors hover:bg-accent focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-background disabled:pointer-events-none disabled:opacity-50";

const ghostButton =
  "inline-flex h-9 items-center justify-center rounded-md px-3 text-sm font-medium text-muted-foreground transition-colors hover:bg-accent hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring";

function ScanCard({
  sql,
  setSql,
  onScanSql,
  onPickFiles,
  onDrop,
  busy,
  status,
  sqlDisabled,
}: {
  sql: string;
  setSql: (value: string) => void;
  onScanSql: () => void;
  onPickFiles: (files: FileList | null) => void;
  onDrop: (event: DragEvent) => void;
  busy: boolean;
  status: string;
  sqlDisabled: boolean;
}) {
  const folderRef = useRef<HTMLInputElement>(null);
  const filesRef = useRef<HTMLInputElement>(null);
  return (
    <section
      id="scanner"
      className="flex scroll-mt-20 flex-col gap-5 rounded-xl border border-border bg-card p-5 shadow-sm"
    >
      <div className="flex flex-col gap-2">
        <label htmlFor="sql" className="text-sm font-medium">
          Paste migrations / SQL
        </label>
        <textarea
          id="sql"
          value={sql}
          onChange={(event) => setSql(event.target.value)}
          spellCheck={false}
          rows={12}
          className={`${inputClass} resize-y font-mono text-xs leading-5`}
          placeholder="create table public.todos (…);"
        />
        <div className="flex flex-wrap gap-2">
          <button type="button" onClick={onScanSql} disabled={sqlDisabled} className={primaryButton}>
            {busy && status === "Scanning…" ? "Scanning…" : "Scan SQL"}
          </button>
          <button
            type="button"
            onClick={() => setSql(SAMPLE_SQL)}
            className={outlineButton}
          >
            Load a deliberately unsafe example
          </button>
          {sql !== "" && (
            <button type="button" onClick={() => setSql("")} className={ghostButton}>
              Clear
            </button>
          )}
        </div>
      </div>

      <div className="border-t border-border pt-5">
        <div
          onDragOver={(event) => event.preventDefault()}
          onDrop={onDrop}
          className="flex flex-col items-center gap-3 rounded-lg border border-dashed border-input px-4 py-8 text-center transition-colors hover:bg-accent/50"
        >
          <p className="text-sm font-medium">Drag a folder or files here</p>
          <p className="text-xs leading-5 text-muted-foreground">{CAPS_NOTE}</p>
          <div className="flex flex-wrap justify-center gap-2">
            <button type="button" onClick={() => folderRef.current?.click()} className={primaryButton}>
              Choose a folder
            </button>
            <button type="button" onClick={() => filesRef.current?.click()} className={outlineButton}>
              Choose files
            </button>
          </div>
          {busy && <p className="text-xs font-medium text-foreground">{status}</p>}
          {/* Hidden, script-triggered pickers. webkitdirectory is set imperatively to
              sidestep a non-standard JSX attribute; the visible buttons above drive them. */}
          <input
            ref={(el) => {
              folderRef.current = el;
              if (el) {
                el.setAttribute("webkitdirectory", "");
                el.setAttribute("directory", "");
              }
            }}
            type="file"
            multiple
            className="hidden"
            onChange={(event) => onPickFiles(event.target.files)}
          />
          <input
            ref={filesRef}
            type="file"
            multiple
            className="hidden"
            onChange={(event) => onPickFiles(event.target.files)}
          />
        </div>
      </div>
    </section>
  );
}


function ReportCard({ onOpen }: { onOpen: (file: File) => Promise<void> }) {
  const inputRef = useRef<HTMLInputElement>(null);
  return (
    <section className="flex flex-col gap-3 rounded-xl border border-border bg-card p-5 shadow-sm">
      <label htmlFor="report" className="text-sm font-medium">
        supa-scan report (.json or .sarif)
      </label>
      <p className="text-xs leading-5 text-muted-foreground">
        Produce one with the CLI:{" "}
        <code className="rounded bg-muted px-1 py-0.5 font-mono text-[0.9em]">supa-scan --format json &gt; report.json</code>{" "}
        or{" "}
        <code className="rounded bg-muted px-1 py-0.5 font-mono text-[0.9em]">--format sarif</code>. Choose the file to
        view it here — it stays on your machine.
      </p>
      <input
        id="report"
        ref={inputRef}
        type="file"
        accept=".json,.sarif,application/json"
        className="block w-full text-sm outline-none file:mr-3 file:h-9 file:rounded-md file:border file:border-input file:bg-background file:px-4 file:text-sm file:font-medium file:text-foreground hover:file:bg-accent"
        onChange={(event) => {
          const file = event.target.files?.[0];
          if (file) void onOpen(file);
        }}
      />
      <button type="button" onClick={() => inputRef.current?.click()} className={`${outlineButton} w-fit`}>
        Choose a report
      </button>
    </section>
  );
}

function ReportPanel({
  view,
  error,
  scannedFiles,
  filter,
  setFilter,
}: {
  view: ReportView | null;
  error: string | null;
  scannedFiles: number | null;
  filter: ReportFilter;
  setFilter: (next: ReportFilter) => void;
}) {
  const shown = useMemo(
    () => (view ? filterFindings(view.findings, filter) : []),
    [view, filter],
  );
  const byFile = useMemo(() => groupByFile(shown), [shown]);
  const allSeverities = useMemo(() => (view ? severityCounts(view.findings) : []), [view]);
  const allRules = useMemo(() => (view ? distinctRuleIds(view.findings) : []), [view]);

  return (
    <section className="flex flex-col gap-4" aria-live="polite">
      {error && (
        <p className="rounded-md border border-destructive/40 bg-destructive/10 p-3 text-sm text-destructive">
          {error}
        </p>
      )}

      {!view && !error && (
        <p className="text-sm text-muted-foreground">
          Results appear here. Nothing is sent anywhere.
        </p>
      )}

      {view && (
        <>
          {!view.complete && (
            <div className="flex flex-col gap-2">
              <p className="rounded-md border border-amber-300 bg-amber-50 p-3 text-sm text-amber-900 dark:border-amber-800 dark:bg-amber-950 dark:text-amber-200">
                <span className="font-semibold">Incomplete.</span>{" "}
                {view.parseFailures.length > 0
                  ? "Some SQL could not be parsed, so it was not analyzed. A clean result here does not mean a clean project."
                  : "The scan did not finish successfully. A clean result here does not mean a clean project."}
              </p>
              {view.notes.length > 0 && (
                <ul className="flex flex-col gap-1 rounded-md border border-border bg-card p-3 text-xs text-muted-foreground">
                  {view.notes.map((note, i) => (
                    <li key={i} className="overflow-x-auto whitespace-pre-wrap break-words font-mono">
                      {note}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}

          <div className="flex flex-wrap items-center gap-2">
            <span className="text-sm font-medium">
              {view.findings.length === 0
                ? "No findings"
                : `${shown.length} of ${view.findings.length} finding${view.findings.length === 1 ? "" : "s"}`}
            </span>
            {scannedFiles !== null && (
              <span className="text-sm text-muted-foreground">
                across {scannedFiles} scanned file{scannedFiles === 1 ? "" : "s"}
              </span>
            )}
            {view.source !== "scan" && (
              <span className="text-sm text-muted-foreground">loaded from report</span>
            )}
            {allSeverities.map(({ severity, n }) => (
              <span
                key={severity}
                className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium ${SEVERITY_STYLE[severity].chip}`}
              >
                <span className={`h-2 w-2 rounded-full ${SEVERITY_STYLE[severity].dot}`} aria-hidden />
                {SEVERITY_STYLE[severity].label} · {n}
              </span>
            ))}
          </div>

          {view.findings.length > 0 && (
            <FilterBar filter={filter} setFilter={setFilter} severities={allSeverities.map((s) => s.severity)} rules={allRules} />
          )}

          {view.findings.length === 0 ? (
            <p className="rounded-lg border border-border bg-card p-4 text-sm text-muted-foreground">
              Nothing flagged. This reflects only the files in this result.
            </p>
          ) : byFile.length === 0 ? (
            <p className="text-sm text-muted-foreground">No findings match the current filters.</p>
          ) : (
            <div className="flex flex-col gap-5">
              {byFile.map(([file, findings]) => (
                <div key={file} className="flex flex-col gap-2">
                  <h3 className="overflow-x-auto whitespace-nowrap font-mono text-xs text-muted-foreground">
                    {file}
                  </h3>
                  {findings.map((finding, index) => (
                    <FindingRow key={`${finding.ruleId}-${index}`} finding={finding} />
                  ))}
                </div>
              ))}
            </div>
          )}

          {view.parseFailures.length > 0 && (
            <ul className="flex flex-col gap-1 border-t border-border pt-3 text-xs text-muted-foreground">
              {view.parseFailures.map((failure, index) => (
                <li key={index} className="overflow-x-auto whitespace-nowrap font-mono">
                  could not parse {failure.file}:{failure.line} ({failure.category})
                </li>
              ))}
            </ul>
          )}
        </>
      )}
    </section>
  );
}

function isFilterEmpty(filter: ReportFilter): boolean {
  return filter.severities.length === 0 && filter.ruleIds.length === 0 && filter.query === "";
}

function ExportBar({ view, report }: { view: ReportView; report: ScanReport | null }) {
  const save = (text: string, ext: "json" | "sarif" | "md", mime: string) =>
    downloadText(reportFilename(ext), text, mime);
  return (
    <section className="flex flex-wrap items-center gap-2 rounded-xl border border-border bg-card p-4 shadow-sm">
      <span className="text-sm font-medium">Download report</span>
      {report ? (
        <>
          <ExportButton onClick={() => save(formatJson(report), "json", "application/json")}>JSON</ExportButton>
          <ExportButton onClick={() => save(toSarif(report), "sarif", "application/json")}>SARIF</ExportButton>
        </>
      ) : (
        <span className="text-xs text-muted-foreground" title="This report was loaded from a file you already have; JSON/SARIF download applies to a browser scan.">
          JSON/SARIF are for browser scans
        </span>
      )}
      <ExportButton onClick={() => save(toMarkdown(view), "md", "text/markdown")}>Markdown</ExportButton>
    </section>
  );
}

function ExportButton({ onClick, children }: { onClick: () => void; children: ReactNode }) {
  return (
    <button type="button" onClick={onClick} className={outlineButton}>
      {children}
    </button>
  );
}

function FilterBar({
  filter,
  setFilter,
  severities,
  rules,
}: {
  filter: ReportFilter;
  setFilter: (next: ReportFilter) => void;
  severities: Severity[];
  rules: string[];
}) {
  const toggleSeverity = (value: Severity) =>
    setFilter({
      ...filter,
      severities: filter.severities.includes(value)
        ? filter.severities.filter((s) => s !== value)
        : [...filter.severities, value],
    });
  const toggleRule = (value: string) =>
    setFilter({
      ...filter,
      ruleIds: filter.ruleIds.includes(value)
        ? filter.ruleIds.filter((r) => r !== value)
        : [...filter.ruleIds, value],
    });

  return (
    <div className="flex flex-col gap-3 rounded-xl border border-border bg-card p-4 shadow-sm">
      <input
        type="search"
        value={filter.query}
        onChange={(event) => setFilter({ ...filter, query: event.target.value })}
        placeholder="Filter by file path…"
        aria-label="Filter findings by file path"
        className={inputClass}
      />
      <div className="flex flex-wrap gap-1.5">
        {severities.map((severity) => (
          <Toggle
            key={severity}
            active={filter.severities.includes(severity)}
            onClick={() => toggleSeverity(severity)}
          >
            <span className={`h-2 w-2 rounded-full ${SEVERITY_STYLE[severity].dot}`} aria-hidden />
            {SEVERITY_STYLE[severity].label}
          </Toggle>
        ))}
      </div>
      {rules.length > 1 && (
        <div className="flex flex-wrap gap-1.5">
          {rules.map((rule) => (
            <Toggle key={rule} active={filter.ruleIds.includes(rule)} onClick={() => toggleRule(rule)}>
              <span className="font-mono text-xs">{rule}</span>
            </Toggle>
          ))}
        </div>
      )}
      {!isFilterEmpty(filter) && (
        <button
          type="button"
          onClick={() => setFilter(EMPTY_FILTER)}
          className="w-fit text-xs font-medium text-muted-foreground underline-offset-4 outline-none hover:text-foreground hover:underline focus-visible:ring-2 focus-visible:ring-ring"
        >
          Clear filters
        </button>
      )}
    </div>
  );
}

function Toggle({
  active,
  onClick,
  children,
}: {
  active: boolean;
  onClick: () => void;
  children: ReactNode;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      aria-pressed={active}
      className={`inline-flex h-7 items-center gap-1.5 rounded-full border px-2.5 text-xs font-medium outline-none transition-colors focus-visible:ring-2 focus-visible:ring-ring ${
        active
          ? "border-foreground/20 bg-accent text-foreground"
          : "border-border bg-background text-muted-foreground hover:bg-accent hover:text-foreground"
      }`}
    >
      {children}
    </button>
  );
}

function FindingRow({ finding }: { finding: ViewFinding }) {
  const style = SEVERITY_STYLE[finding.severity];
  return (
    <article className="rounded-xl border border-border bg-card p-4 shadow-sm">
      <div className="flex flex-wrap items-center gap-2">
        <span className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-xs font-medium ${style.chip}`}>
          <span className={`h-2 w-2 rounded-full ${style.dot}`} aria-hidden />
          {style.label}
        </span>
        <span className="font-mono text-xs">{finding.ruleId}</span>
        {finding.object && <span className="font-mono text-xs text-muted-foreground">{finding.object}</span>}
        <span className="ml-auto font-mono text-xs text-muted-foreground">line {finding.line}</span>
      </div>
      {finding.evidence && (
        <p className="mt-2 overflow-x-auto whitespace-pre-wrap break-words rounded-md bg-muted p-2 font-mono text-xs text-foreground/80">
          {finding.evidence}
        </p>
      )}
      {finding.remediation && (
        <p className="mt-2 text-sm leading-6 text-muted-foreground">
          {finding.remediation}
        </p>
      )}
    </article>
  );
}

function WhatItChecks() {
  const rules = useMemo(() => implementedRuleIds().map((id) => RULE_METADATA[id]), []);
  const documented = useMemo(() => new Set<string>(documentedRuleIds()), []);
  return (
    <section className="rounded-xl border border-border bg-card p-5 shadow-sm">
      <div className="flex items-baseline justify-between gap-3">
        <h2 className="text-sm font-semibold">What it checks</h2>
        <Link
          href="/rules"
          className="text-xs font-medium text-muted-foreground underline-offset-4 outline-none hover:text-foreground hover:underline focus-visible:ring-2 focus-visible:ring-ring"
        >
          Full reference →
        </Link>
      </div>
      <ul className="mt-3 flex flex-col gap-3">
        {rules.map((rule) => {
          const named = (
            <span className="text-sm font-medium">{rule.name}</span>
          );
          return (
            <li key={rule.id}>
              <div className="flex items-center gap-2">
                <span
                  className={`h-2 w-2 rounded-full ${SEVERITY_STYLE[rule.defaultSeverity].dot}`}
                  aria-hidden
                />
                {documented.has(rule.id) ? (
                  <Link
                    href={`/rules/${rule.id}`}
                    className="rounded outline-none hover:underline focus-visible:ring-2 focus-visible:ring-ring"
                  >
                    {named}
                  </Link>
                ) : (
                  named
                )}
              </div>
              <p className="mt-0.5 pl-4 text-xs leading-5 text-muted-foreground">
                {rule.shortDescription}
              </p>
            </li>
          );
        })}
      </ul>
    </section>
  );
}

function Limitations() {
  return (
    <section className="rounded-xl border border-border bg-card p-5 text-xs leading-6 shadow-sm">
      <h2 className="text-sm font-semibold">Limits</h2>
      <p className="mt-2 text-muted-foreground">
        This is static analysis of the SQL and source you paste in. It only sees schema
        from migration/declarative files — changes made in the Supabase dashboard or
        out-of-band are invisible. It complements, not replaces, Supabase&apos;s live
        Security Advisor.
      </p>
    </section>
  );
}

function SiteFooter() {
  return (
    <footer className="border-t border-border">
      <div className="mx-auto flex max-w-6xl flex-wrap items-center gap-x-6 gap-y-2 px-6 py-6 text-sm text-muted-foreground">
        <a
          className="font-medium text-foreground underline-offset-4 outline-none hover:underline focus-visible:ring-2 focus-visible:ring-ring"
          href="https://github.com/Vlex127/supa-scan"
          rel="noreferrer"
        >
          Repository
        </a>
        <a
          className="font-medium text-foreground underline-offset-4 outline-none hover:underline focus-visible:ring-2 focus-visible:ring-ring"
          href="https://github.com/Vlex127/supa-scan-demo"
          rel="noreferrer"
        >
          Insecure demo target
        </a>
        <Link
          className="font-medium text-foreground underline-offset-4 outline-none hover:underline focus-visible:ring-2 focus-visible:ring-ring"
          href="/rules"
        >
          Rules reference
        </Link>
        <span className="ml-auto">MIT licensed · static analysis only</span>
      </div>
    </footer>
  );
}
