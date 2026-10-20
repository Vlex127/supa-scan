"use client";

import { useCallback, useMemo, useRef, useState } from "react";
import type { Finding, ScanResult, ScannedFile, Severity } from "../lib/scanner/types";
import { RULE_METADATA, implementedRuleIds } from "../lib/scanner/rule-metadata";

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

const SEVERITY_RANK: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

// Dot colour plus a text label (shape never relies on colour alone — WCAG).
const SEVERITY_STYLE: Record<Severity, { dot: string; chip: string; label: string }> = {
  critical: { dot: "bg-red-600", chip: "border-red-300 bg-red-50 text-red-800 dark:border-red-800 dark:bg-red-950 dark:text-red-200", label: "Critical" },
  high: { dot: "bg-orange-600", chip: "border-orange-300 bg-orange-50 text-orange-800 dark:border-orange-800 dark:bg-orange-950 dark:text-orange-200", label: "High" },
  medium: { dot: "bg-amber-500", chip: "border-amber-300 bg-amber-50 text-amber-800 dark:border-amber-800 dark:bg-amber-950 dark:text-amber-200", label: "Medium" },
  low: { dot: "bg-sky-600", chip: "border-sky-300 bg-sky-50 text-sky-800 dark:border-sky-800 dark:bg-sky-950 dark:text-sky-200", label: "Low" },
  info: { dot: "bg-neutral-500", chip: "border-neutral-300 bg-neutral-50 text-neutral-700 dark:border-neutral-700 dark:bg-neutral-900 dark:text-neutral-300", label: "Info" },
};

type ScanState =
  | { phase: "idle" }
  | { phase: "scanning" }
  | { phase: "done"; files: ScannedFile[]; result: ScanResult }
  | { phase: "error"; message: string };

function toFiles(sql: string): ScannedFile[] {
  return [{ path: "input.sql", content: sql }];
}

export default function ScanPage() {
  const [sql, setSql] = useState("");
  const [state, setState] = useState<ScanState>({ phase: "idle" });
  const workerRef = useRef<Worker | null>(null);

  const scan = useCallback(() => {
    workerRef.current?.terminate();
    const worker = new Worker(new URL("../web/scan.worker.ts", import.meta.url), {
      type: "module",
    });
    workerRef.current = worker;
    setState({ phase: "scanning" });

    const timer = setTimeout(() => {
      worker.terminate();
      setState({ phase: "error", message: "Scan timed out after 30s; the input may be too large." });
    }, SCAN_TIMEOUT_MS);

    worker.onmessage = (event: MessageEvent<
      | { id: number; ok: true; result: ScanResult }
      | { id: number; ok: false; error: string }
    >) => {
      clearTimeout(timer);
      const msg = event.data;
      if (msg.ok) {
        setState({ phase: "done", files: toFiles(sql), result: msg.result });
      } else {
        setState({ phase: "error", message: msg.error });
      }
      worker.terminate();
    };

    worker.onerror = (event) => {
      clearTimeout(timer);
      setState({ phase: "error", message: event.message || "The scan worker failed to load." });
      worker.terminate();
    };

    worker.postMessage({ id: 1, files: toFiles(sql) });
  }, [sql]);

  return (
    <div className="min-h-full">
      <Header />
      <div className="mx-auto grid w-full max-w-5xl gap-8 px-6 py-10 lg:grid-cols-[1.3fr_1fr]">
        <div className="flex flex-col gap-8">
          <Intro />
          <ScanCard
            sql={sql}
            setSql={setSql}
            scan={scan}
            disabled={state.phase === "scanning" || sql.trim() === ""}
            scanning={state.phase === "scanning"}
          />
          <Results state={state} />
        </div>
        <aside className="flex flex-col gap-8">
          <PrivacyNote />
          <WhatItChecks />
          <Limitations />
        </aside>
      </div>
      <SiteFooter />
    </div>
  );
}

function Header() {
  return (
    <header className="border-b border-neutral-200 dark:border-neutral-800">
      <div className="mx-auto flex max-w-5xl items-center justify-between px-6 py-4">
        <span className="font-mono text-sm font-semibold tracking-tight">supa-scan</span>
        <span className="rounded-full border border-emerald-300 bg-emerald-50 px-3 py-1 text-xs font-medium text-emerald-800 dark:border-emerald-800 dark:bg-emerald-950 dark:text-emerald-300">
          runs in your browser
        </span>
      </div>
    </header>
  );
}

function Intro() {
  return (
    <section className="flex flex-col gap-3">
      <h1 className="text-3xl font-semibold tracking-tight">
        Static security checks for Supabase projects
      </h1>
      <p className="text-[15px] leading-7 text-neutral-600 dark:text-neutral-400">
        Paste your migrations and SQL. supa-scan parses them with the real PostgreSQL
        parser, replays them in order to build the final schema state, and checks a fixed
        set of rules — missing row-level security, permissive policies, views that bypass
        RLS, <code className="font-mono text-[0.9em]">SECURITY DEFINER</code> functions,
        and leaked <code className="font-mono text-[0.9em]">service_role</code> keys. It is
        the same engine behind the CLI and the GitHub Action. Nothing is uploaded.
      </p>
    </section>
  );
}

function PrivacyNote() {
  return (
    <section className="rounded-lg border border-neutral-200 p-4 text-sm dark:border-neutral-800">
      <h2 className="font-semibold">Your code never leaves your browser</h2>
      <p className="mt-1 leading-6 text-neutral-600 dark:text-neutral-400">
        The scan runs in a Web Worker against a copy of the parser compiled to WebAssembly.
        There is no server, no upload, and no storage of what you scan.
      </p>
      <p className="mt-2 leading-6 text-neutral-600 dark:text-neutral-400">
        Verify it: open DevTools → Network, clear it, then run a scan. You will see the
        page&apos;s own files load once, and{" "}
        <span className="font-medium text-neutral-800 dark:text-neutral-200">
          nothing after that
        </span>{" "}
        — no request ever carries your SQL.
      </p>
    </section>
  );
}

function ScanCard({
  sql,
  setSql,
  scan,
  disabled,
  scanning,
}: {
  sql: string;
  setSql: (value: string) => void;
  scan: () => void;
  disabled: boolean;
  scanning: boolean;
}) {
  return (
    <section className="flex flex-col gap-3 rounded-lg border border-neutral-200 p-4 dark:border-neutral-800">
      <label htmlFor="sql" className="text-sm font-medium">
        Migration / SQL
      </label>
      <textarea
        id="sql"
        value={sql}
        onChange={(event) => setSql(event.target.value)}
        spellCheck={false}
        rows={14}
        className="w-full resize-y rounded-md border border-neutral-300 bg-white p-3 font-mono text-xs leading-5 text-neutral-900 outline-none focus-visible:ring-2 focus-visible:ring-indigo-500 dark:border-neutral-700 dark:bg-neutral-900 dark:text-neutral-100"
        placeholder="create table public.todos (…);"
      />
      <div className="flex flex-wrap gap-2">
        <button
          type="button"
          onClick={scan}
          disabled={disabled}
          className="inline-flex h-10 items-center rounded-md bg-indigo-600 px-4 text-sm font-medium text-white outline-none transition-colors hover:bg-indigo-500 focus-visible:ring-2 focus-visible:ring-indigo-500 focus-visible:ring-offset-2 disabled:opacity-50 dark:focus-visible:ring-offset-neutral-950"
        >
          {scanning ? "Scanning…" : "Scan"}
        </button>
        <button
          type="button"
          onClick={() => setSql(SAMPLE_SQL)}
          className="inline-flex h-10 items-center rounded-md border border-neutral-300 px-4 text-sm font-medium outline-none hover:bg-neutral-50 focus-visible:ring-2 focus-visible:ring-indigo-500 dark:border-neutral-700 dark:hover:bg-neutral-900"
        >
          Load a deliberately unsafe example
        </button>
        {sql !== "" && (
          <button
            type="button"
            onClick={() => setSql("")}
            className="inline-flex h-10 items-center rounded-md px-3 text-sm font-medium text-neutral-500 outline-none hover:text-neutral-800 focus-visible:ring-2 focus-visible:ring-indigo-500 dark:hover:text-neutral-200"
          >
            Clear
          </button>
        )}
      </div>
    </section>
  );
}

function Results({ state }: { state: ScanState }) {
  if (state.phase === "idle" || state.phase === "scanning") return null;

  if (state.phase === "error") {
    return (
      <p className="rounded-md border border-red-300 bg-red-50 p-3 text-sm text-red-800 dark:border-red-800 dark:bg-red-950 dark:text-red-200">
        {state.message}
      </p>
    );
  }

  const { result, files } = state;
  const counts = summarize(result.findings);
  const byFile = groupByFile(result.findings);

  return (
    <section className="flex flex-col gap-4" aria-live="polite">
      {!result.complete && (
        <p className="rounded-md border border-amber-300 bg-amber-50 p-3 text-sm text-amber-900 dark:border-amber-800 dark:bg-amber-950 dark:text-amber-200">
          <span className="font-semibold">Incomplete scan.</span> Some SQL could not be
          parsed, so it was not analyzed. A clean result here does not mean a clean project.
        </p>
      )}

      <div className="flex flex-wrap items-center gap-2">
        <span className="text-sm font-medium">
          {result.findings.length === 0
            ? "No findings"
            : `${result.findings.length} finding${result.findings.length === 1 ? "" : "s"}`}
        </span>
        <span className="text-sm text-neutral-500">
          across {files.length} scanned file{files.length === 1 ? "" : "s"}
        </span>
        {counts.map(({ severity, n }) => (
          <span
            key={severity}
            className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium ${SEVERITY_STYLE[severity].chip}`}
          >
            <span className={`h-2 w-2 rounded-full ${SEVERITY_STYLE[severity].dot}`} aria-hidden />
            {SEVERITY_STYLE[severity].label} · {n}
          </span>
        ))}
      </div>

      {result.findings.length === 0 ? (
        <ScannedList files={files} note="Nothing flagged. This reflects only the files above." />
      ) : (
        <div className="flex flex-col gap-5">
          {byFile.map(([file, findings]) => (
            <div key={file} className="flex flex-col gap-2">
              <h3 className="overflow-x-auto whitespace-nowrap font-mono text-xs text-neutral-500">
                {file}
              </h3>
              {findings.map((finding, index) => (
                <FindingRow key={`${finding.ruleId}-${index}`} finding={finding} />
              ))}
            </div>
          ))}
        </div>
      )}

      {result.parseFailures.length > 0 && (
        <ul className="flex flex-col gap-1 border-t border-neutral-200 pt-3 text-xs text-neutral-500 dark:border-neutral-800">
          {result.parseFailures.map((failure, index) => (
            <li key={index} className="overflow-x-auto whitespace-nowrap font-mono">
              could not parse {failure.file}:{failure.line} ({failure.category})
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function FindingRow({ finding }: { finding: Finding }) {
  const style = SEVERITY_STYLE[finding.severity];
  return (
    <article className="rounded-lg border border-neutral-200 p-3 dark:border-neutral-800">
      <div className="flex flex-wrap items-center gap-2">
        <span className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-xs font-medium ${style.chip}`}>
          <span className={`h-2 w-2 rounded-full ${style.dot}`} aria-hidden />
          {style.label}
        </span>
        <span className="font-mono text-xs">{finding.ruleId}</span>
        <span className="ml-auto font-mono text-xs text-neutral-500">
          line {finding.line}
        </span>
      </div>
      {finding.evidence && (
        <p className="mt-2 overflow-x-auto whitespace-pre-wrap break-words rounded bg-neutral-50 p-2 font-mono text-xs text-neutral-700 dark:bg-neutral-900 dark:text-neutral-300">
          {finding.evidence}
        </p>
      )}
      <p className="mt-2 text-sm leading-6 text-neutral-600 dark:text-neutral-400">
        {finding.remediation}
      </p>
    </article>
  );
}

function ScannedList({ files, note }: { files: ScannedFile[]; note: string }) {
  return (
    <div className="rounded-lg border border-neutral-200 p-3 text-sm dark:border-neutral-800">
      <p className="text-neutral-600 dark:text-neutral-400">{note}</p>
      <ul className="mt-2 flex flex-col gap-1">
        {files.map((file) => (
          <li key={file.path} className="overflow-x-auto whitespace-nowrap font-mono text-xs text-neutral-500">
            {file.path}
          </li>
        ))}
      </ul>
    </div>
  );
}

function WhatItChecks() {
  const rules = useMemo(() => implementedRuleIds().map((id) => RULE_METADATA[id]), []);
  return (
    <section className="rounded-lg border border-neutral-200 p-4 dark:border-neutral-800">
      <h2 className="text-sm font-semibold">What it checks</h2>
      <ul className="mt-3 flex flex-col gap-3">
        {rules.map((rule) => (
          <li key={rule.id}>
            <div className="flex items-center gap-2">
              <span
                className={`h-2 w-2 rounded-full ${SEVERITY_STYLE[rule.defaultSeverity].dot}`}
                aria-hidden
              />
              <span className="text-sm font-medium">{rule.name}</span>
            </div>
            <p className="mt-0.5 pl-4 text-xs leading-5 text-neutral-600 dark:text-neutral-400">
              {rule.shortDescription}
            </p>
          </li>
        ))}
      </ul>
    </section>
  );
}

function Limitations() {
  return (
    <section className="rounded-lg border border-neutral-200 p-4 text-xs leading-6 dark:border-neutral-800">
      <h2 className="text-sm font-semibold">Limits</h2>
      <p className="mt-2 text-neutral-600 dark:text-neutral-400">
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
    <footer className="border-t border-neutral-200 dark:border-neutral-800">
      <div className="mx-auto flex max-w-5xl flex-wrap items-center gap-x-6 gap-y-2 px-6 py-6 text-sm text-neutral-500">
        <a
          className="text-indigo-600 outline-none hover:underline focus-visible:ring-2 focus-visible:ring-indigo-500 dark:text-indigo-400"
          href="https://github.com/Vlex127/supa-scan"
          rel="noreferrer"
        >
          Repository
        </a>
        <a
          className="text-indigo-600 outline-none hover:underline focus-visible:ring-2 focus-visible:ring-indigo-500 dark:text-indigo-400"
          href="https://github.com/Vlex127/supa-scan-demo"
          rel="noreferrer"
        >
          Insecure demo target
        </a>
        <span className="ml-auto">MIT licensed · static analysis only</span>
      </div>
    </footer>
  );
}

function summarize(findings: Finding[]): { severity: Severity; n: number }[] {
  const tally = new Map<Severity, number>();
  for (const finding of findings) {
    tally.set(finding.severity, (tally.get(finding.severity) ?? 0) + 1);
  }
  return [...tally.entries()]
    .map(([severity, n]) => ({ severity, n }))
    .sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity]);
}

function groupByFile(findings: Finding[]): [string, Finding[]][] {
  const groups = new Map<string, Finding[]>();
  for (const finding of findings) {
    const bucket = groups.get(finding.file);
    if (bucket) bucket.push(finding);
    else groups.set(finding.file, [finding]);
  }
  return [...groups.entries()];
}
