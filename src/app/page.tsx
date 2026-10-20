"use client";

import { useCallback, useRef, useState } from "react";
import type { ScanResult, ScannedFile } from "../lib/scanner/types";

// Hard time limit for a scan. If the parser or a huge input hangs, the worker is
// terminated and the result is reported as incomplete rather than freezing the tab.
const SCAN_TIMEOUT_MS = 30_000;

const SAMPLE_SQL = `create table public.todos (
  id bigint generated always as identity primary key,
  title text,
  user_id uuid references auth.users (id)
);

alter table public.todos enable row level security;

create policy "todos_select_all"
  on public.todos for select
  to public
  using (true);`;

type ScanState =
  | { phase: "idle" }
  | { phase: "scanning" }
  | { phase: "done"; scanned: number; result: ScanResult }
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
        setState({ phase: "done", scanned: 1, result: msg.result });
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
    <main className="mx-auto flex w-full max-w-3xl flex-col gap-6 px-6 py-12">
      <header className="flex flex-col gap-2">
        <h1 className="text-2xl font-semibold">supa-scan</h1>
        <p className="text-sm text-neutral-600 dark:text-neutral-400">
          Paste Supabase SQL. Scanning runs entirely in your browser — nothing is
          uploaded. Verify in DevTools → Network: no requests after this page loads.
        </p>
      </header>

      <section className="flex flex-col gap-3">
        <label htmlFor="sql" className="text-sm font-medium">
          Migration / SQL
        </label>
        <textarea
          id="sql"
          value={sql}
          onChange={(event) => setSql(event.target.value)}
          spellCheck={false}
          rows={12}
          className="w-full resize-y rounded-md border border-neutral-300 bg-white p-3 font-mono text-xs text-neutral-900 dark:border-neutral-700 dark:bg-neutral-900 dark:text-neutral-100"
          placeholder="create table public.todos (…);"
        />
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={scan}
            disabled={state.phase === "scanning" || sql.trim() === ""}
            className="rounded-md bg-neutral-900 px-4 py-2 text-sm font-medium text-white disabled:opacity-50 dark:bg-neutral-100 dark:text-neutral-900"
          >
            {state.phase === "scanning" ? "Scanning…" : "Scan"}
          </button>
          <button
            type="button"
            onClick={() => setSql(SAMPLE_SQL)}
            className="rounded-md border border-neutral-300 px-4 py-2 text-sm font-medium dark:border-neutral-700"
          >
            Load example
          </button>
        </div>
      </section>

      <Results state={state} />
    </main>
  );
}

function Results({ state }: { state: ScanState }) {
  if (state.phase === "idle") return null;

  if (state.phase === "error") {
    return (
      <p className="rounded-md border border-red-300 bg-red-50 p-3 text-sm text-red-800 dark:border-red-800 dark:bg-red-950 dark:text-red-200">
        {state.message}
      </p>
    );
  }

  if (state.phase === "done") {
    const { result } = state;
    return (
      <section className="flex flex-col gap-3">
        {!result.complete && (
          <p className="rounded-md border border-amber-300 bg-amber-50 p-3 text-sm text-amber-900 dark:border-amber-800 dark:bg-amber-950 dark:text-amber-200">
            Scan incomplete — some files could not be parsed. See the list below.
          </p>
        )}
        <p className="text-sm font-medium">
          {result.findings.length === 0
            ? "No findings. Scanned 1 file."
            : `${result.findings.length} finding(s) in ${state.scanned} scanned file(s).`}
        </p>
        <ul className="flex flex-col gap-2">
          {result.findings.map((finding, index) => (
            <li
              key={index}
              className="rounded-md border border-neutral-200 p-3 text-sm dark:border-neutral-800"
            >
              <p className="font-mono text-xs uppercase tracking-wide text-neutral-500">
                {finding.severity} · {finding.ruleId} · {finding.file}:{finding.line}
              </p>
              <p className="mt-1">{finding.evidence}</p>
            </li>
          ))}
        </ul>
        {result.parseFailures.map((failure, index) => (
          <p key={index} className="text-xs text-neutral-500">
            could not parse {failure.file}:{failure.line} ({failure.category})
          </p>
        ))}
      </section>
    );
  }

  return null;
}
