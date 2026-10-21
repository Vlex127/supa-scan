import type { Metadata } from "next";
import Link from "next/link";
import { RULE_METADATA, documentedRuleIds } from "../../lib/scanner/rule-metadata";
import { SEVERITY_STYLE } from "../severity-style";

export const metadata: Metadata = {
  title: "Rules reference · supa-scan",
  description:
    "Every check supa-scan runs: what it detects, why it matters, and how to fix it.",
};

// A static reference generated from the SAME RULE_METADATA descriptors the SARIF
// output embeds — the prose is never duplicated or re-derived from a scan. Only
// `documentedRuleIds()` (implemented rules that carry doc fields) are linked, so
// every card here resolves to a real detail page.
export default function RulesIndexPage() {
  const rules = documentedRuleIds().map((id) => RULE_METADATA[id]);
  return (
    <div className="min-h-full">
      <header className="border-b border-neutral-200 dark:border-neutral-800">
        <div className="mx-auto flex max-w-3xl items-center justify-between px-6 py-4">
          <Link href="/" className="font-mono text-sm font-semibold tracking-tight hover:underline">
            supa-scan
          </Link>
          <span className="text-sm text-neutral-500">Rules reference</span>
        </div>
      </header>
      <main className="mx-auto flex w-full max-w-3xl flex-col gap-6 px-6 py-10">
        <section className="flex flex-col gap-2">
          <h1 className="text-3xl font-semibold tracking-tight">What supa-scan checks</h1>
          <p className="text-[15px] leading-7 text-neutral-600 dark:text-neutral-400">
            These are the rules the scanner runs — the same definitions the CLI reports in
            its SARIF output. Each one describes what it detects, why it matters, and a
            concrete fix.
          </p>
        </section>
        <ul className="flex flex-col gap-3">
          {rules.map((rule) => {
            const style = SEVERITY_STYLE[rule.defaultSeverity];
            return (
              <li key={rule.id}>
                <Link
                  href={`/rules/${rule.id}`}
                  className="block rounded-lg border border-neutral-200 p-4 outline-none transition-colors hover:border-neutral-300 hover:bg-neutral-50 focus-visible:ring-2 focus-visible:ring-indigo-500 dark:border-neutral-800 dark:hover:border-neutral-700 dark:hover:bg-neutral-900"
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <span className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-xs font-medium ${style.chip}`}>
                      <span className={`h-2 w-2 rounded-full ${style.dot}`} aria-hidden />
                      {style.label}
                    </span>
                    <span className="font-mono text-xs text-neutral-500">{rule.id}</span>
                  </div>
                  <h2 className="mt-2 text-base font-semibold">{rule.name}</h2>
                  <p className="mt-1 text-sm leading-6 text-neutral-600 dark:text-neutral-400">
                    {rule.shortDescription}
                  </p>
                </Link>
              </li>
            );
          })}
        </ul>
        <p className="text-sm">
          <Link href="/" className="text-indigo-600 outline-none hover:underline focus-visible:ring-2 focus-visible:ring-indigo-500 dark:text-indigo-400">
            ← Back to the scanner
          </Link>
        </p>
      </main>
    </div>
  );
}
