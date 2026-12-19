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
    <div className="flex min-h-full flex-col">
      <header className="border-b border-border">
        <div className="mx-auto flex h-14 max-w-3xl items-center justify-between px-6">
          <Link href="/" className="font-semibold tracking-tight hover:underline">
            supa-scan
          </Link>
          <span className="text-sm text-muted-foreground">Rules reference</span>
        </div>
      </header>
      <main className="mx-auto flex w-full max-w-3xl flex-1 flex-col gap-6 px-6 py-10">
        <section className="flex flex-col gap-2">
          <h1 className="text-3xl font-semibold tracking-tight">What supa-scan checks</h1>
          <p className="text-[15px] leading-7 text-muted-foreground">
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
                  className="block rounded-xl border border-border bg-card p-4 shadow-sm outline-none transition-colors hover:bg-accent/50 focus-visible:ring-2 focus-visible:ring-ring"
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <span className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-xs font-medium ${style.chip}`}>
                      <span className={`h-2 w-2 rounded-full ${style.dot}`} aria-hidden />
                      {style.label}
                    </span>
                    <span className="font-mono text-xs text-muted-foreground">{rule.id}</span>
                  </div>
                  <h2 className="mt-2 text-base font-semibold">{rule.name}</h2>
                  <p className="mt-1 text-sm leading-6 text-muted-foreground">
                    {rule.shortDescription}
                  </p>
                </Link>
              </li>
            );
          })}
        </ul>
        <p className="text-sm">
          <Link href="/" className="font-medium text-foreground underline-offset-4 outline-none hover:underline focus-visible:ring-2 focus-visible:ring-ring">
            ← Back to the scanner
          </Link>
        </p>
      </main>
    </div>
  );
}
