import type { Metadata } from "next";
import type { ReactNode } from "react";
import Link from "next/link";
import { notFound } from "next/navigation";
import { isRuleId } from "../../../lib/scanner/types";
import { RULE_METADATA, documentedRuleIds } from "../../../lib/scanner/rule-metadata";
import { SEVERITY_STYLE } from "../../severity-style";

// Static export requires every dynamic path be enumerable at build time. We render
// exactly the documented rules and refuse anything else (dynamicParams=false → the
// export emits only these HTML files; an unknown /rules/whatever is the 404 page,
// never a server-side fallback that could echo arbitrary text.
export function generateStaticParams(): { rule: string }[] {
  return documentedRuleIds().map((rule) => ({ rule }));
}

export const dynamicParams = false;

type RuleEntry = (typeof RULE_METADATA)[keyof typeof RULE_METADATA];
// A rule the reference can fully render: an implemented descriptor that actually
// carries the doc-only fields. Those fields are optional on the full type, so the
// guard promotes them to required here and the page can print them un-checked.
type DocumentedRule = RuleEntry & {
  remediation: string;
  examples: { insecure: string; secure: string };
};

// Resolve a URL segment to a documented descriptor, or nothing. Shared by the page
// and its metadata so the two can never disagree on what is a valid route.
function resolveRule(segment: string): DocumentedRule | null {
  if (!isRuleId(segment)) return null;
  const descriptor = RULE_METADATA[segment];
  const { remediation, examples } = descriptor;
  if (descriptor.status !== "implemented" || !remediation || !examples) return null;
  return { ...descriptor, remediation, examples };
}

export async function generateMetadata({
  params,
}: {
  params: Promise<{ rule: string }>;
}): Promise<Metadata> {
  const { rule } = await params;
  const descriptor = resolveRule(rule);
  if (!descriptor) return { title: "Rule not found · supa-scan" };
  return {
    title: `${descriptor.name} · supa-scan rules`,
    description: descriptor.shortDescription,
  };
}

export default async function RuleDetailPage({
  params,
}: {
  params: Promise<{ rule: string }>;
}) {
  const { rule } = await params;
  const descriptor = resolveRule(rule);
  if (!descriptor) notFound();

  const style = SEVERITY_STYLE[descriptor.defaultSeverity];
  const { insecure, secure } = descriptor.examples;
  const remediation = descriptor.remediation;

  return (
    <div className="min-h-full">
      <header className="border-b border-neutral-200 dark:border-neutral-800">
        <div className="mx-auto flex max-w-3xl items-center justify-between px-6 py-4">
          <Link href="/" className="font-mono text-sm font-semibold tracking-tight hover:underline">
            supa-scan
          </Link>
          <Link href="/rules" className="text-sm text-indigo-600 outline-none hover:underline focus-visible:ring-2 focus-visible:ring-indigo-500 dark:text-indigo-400">
            All rules
          </Link>
        </div>
      </header>
      <main className="mx-auto flex w-full max-w-3xl flex-col gap-8 px-6 py-10">
        <section className="flex flex-col gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <span className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-xs font-medium ${style.chip}`}>
              <span className={`h-2 w-2 rounded-full ${style.dot}`} aria-hidden />
              {style.label}
            </span>
            <span className="font-mono text-xs text-neutral-500">{descriptor.id}</span>
          </div>
          <h1 className="text-3xl font-semibold tracking-tight">{descriptor.name}</h1>
        </section>

        <Block title="What it detects">
          <p className="text-[15px] leading-7 text-neutral-700 dark:text-neutral-300">
            {descriptor.shortDescription}
          </p>
        </Block>

        <Block title="Why it matters">
          <p className="text-[15px] leading-7 text-neutral-700 dark:text-neutral-300">
            {descriptor.fullDescription}
          </p>
        </Block>

        <Block title="How to fix it">
          <p className="text-[15px] leading-7 text-neutral-700 dark:text-neutral-300">
            {remediation}
          </p>
        </Block>

        <Block title="Insecure">
          <Code code={insecure} tone="insecure" />
        </Block>

        <Block title="Secure">
          <Code code={secure} tone="secure" />
        </Block>

        <div className="flex flex-wrap gap-4 pt-2">
          <Link
            href="/"
            className="text-sm text-indigo-600 outline-none hover:underline focus-visible:ring-2 focus-visible:ring-indigo-500 dark:text-indigo-400"
          >
            Scan your own SQL
          </Link>
          <Link
            href="/rules"
            className="text-sm text-neutral-500 outline-none hover:text-neutral-800 hover:underline focus-visible:ring-2 focus-visible:ring-indigo-500 dark:hover:text-neutral-200"
          >
            ← All rules
          </Link>
        </div>
      </main>
    </div>
  );
}

function Block({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="flex flex-col gap-2">
      <h2 className="text-sm font-semibold uppercase tracking-wide text-neutral-500">{title}</h2>
      {children}
    </section>
  );
}

// Example text is our own authored documentation (never derived from a scan), but
// it is still rendered as a plain React child string — escaped, no HTML injection.
function Code({ code, tone }: { code: string; tone: "insecure" | "secure" }) {
  const border =
    tone === "insecure"
      ? "border-red-200 dark:border-red-900"
      : "border-emerald-200 dark:border-emerald-900";
  return (
    <pre className={`overflow-x-auto rounded-lg border ${border} bg-neutral-50 p-3 font-mono text-xs leading-5 text-neutral-800 dark:bg-neutral-900 dark:text-neutral-200`}>
      <code>{code}</code>
    </pre>
  );
}
