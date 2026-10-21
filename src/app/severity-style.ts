import type { Severity } from "../lib/scanner/types";

// One severity presentation shared by the live-results UI and the static rules
// reference, so a rule page and a finding row never disagree on how a level looks.
// Each entry pairs a colour with a text label — meaning is never carried by colour
// alone (WCAG), and the colour classes are complete literals so Tailwind can see them.
export const SEVERITY_STYLE: Record<
  Severity,
  { dot: string; chip: string; label: string }
> = {
  critical: { dot: "bg-red-600", chip: "border-red-300 bg-red-50 text-red-800 dark:border-red-800 dark:bg-red-950 dark:text-red-200", label: "Critical" },
  high: { dot: "bg-orange-600", chip: "border-orange-300 bg-orange-50 text-orange-800 dark:border-orange-800 dark:bg-orange-950 dark:text-orange-200", label: "High" },
  medium: { dot: "bg-amber-500", chip: "border-amber-300 bg-amber-50 text-amber-800 dark:border-amber-800 dark:bg-amber-950 dark:text-amber-200", label: "Medium" },
  low: { dot: "bg-sky-600", chip: "border-sky-300 bg-sky-50 text-sky-800 dark:border-sky-800 dark:bg-sky-950 dark:text-neutral-300", label: "Low" },
  info: { dot: "bg-neutral-500", chip: "border-neutral-300 bg-neutral-50 text-neutral-700 dark:border-neutral-700 dark:bg-neutral-900 dark:text-neutral-300", label: "Info" },
};
