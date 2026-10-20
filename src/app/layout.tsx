import type { Metadata } from "next";
import "./globals.css";

const CSP = [
  "default-src 'none'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "style-src 'self'",
  "img-src 'self' data:",
  "font-src 'self'",
  // 'self' is what lets the Worker fetch the same-origin libpg-query.wasm binary.
  // Everything else stays closed: no telemetry, no external requests.
  "connect-src 'self'",
  "worker-src 'self'",
  "base-uri 'none'",
  "form-action 'none'",
].join("; ");

export const metadata: Metadata = {
  title: "supa-scan",
  description:
    "Static security scanner for Supabase projects. Runs entirely in your browser.",
};

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html lang="en" className="h-full antialiased">
      <head>
        <meta httpEquiv="Content-Security-Policy" content={CSP} />
      </head>
      <body className="flex min-h-full flex-col bg-white text-neutral-900 dark:bg-black dark:text-neutral-100">
        {children}
      </body>
    </html>
  );
}
