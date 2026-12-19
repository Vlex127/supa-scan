import type { Metadata } from "next";
import { Geist, Geist_Mono } from "next/font/google";
import "./globals.css";

const geistSans = Geist({
  variable: "--font-geist-sans",
  subsets: ["latin"],
});

const geistMono = Geist_Mono({
  variable: "--font-geist-mono",
  subsets: ["latin"],
});

// CSP for a client-only static export. Applied only in production.
//
// 'unsafe-inline' on script-src/style-src is required: Next's App Router export
// boots the page with inline `self.__next_f.push(...)` scripts and inline styles,
// and without the grant the page never hydrates (every button is dead). This does
// NOT weaken the product's actual promise — "your code never leaves your browser"
// is carried by connect-src 'self' (nothing can POST/get out to another origin)
// plus the app rendering all scanned text as plain React text (no innerHTML in
// our source) — not by inline-script blocking. Verified in the built output: the
// only external URLs are inert error-message strings, never fetch targets.
// wasm-unsafe-eval (not unsafe-eval) covers WebAssembly compile; the parser glue
// uses no eval/new-Function.
//
// Dev is left uncsp'd: React's development build calls eval() for debug call
// stacks — which the production build never does — so a strict CSP under `next
// dev` only prints a misleading console error. The policy that ships is verified
// against the production export, not dev.
const CSP = [
  "default-src 'none'",
  "script-src 'self' 'wasm-unsafe-eval' 'unsafe-inline'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "font-src 'self'",
  // The one origin allowed to be contacted — itself. This is what makes the
  // "runs entirely in your browser" claim true and verifiable.
  "connect-src 'self'",
  "worker-src 'self'",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
  "frame-ancestors 'none'",
].join("; ");

export const metadata: Metadata = {
  title: "supa-scan",
  description:
    "Static security scanner for Supabase projects. Runs entirely in your browser.",
};

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html lang="en" className={`h-full antialiased ${geistSans.variable} ${geistMono.variable}`}>
      <head>
        {process.env.NODE_ENV === "production" ? (
          <meta httpEquiv="Content-Security-Policy" content={CSP} />
        ) : null}
      </head>
      <body className="flex min-h-full flex-col bg-background text-foreground">
        {children}
      </body>
    </html>
  );
}
