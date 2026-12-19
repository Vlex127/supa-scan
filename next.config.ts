import type { NextConfig } from "next";

// One build-time value sets the site's mount point. A GitHub Pages *project* site
// lives under the repo name (`/supa-scan`), so both Next's own asset links
// (`basePath`) and the app's WASM URL — read from the same `NEXT_PUBLIC_BASE_PATH`
// in `src/web/parser.ts` and inlined into the client bundle — move together and
// can't drift. Empty means served from the origin root (local `out/` preview or a
// user/org Pages site). A leading slash is required by Next and forbidden to be
// `/`; the deploy passes `NEXT_PUBLIC_BASE_PATH=/supa-scan`.
const basePath = process.env.NEXT_PUBLIC_BASE_PATH ?? "";

const nextConfig: NextConfig = {
  // Client-side-only: the whole app is a static export. No server, no API routes,
  // nothing that could receive a user's files. The scan runs in the browser.
  output: "export",
  basePath,
  // Emit each route as `<route>/index.html` so GitHub Pages — a plain static host
  // that can't rewrite `/foo` → `/foo.html` — serves the in-app extensionless links
  // (e.g. `/rules/RLS_DISABLED`) on a hard load or deep link.
  trailingSlash: true,
  experimental: {
    agentUpgrade: "security",
  },
  turbopack: {
    rules: {
      "*.css": {
        loaders: ["@tailwindcss/turbopack"],
        as: "*.css",
      },
    },
  },
};

export default nextConfig;
