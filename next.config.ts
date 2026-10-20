import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  // Client-side-only: the whole app is a static export. No server, no API routes,
  // nothing that could receive a user's files. The scan runs in the browser.
  output: "export",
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
