import { defineConfig } from "vitest/config";

// Test discovery stays at vitest defaults; this file only scopes coverage to
// the scanner engine and its two frontends (CLI + browser), which are the code
// whose correctness the suite actually exercises.
export default defineConfig({
  test: {
    coverage: {
      provider: "v8",
      include: ["src/lib/**", "src/cli/**", "src/web/**"],
      exclude: ["**/__tests__/**", "**/*.test.ts", "**/*.d.ts"],
      reporter: ["text", "html"],
    },
  },
});
