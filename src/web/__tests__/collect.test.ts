import { expect, it } from "vitest";
import { collectBrowserFiles, type BrowserFile } from "../collect";
import { DEFAULT_CAPS } from "../../lib/scanner/caps";

// Caps + scope behaviour of the browser collector, mirroring the CLI's guarantees:
// non-input files are ignored (never a skip, never incomplete), oversized / overflow
// / binary / unreadable SCANNABLE files are dropped and mark the scan incomplete.

function bf(path: string, content: string, sizeBytes = content.length): BrowserFile {
  const head = new TextEncoder().encode(content.slice(0, 8192));
  return {
    path,
    sizeBytes,
    readText: async () => content,
    readHead: async () => head,
  };
}

it("reads scannable text files in deterministic path order", async () => {
  const out = await collectBrowserFiles([
    bf("migrations/b.sql", "select 1;"),
    bf("migrations/a.sql", "select 2;"),
  ]);
  expect(out.files.map((f) => f.path)).toEqual(["migrations/a.sql", "migrations/b.sql"]);
  expect(out.inputIncomplete).toBe(false);
  expect(out.skippedTotal).toBe(0);
});

it("ignores non-input files entirely (no skip, not incomplete)", async () => {
  const out = await collectBrowserFiles([
    bf("assets/logo.png", "\x89PNG...", 10_000_000), // oversized, but not scannable
    bf("README.md", "docs"),
  ]);
  expect(out.files).toHaveLength(0);
  expect(out.skipped).toHaveLength(0);
  expect(out.skippedTotal).toBe(0);
  expect(out.inputIncomplete).toBe(false);
});

it("skips everything under an excluded directory, never counting it", async () => {
  const out = await collectBrowserFiles([
    bf("node_modules/pkg/evil.sql", "drop table"),
    bf(".git/config.sql", "x"),
    bf("src/real.sql", "select 1;"),
  ]);
  expect(out.files.map((f) => f.path)).toEqual(["src/real.sql"]);
  expect(out.inputIncomplete).toBe(false);
});

it("marks the scan incomplete when an oversized scannable file is dropped", async () => {
  const out = await collectBrowserFiles([bf("migrations/huge.sql", "x", DEFAULT_CAPS.maxFileSizeBytes + 1)]);
  expect(out.files).toHaveLength(0);
  expect(out.skipped).toEqual([{ path: "migrations/huge.sql", reason: "size" }]);
  expect(out.skipCounts.size).toBe(1);
  expect(out.inputIncomplete).toBe(true);
});

it("drops scannable files past the count cap and flags incomplete", async () => {
  const caps = { maxFiles: 2, maxFileSizeBytes: DEFAULT_CAPS.maxFileSizeBytes };
  const out = await collectBrowserFiles(
    [bf("m/a.sql", "1"), bf("m/b.sql", "2"), bf("m/c.sql", "3")],
    caps,
  );
  // deterministic order: the first two by path are kept, the third overflows the cap
  expect(out.files.map((f) => f.path)).toEqual(["m/a.sql", "m/b.sql"]);
  expect(out.skipped).toEqual([{ path: "m/c.sql", reason: "count" }]);
  expect(out.inputIncomplete).toBe(true);
});

it("detects a binary scannable file by a NUL byte in the head", async () => {
  const out = await collectBrowserFiles([bf("migrations/blob.sql", "SELECT\u0000x")]);
  expect(out.files).toHaveLength(0);
  expect(out.skipped).toEqual([{ path: "migrations/blob.sql", reason: "binary" }]);
  expect(out.inputIncomplete).toBe(true);
});

it("decodes a UTF-16LE file via readBytes instead of dropping it as binary", async () => {
  // Build real UTF-16LE bytes: BOM + encoded text.
  const text = "select 1;";
  const utf16: number[] = [0xff, 0xfe];
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    utf16.push(code & 0xff, code >> 8);
  }
  const all = new Uint8Array(utf16);
  const input: BrowserFile = {
    path: "migrations/utf16.sql",
    sizeBytes: all.length,
    readText: async () => "mojibake",
    readHead: async () => all.slice(0, 8192),
    readBytes: async () => all,
  };
  const out = await collectBrowserFiles([input]);
  expect(out.files).toHaveLength(1);
  expect(out.files[0].content).toBe("select 1;");
  expect(out.inputIncomplete).toBe(false);
});

it("drops a UTF-16 file as binary when the caller cannot supply bytes", async () => {
  const utf16: number[] = [0xff, 0xfe, 0x73, 0x00, 0x65, 0x00];
  const input: BrowserFile = {
    path: "migrations/utf16.sql",
    sizeBytes: utf16.length,
    readText: async () => "x",
    readHead: async () => new Uint8Array(utf16),
    // no readBytes
  };
  const out = await collectBrowserFiles([input]);
  expect(out.files).toHaveLength(0);
  expect(out.skipped).toEqual([{ path: "migrations/utf16.sql", reason: "binary" }]);
  expect(out.inputIncomplete).toBe(true);
});

it("never reads an oversized file's text (size checked before read)", async () => {
  let readTextCalled = false;
  const oversized: BrowserFile = {
    path: "migrations/big.sql",
    sizeBytes: DEFAULT_CAPS.maxFileSizeBytes + 1,
    readText: async () => {
      readTextCalled = true;
      return "x";
    },
    readHead: async () => new Uint8Array(),
  };
  await collectBrowserFiles([oversized]);
  expect(readTextCalled).toBe(false);
});

it("flags a scannable file whose read fails as unreadable + incomplete", async () => {
  const broken: BrowserFile = {
    path: "migrations/x.sql",
    sizeBytes: 4,
    readText: async () => {
      throw new Error("denied");
    },
    readHead: async () => new Uint8Array([115, 101, 108]),
  };
  const out = await collectBrowserFiles([broken]);
  expect(out.skipped).toEqual([{ path: "migrations/x.sql", reason: "unreadable" }]);
  expect(out.inputIncomplete).toBe(true);
});
