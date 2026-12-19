import { isScannable, isVendoredFile } from "../lib/scanner/scope";
import {
  DEFAULT_CAPS,
  EXCLUDED_DIRS,
  MAX_SKIP_SAMPLE,
  emptySkipCounts,
  type Caps,
  type SkippedFile,
  type SkipReason,
} from "../lib/scanner/caps";
import type { ScannedFile } from "../lib/scanner/types";
import { decodeTextBytes, sniffTextEncoding } from "../lib/scanner/encoding";

// Browser-side counterpart to the CLI collector (src/cli/collect.ts). Same scope
// decisions (isScannable / isVendoredFile), the same caps and skip vocabulary from
// the shared caps module, and the same "dropped a scannable input ⇒ incomplete"
// rule. It reads nothing it would not analyze, so a non-input file (image, lockfile)
// is never counted against the cap and never marks a scan incomplete — exactly as
// on the CLI. It takes a minimal file shape (not the DOM `File`), so it runs and is
// unit-tested without a browser.

// The slice of the browser File API the collector needs. `File` satisfies it; so do
// test doubles. The caller reads text lazily so oversized / binary files can be
// rejected before their contents ever reach memory.
export interface BrowserFile {
  path: string; // already a relative POSIX path
  sizeBytes: number;
  readText(): Promise<string>;
  // First bytes, for the NUL-byte binary sniff and the UTF BOM check. The CLI
  // reads the whole buffer; the browser reads only this head, then the text —
  // so an oversized file costs nothing.
  readHead(): Promise<Uint8Array>;
  // Full bytes, needed only when the head sniffs as UTF-16 (File.text() would
  // mojibake it). Optional: callers that cannot supply bytes drop UTF-16 files
  // as binary rather than scan garbage.
  readBytes?(): Promise<Uint8Array>;
}

export interface WebCollection {
  files: ScannedFile[];
  skipped: SkippedFile[];
  skippedTotal: number;
  skipCounts: Record<SkipReason, number>;
  // A scannable file was dropped (oversize, count, binary, unreadable). Like the CLI,
  // this forces the scan to be reported incomplete — a clean result must never be
  // claimed over input we could not read. (Symlinks are undetectable through the
  // browser File API, so that reason never fires here; it exists only for parity.)
  inputIncomplete: boolean;
}

const BINARY_SNIFF_BYTES = 8192;

function containsNul(head: Uint8Array): boolean {
  const end = Math.min(head.length, BINARY_SNIFF_BYTES);
  for (let i = 0; i < end; i++) if (head[i] === 0) return true;
  return false;
}

export async function collectBrowserFiles(
  inputs: readonly BrowserFile[],
  caps: Caps = DEFAULT_CAPS,
): Promise<WebCollection> {
  // Deterministic order, so collected paths and thus output never depend on the
  // order the browser happened to hand us.
  const ordered = [...inputs].sort((a, b) => a.path.localeCompare(b.path));

  const files: ScannedFile[] = [];
  const skipped: SkippedFile[] = [];
  const skipCounts = emptySkipCounts();
  let skippedTotal = 0;
  let inputIncomplete = false;

  const drop = (path: string, reason: SkipReason): void => {
    if (isScannable(path)) inputIncomplete = true;
    skipCounts[reason] += 1;
    skippedTotal += 1;
    if (skipped.length < MAX_SKIP_SAMPLE) skipped.push({ path, reason });
  };

  for (const input of ordered) {
    const segments = input.path.split("/");
    // Never descend into vendored/generated directories, mirroring the CLI. Such a
    // path is ignored entirely — not read, not a skip, never incomplete.
    if (segments.some((segment) => EXCLUDED_DIRS.has(segment))) continue;
    if (!isScannable(input.path) || isVendoredFile(input.path)) continue; // not our input
    if (files.length >= caps.maxFiles) {
      drop(input.path, "count");
      continue;
    }
    if (input.sizeBytes > caps.maxFileSizeBytes) {
      drop(input.path, "size");
      continue;
    }
    let head: Uint8Array;
    try {
      head = await input.readHead();
    } catch {
      drop(input.path, "unreadable");
      continue;
    }
    // A UTF-16 BOM means readable text, not binary — decode the raw bytes
    // instead of dropping on the NUL-byte sniff (File.text() would mojibake).
    const encoding = sniffTextEncoding(head);
    if (encoding !== "utf-8") {
      if (!input.readBytes) {
        drop(input.path, "binary");
        continue;
      }
      let bytes: Uint8Array;
      try {
        bytes = await input.readBytes();
      } catch {
        drop(input.path, "unreadable");
        continue;
      }
      files.push({ path: input.path, content: decodeTextBytes(bytes, encoding) });
      continue;
    }
    if (containsNul(head)) {
      drop(input.path, "binary");
      continue;
    }
    let content: string;
    try {
      content = await input.readText();
    } catch {
      drop(input.path, "unreadable");
      continue;
    }
    // Strip a leading UTF-8 BOM codepoint so it cannot perturb first-line rules.
    if (content.charCodeAt(0) === 0xfeff) content = content.slice(1);
    files.push({ path: input.path, content });
  }

  return { files, skipped, skippedTotal, skipCounts, inputIncomplete };
}

// ── Browser adapters (thin, not unit-tested; they only reach the DOM File API) ──

function headOf(file: File): Promise<Uint8Array> {
  return file.slice(0, BINARY_SNIFF_BYTES).arrayBuffer().then((buffer) => new Uint8Array(buffer));
}

function bytesOf(file: File): Promise<Uint8Array> {
  return file.arrayBuffer().then((buffer) => new Uint8Array(buffer));
}

// An entry chosen through `<input webkitdirectory>` or drag-and-drop carries its
// position under the picked folder. Normalize to a path relative to that folder —
// dropping the leading directory component — so the UI's `file` labels match what
// the CLI prints when it is run on the same project root.
export function relativePath(file: File): string {
  const rel = file.webkitRelativePath || "";
  if (rel) {
    const slash = rel.indexOf("/");
    return slash >= 0 ? rel.slice(slash + 1) : rel;
  }
  return file.name; // a loose file with no folder context
}

export function toBrowserFiles(files: readonly File[]): BrowserFile[] {
  return files.map((file) => ({
    path: relativePath(file),
    sizeBytes: file.size,
    readText: () => file.text(),
    readHead: () => headOf(file),
    readBytes: () => bytesOf(file),
  }));
}

// Drag-and-drop produces `FileSystemEntry` trees, which carry no `webkitRelativePath`,
// so the relative path is reconstructed from `fullPath` by stripping the dropped
// folder's own name — matching what the CLI prints when run on that project root.
// This is browser-only glue (not unit-tested); the tested path is collectBrowserFiles.
interface DropItem {
  webkitGetAsEntry?(): FileSystemEntry | null;
}

function drainReader(reader: FileSystemDirectoryReader): Promise<FileSystemEntry[]> {
  // readEntries hands back at most ~100 entries per call; drain to completion.
  return new Promise((resolveAll, reject) => {
    const acc: FileSystemEntry[] = [];
    const read = (): void =>
      reader.readEntries(
        (batch) => {
          if (batch.length === 0) resolveAll(acc);
          else {
            acc.push(...batch);
            read();
          }
        },
        () => reject(new Error("could not read the dropped directory")),
      );
    read();
  });
}

function fileToEntry(fileEntry: FileSystemFileEntry, root: string): Promise<BrowserFile> {
  return new Promise((resolveFile, reject) =>
    fileEntry.file(
      (file) => {
        const rel = fileEntry.fullPath.replace(/^\//, "");
        const path = root && rel.startsWith(`${root}/`) ? rel.slice(root.length + 1) : rel;
        resolveFile({
          path,
          sizeBytes: file.size,
          readText: () => file.text(),
          readHead: () => headOf(file),
          readBytes: () => bytesOf(file),
        });
      },
      () => reject(new Error("could not read a dropped file")),
    ),
  );
}

async function walk(entry: FileSystemEntry, root: string): Promise<BrowserFile[]> {
  if (entry.isFile) return [await fileToEntry(entry as FileSystemFileEntry, root)];
  if (entry.isDirectory) {
    const children = await drainReader((entry as FileSystemDirectoryEntry).createReader());
    return (await Promise.all(children.map((child) => walk(child, root)))).flat();
  }
  return [];
}

export async function filesFromDataTransfer(dataTransfer: DataTransfer): Promise<BrowserFile[]> {
  const items = Array.from(dataTransfer.items) as DropItem[];
  const entries = items
    .map((item) => item.webkitGetAsEntry?.() ?? null)
    .filter((entry): entry is FileSystemEntry => entry !== null);
  const results = await Promise.all(
    entries.map((entry) => {
      const top = entry.fullPath.replace(/^\//, "").split("/")[0];
      return walk(entry, entry.isFile ? "" : top);
    }),
  );
  return results.flat();
}
