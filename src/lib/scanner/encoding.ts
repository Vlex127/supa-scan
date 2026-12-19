// Shared text-encoding sniffing for the collectors (CLI + browser). Source and
// SQL files are overwhelmingly UTF-8, but real projects do commit UTF-16 files
// (Windows editors, generated Supabase types) — a UTF-16LE file is full of NUL
// bytes and would otherwise be dropped as binary, marking the scan incomplete
// over perfectly readable text. The BOM is the reliable signal; UTF-16 without
// a BOM stays binary (it is indistinguishable from a real binary blob).

export type TextEncoding = "utf-8" | "utf-16le" | "utf-16be";

export function sniffTextEncoding(head: Uint8Array): TextEncoding {
  if (head.length >= 2) {
    if (head[0] === 0xff && head[1] === 0xfe) return "utf-16le";
    if (head[0] === 0xfe && head[1] === 0xff) return "utf-16be";
  }
  return "utf-8";
}

// Decode bytes with the sniffed encoding and strip a leading BOM codepoint.
// TextDecoder already removes the UTF-8 BOM; the explicit strip covers the
// UTF-16 cases where the BOM decodes to U+FEFF.
export function decodeTextBytes(bytes: Uint8Array, encoding: TextEncoding): string {
  const text = new TextDecoder(encoding).decode(bytes);
  return text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
}
