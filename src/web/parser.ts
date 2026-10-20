import PgQueryModule, { type WasmModule } from "libpg-query/wasm/libpg-query.js";
import type { ParseQuery } from "../lib/scanner/types";

// A static export puts the WASM binary in `public/`, served from the app root.
// On a project GitHub Pages site the whole app lives under a base path, so the
// URL is built from NEXT_PUBLIC_BASE_PATH (inlined by the bundler). Empty base =
// app served from the origin root (local preview, user/org Pages).
const BASE_PATH = process.env.NEXT_PUBLIC_BASE_PATH ?? "";
const WASM_URL = `${BASE_PATH}/libpg-query.wasm`;

// Lazy, shared module load. `WebAssembly` instantiation happens once; every parse
// call awaits the same promise. No eval/new-Function is used by the glue, so the
// CSP needs only `'wasm-unsafe-eval'` for script-src.
let modulePromise: Promise<WasmModule> | null = null;
function loadModule(): Promise<WasmModule> {
  if (!modulePromise) {
    modulePromise = PgQueryModule({ locateFile: () => WASM_URL });
  }
  return modulePromise;
}

// The parser reports a failure with a cursor offset and message, exactly as the
// Node binding does, so the engine's PARSE_FAILED line/category logic behaves
// identically in the browser. Only `sqlDetails.message` and `.cursorPosition` are
// read (the message is mapped to a closed category, never surfaced), so no
// attacker-controlled text leaks from a broken statement.
class WasmSqlError extends Error {
  readonly sqlDetails: { message: string; cursorPosition: number };
  constructor(message: string, cursorPosition: number) {
    super(message);
    this.name = "WasmSqlError";
    this.sqlDetails = { message, cursorPosition };
  }
}

// Mirror of libpg-query's wasm `parse` (wasm/index.js lines 116–165): allocate the
// query, run the C parser, read the result struct, and either throw a SqlError from
// the error struct or return the JSON parse tree. The ABI offsets are pinned to
// libpg-query 18.1.5 (the exact version in package.json).
export const wasmParse: ParseQuery = async (query) => {
  const wasm = await loadModule();

  const queryLen = wasm.lengthBytesUTF8(query) + 1;
  const queryPtr = wasm._malloc(queryLen);
  wasm.stringToUTF8(query, queryPtr, queryLen);

  let resultPtr = 0;
  try {
    resultPtr = wasm._wasm_parse_query_raw(queryPtr);
    if (!resultPtr) {
      throw new Error("Failed to parse query: memory allocation failed");
    }

    const parseTreePtr = wasm.getValue(resultPtr, "i32");
    const errorPtr = wasm.getValue(resultPtr + 8, "i32");

    if (errorPtr) {
      const messagePtr = wasm.getValue(errorPtr, "i32");
      const cursorpos = wasm.getValue(errorPtr + 16, "i32");
      const message = messagePtr ? wasm.UTF8ToString(messagePtr) : "Unknown error";
      throw new WasmSqlError(message, cursorpos > 0 ? cursorpos - 1 : 0);
    }

    if (!parseTreePtr) {
      throw new Error("No parse tree generated");
    }
    const parseTree = wasm.UTF8ToString(parseTreePtr);
    return JSON.parse(parseTree) as { stmts: unknown[] };
  } finally {
    wasm._free(queryPtr);
    if (resultPtr) {
      wasm._wasm_free_parse_result(resultPtr);
    }
  }
};
