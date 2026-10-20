// Ambient types for the Emscripten glue file that `libpg-query` ships alongside
// its WASM binary. It is a UMD factory (it does `module.exports = PgQueryModule`),
// and the published `libpg-query` entry calls it with no argument — so it resolves
// its `.wasm` path from the script URL, which a bundled Worker cannot get right.
// We import the raw glue and pass a `locateFile` ourselves. This declares only the
// subset of the module surface the parse adapter actually uses.
declare module "libpg-query/wasm/libpg-query.js" {
  export interface WasmModule {
    lengthBytesUTF8(str: string): number;
    stringToUTF8(str: string, ptr: number, maxBytes: number): void;
    UTF8ToString(ptr: number): string;
    getValue(ptr: number, type: string): number;
    _malloc(size: number): number;
    _free(ptr: number): void;
    _wasm_parse_query_raw(ptr: number): number;
    _wasm_free_parse_result(ptr: number): void;
  }

  type ModuleArg = { locateFile?: (path: string, scriptDirectory: string) => string };
  type Factory = (moduleArg?: ModuleArg) => Promise<WasmModule>;

  const PgQueryModule: Factory;
  export default PgQueryModule;
}
