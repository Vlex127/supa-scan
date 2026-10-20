import { scanWith } from "../lib/scanner/orchestrate";
import { wasmParse } from "./parser";
import type { ScanResult, ScannedFile } from "../lib/scanner/types";

interface ScanRequest {
  id: number;
  files: ScannedFile[];
}

type ScanResponse =
  | { id: number; ok: true; result: ScanResult }
  | { id: number; ok: false; error: string };

// Typed narrowly instead of pulling in lib="webworker", which conflicts with the
// DOM lib the app is otherwise compiled under. `self` is the worker global scope.
interface WorkerScope {
  onmessage: ((event: MessageEvent<ScanRequest>) => void) | null;
  postMessage(message: ScanResponse): void;
}

const scope = self as unknown as WorkerScope;

scope.onmessage = (event) => {
  const { id, files } = event.data;
  void (async () => {
    try {
      const result = await scanWith(files, wasmParse);
      scope.postMessage({ id, ok: true, result });
    } catch (error) {
      scope.postMessage({
        id,
        ok: false,
        error: error instanceof Error ? error.message : String(error),
      });
    }
  })();
};
