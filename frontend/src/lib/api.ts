import type {
  CtImportSummary,
  PagedScanResults,
  PointerScanRequest,
  PointerScanResults,
  ProcessSummary,
  ScanRequest,
  SessionInfo,
  UpdateWatchRequest,
  WatchEntry,
  WriteMemoryRequest,
  WriteMemoryResult,
  WriteWatchRequest
} from "../types";
import { mockBackend } from "./mockBackend";

type InvokeFn = <T>(command: string, args?: Record<string, unknown>) => Promise<T>;

let invokeRef: InvokeFn | null = null;
let tauriBridgeUnavailable = false;

function normalizeError(error: unknown): Error {
  if (error instanceof Error) {
    return error;
  }
  if (typeof error === "string") {
    return new Error(error);
  }
  return new Error("Unknown Tauri invoke error");
}

function hasTauriRuntime(): boolean {
  if (typeof window === "undefined") {
    return false;
  }
  const candidate = window as unknown as Record<string, unknown>;
  return "__TAURI_INTERNALS__" in candidate || "__TAURI__" in candidate;
}

async function getInvoke(): Promise<InvokeFn | null> {
  if (tauriBridgeUnavailable) {
    return null;
  }
  if (!hasTauriRuntime()) {
    return null;
  }
  if (invokeRef) {
    return invokeRef;
  }
  try {
    const tauriCore = await import("@tauri-apps/api/core");
    invokeRef = tauriCore.invoke as InvokeFn;
    return invokeRef;
  } catch {
    // In plain web mode, the bridge package may be unavailable.
    tauriBridgeUnavailable = true;
    return null;
  }
}

async function invokeOrMock<T>(
  command: string,
  args: Record<string, unknown> | undefined,
  mockCall: () => Promise<T>
): Promise<T> {
  const invoke = await getInvoke();
  if (!invoke) {
    return mockCall();
  }
  try {
    return await invoke<T>(command, args);
  } catch (error) {
    // In Tauri runtime, never mix real backend state with mock fallback.
    throw normalizeError(error);
  }
}

export const api = {
  listProcesses(): Promise<ProcessSummary[]> {
    return invokeOrMock("list_processes", undefined, () => mockBackend.listProcesses());
  },

  attachProcess(pid: number): Promise<SessionInfo> {
    return invokeOrMock("attach_process", { pid }, () => mockBackend.attachProcess(pid));
  },

  detachProcess(): Promise<void> {
    return invokeOrMock("detach_process", undefined, () => mockBackend.detachProcess());
  },

  sessionInfo(): Promise<SessionInfo | null> {
    return invokeOrMock("session_info", undefined, () => mockBackend.sessionInfo());
  },

  firstScan(request: ScanRequest): Promise<PagedScanResults> {
    return invokeOrMock("first_scan", { request }, () => mockBackend.firstScan(request));
  },

  nextScan(request: ScanRequest): Promise<PagedScanResults> {
    return invokeOrMock("next_scan", { request }, () => mockBackend.nextScan(request));
  },

  undoScan(): Promise<PagedScanResults> {
    return invokeOrMock("undo_scan", undefined, () => mockBackend.undoScan());
  },

  pointerScan(request: PointerScanRequest): Promise<PointerScanResults> {
    return invokeOrMock("pointer_scan", { request }, () => mockBackend.pointerScan(request));
  },

  revalidatePointerScan(): Promise<PointerScanResults> {
    return invokeOrMock(
      "revalidate_pointer_scan",
      undefined,
      () => mockBackend.revalidatePointerScan()
    );
  },

  cancelScan(): Promise<void> {
    return invokeOrMock("cancel_scan", undefined, () => mockBackend.cancelScan());
  },

  getScanResults(page = 0, pageSize = 250): Promise<PagedScanResults> {
    return invokeOrMock(
      "get_scan_results",
      { page, page_size: pageSize },
      () => mockBackend.getScanResults(page, pageSize)
    );
  },

  writeMemory(request: WriteMemoryRequest): Promise<WriteMemoryResult> {
    return invokeOrMock("write_memory", { request }, () => mockBackend.writeMemory(request));
  },

  writeWatchValue(request: WriteWatchRequest): Promise<WriteMemoryResult> {
    return invokeOrMock(
      "write_watch_value",
      { request },
      () => mockBackend.writeWatchValue(request)
    );
  },

  addWatch(entry: WatchEntry): Promise<WatchEntry> {
    return invokeOrMock("add_watch", { entry }, () => mockBackend.addWatch(entry));
  },

  removeWatch(address: number): Promise<void> {
    return invokeOrMock("remove_watch", { address }, () => mockBackend.removeWatch(address));
  },

  setWatchFrozen(address: number, frozen: boolean): Promise<void> {
    return invokeOrMock(
      "set_watch_frozen",
      { address, frozen },
      () => mockBackend.setWatchFrozen(address, frozen)
    );
  },

  updateWatch(request: UpdateWatchRequest): Promise<WatchEntry> {
    return invokeOrMock("update_watch", { request }, () => mockBackend.updateWatch(request));
  },

  listWatch(): Promise<WatchEntry[]> {
    return invokeOrMock("list_watch", undefined, () => mockBackend.listWatch());
  },

  tickProcess(): Promise<void> {
    return invokeOrMock("tick_process", undefined, () => mockBackend.tickProcess());
  },

  pickSaveWatchTablePath(): Promise<string | null> {
    return invokeOrMock(
      "pick_save_watch_table_path",
      undefined,
      () => mockBackend.pickSaveWatchTablePath()
    );
  },

  pickLoadWatchTablePath(): Promise<string | null> {
    return invokeOrMock(
      "pick_load_watch_table_path",
      undefined,
      () => mockBackend.pickLoadWatchTablePath()
    );
  },

  pickSaveCheatEngineTablePath(): Promise<string | null> {
    return invokeOrMock(
      "pick_save_cheat_engine_table_path",
      undefined,
      () => mockBackend.pickSaveCheatEngineTablePath()
    );
  },

  saveWatchTable(path?: string): Promise<string> {
    const args = path === undefined ? undefined : { path };
    return invokeOrMock("save_watch_table", args, () => mockBackend.saveWatchTable(path));
  },

  loadWatchTable(path?: string): Promise<WatchEntry[]> {
    const args = path === undefined ? undefined : { path };
    return invokeOrMock("load_watch_table", args, () => mockBackend.loadWatchTable(path));
  },

  saveCheatEngineTable(path?: string): Promise<string> {
    const args = path === undefined ? undefined : { path };
    return invokeOrMock(
      "save_cheat_engine_table",
      args,
      () => mockBackend.saveCheatEngineTable(path)
    );
  },

  loadCheatEngineTable(path: string): Promise<CtImportSummary> {
    return invokeOrMock(
      "load_cheat_engine_table",
      { path },
      () => mockBackend.loadCheatEngineTable(path)
    );
  }
};
