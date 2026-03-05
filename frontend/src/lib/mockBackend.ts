import type {
  CtImportSummary,
  PagedScanResults,
  PointerCandidate,
  PointerScanRequest,
  PointerScanResults,
  ProcessSummary,
  ScanMode,
  ScanRequest,
  SessionInfo,
  UpdateWatchRequest,
  ValueType,
  WatchEntry,
  WriteMemoryRequest,
  WriteMemoryResult,
  WriteWatchRequest
} from "../types";

const BASE_ADDRESS = 0x10000000;
const STRIDE = 8;
const DEFAULT_TABLE_PATH = "mock://watch-table/default.memtable.json";
const DEFAULT_CT_PATH = "mock://watch-table/watch-table.ct";
const savedWatchTables = new Map<string, WatchEntry[]>();
let lastDialogPath = DEFAULT_CT_PATH;
let nextCtImportWarnings: string[] | null = null;

type Session = {
  info: SessionInfo;
  memory: number[];
  baseline: number[];
  results: number[];
  history: Array<{ results: number[]; baseline: number[] }>;
  watchMap: Map<number, WatchEntry>;
  tick: number;
  active: boolean;
  cancelRequested: boolean;
  valueType: ValueType;
  pointerRows: PointerCandidate[];
  pointerTargetAddress: number | null;
};

const processPool: ProcessSummary[] = [
  {
    pid: 4242,
    name: "MemEngineDemo.exe",
    architecture: "x64",
    exe_path: "C:\\Games\\MemEngineDemo\\MemEngineDemo.exe",
    window_title: "MemEngine Demo - Main Menu"
  },
  {
    pid: 9001,
    name: "SandboxGame.exe",
    architecture: "x64",
    exe_path: "C:\\Games\\SandboxGame\\SandboxGame.exe",
    window_title: "Sandbox Game - Offline Session"
  },
  {
    pid: 1337,
    name: "SampleProcess.exe",
    architecture: "x64",
    exe_path: "C:\\Tools\\SampleProcess\\SampleProcess.exe",
    window_title: "Sample Process Console"
  }
];

const state: { session: Session | null } = { session: null };

function generateMemory(seed: number): number[] {
  let value = seed ^ 0x5a5a5a5a;
  const mem: number[] = [];
  for (let i = 0; i < 65536; i += 1) {
    value = (value * 1664525 + 1013904223 + i) >>> 0;
    mem.push((value % 200000) - 100000);
  }
  return mem;
}

function isFloat(valueType: ValueType): boolean {
  return valueType === "f32" || valueType === "f64";
}

function toNumeric(raw: number, valueType: ValueType): number {
  if (isFloat(valueType)) {
    return raw / 10;
  }
  return Math.trunc(raw);
}

function fromNumeric(value: string, valueType: ValueType): number {
  const parsed = Number(value);
  if (Number.isNaN(parsed)) {
    throw new Error("Invalid numeric value");
  }
  return isFloat(valueType) ? Math.round(parsed * 10) : Math.trunc(parsed);
}

function equalValues(left: number, right: number, valueType: ValueType): boolean {
  if (isFloat(valueType)) {
    return Math.abs(left - right) < 0.0001;
  }
  return left === right;
}

function parseSingleValue(raw: string, request: ScanRequest): number {
  const source = raw.trim();
  if (!source) {
    throw new Error("Value is required");
  }
  if (request.input_is_hex) {
    if (request.value_type === "f32" || request.value_type === "f64") {
      throw new Error("Hex is not supported for float value types");
    }
    const normalized = source.toLowerCase().startsWith("0x") ? source.slice(2) : source;
    const parsed = Number.parseInt(normalized, 16);
    if (Number.isNaN(parsed)) {
      throw new Error("Invalid hexadecimal value");
    }
    return parsed;
  }
  const parsed = Number(source);
  if (Number.isNaN(parsed)) {
    throw new Error("Invalid numeric value");
  }
  return parsed;
}

function parseTarget(request: ScanRequest): { primary: number | null; secondary: number | null } {
  if (!request.value || request.value.trim().length === 0) {
    if (
      request.mode === "exact" ||
      request.mode === "bigger_than" ||
      request.mode === "smaller_than" ||
      request.mode === "between"
    ) {
      throw new Error("Value is required for exact mode");
    }
    return { primary: null, secondary: null };
  }
  const primary = parseSingleValue(request.value, request);
  if (request.mode !== "between") {
    return { primary, secondary: null };
  }
  if (!request.secondary_value || request.secondary_value.trim().length === 0) {
    throw new Error("Second value is required for between mode");
  }
  const secondary = parseSingleValue(request.secondary_value, request);
  return {
    primary: Math.min(primary, secondary),
    secondary: Math.max(primary, secondary)
  };
}

function addressToIndex(address: number): number {
  const delta = address - BASE_ADDRESS;
  if (delta < 0 || delta % STRIDE !== 0) {
    throw new Error("Address out of bounds");
  }
  const index = Math.floor(delta / STRIDE);
  return index;
}

function indexToAddress(index: number): number {
  return BASE_ADDRESS + index * STRIDE;
}

function ensureSession(): Session {
  if (!state.session) {
    throw new Error("No process attached");
  }
  return state.session;
}

function normalizeTablePath(path?: string): string {
  const trimmed = path?.trim();
  if (!trimmed) {
    return DEFAULT_TABLE_PATH;
  }
  return trimmed;
}

function normalizeCheatTablePath(path?: string): string {
  const trimmed = path?.trim();
  if (!trimmed) {
    return DEFAULT_CT_PATH;
  }
  return trimmed.toLowerCase().endsWith(".ct") ? trimmed : `${trimmed}.ct`;
}

function resolveScanBounds(request: ScanRequest, memoryLength: number): [number, number] {
  if (request.start_address == null && request.end_address == null) {
    return [0, memoryLength];
  }
  if (request.start_address == null || request.end_address == null) {
    throw new Error("Invalid scan range. Both start_address and end_address are required.");
  }
  if (request.start_address >= request.end_address) {
    throw new Error("Invalid scan range. start_address must be lower than end_address.");
  }

  const startIndex = addressToIndex(request.start_address);
  const endIndex = addressToIndex(request.end_address - STRIDE) + 1;
  const start = Math.max(0, Math.min(memoryLength, startIndex));
  const end = Math.max(start, Math.min(memoryLength, endIndex));
  return [start, end];
}

function resolvePointerBounds(
  request: PointerScanRequest,
  memoryLength: number
): [number, number] {
  if (request.start_address == null && request.end_address == null) {
    return [0, memoryLength];
  }
  if (request.start_address == null || request.end_address == null) {
    throw new Error("Invalid scan range. Both start_address and end_address are required.");
  }
  if (request.start_address >= request.end_address) {
    throw new Error("Invalid scan range. start_address must be lower than end_address.");
  }
  const startIndex = addressToIndex(request.start_address);
  const endIndex = addressToIndex(request.end_address - STRIDE) + 1;
  const start = Math.max(0, Math.min(memoryLength, startIndex));
  const end = Math.max(start, Math.min(memoryLength, endIndex));
  return [start, end];
}

function applyTick(session: Session): void {
  session.tick += 1;
  const offset = session.tick % 97;
  for (let i = offset; i < session.memory.length; i += 97) {
    const drift = ((session.tick + i) % 7) - 3;
    session.memory[i] += drift;
  }
  for (const watch of session.watchMap.values()) {
    if (!watch.frozen) {
      continue;
    }
    const index = addressToIndex(watch.address);
    if (index >= 0 && index < session.memory.length) {
      session.memory[index] = fromNumeric(watch.value, watch.value_type);
    }
  }
}

function buildPage(session: Session, page: number, pageSize: number): PagedScanResults {
  const safePageSize = Math.min(Math.max(pageSize, 1), 5000);
  const start = page * safePageSize;
  const end = Math.min(start + safePageSize, session.results.length);
  const rows =
    start >= session.results.length
      ? []
      : session.results.slice(start, end).map((index) => ({
          address: indexToAddress(index),
          value: isFloat(session.valueType)
            ? toNumeric(session.memory[index], session.valueType).toFixed(3)
            : String(Math.trunc(toNumeric(session.memory[index], session.valueType)))
        }));
  return {
    total: session.results.length,
    page,
    page_size: safePageSize,
    rows
  };
}

function applyScanFilter(
  request: ScanRequest,
  current: number,
  previous: number,
  targets: { primary: number | null; secondary: number | null }
): boolean {
  const primary = targets.primary;
  const secondary = targets.secondary;

  const result = (() => {
    switch (request.mode) {
    case "exact":
      if (primary === null) {
        throw new Error("Value is required for exact mode");
      }
      return equalValues(current, primary, request.value_type);
    case "bigger_than":
      if (primary === null) {
        throw new Error("Value is required for bigger_than mode");
      }
      return current > primary;
    case "smaller_than":
      if (primary === null) {
        throw new Error("Value is required for smaller_than mode");
      }
      return current < primary;
    case "between":
      if (primary === null || secondary === null) {
        throw new Error("Two values are required for between mode");
      }
      return current >= primary && current <= secondary;
    case "unknown_initial":
      return true;
    case "increased":
      return current > previous;
    case "decreased":
      return current < previous;
    case "changed":
      return !equalValues(current, previous, request.value_type);
    case "unchanged":
      return equalValues(current, previous, request.value_type);
    default:
      return false;
    }
  })();

  return request.invert_match ? !result : result;
}

export const mockBackend = {
  __resetForTests(): void {
    state.session = null;
    savedWatchTables.clear();
    lastDialogPath = DEFAULT_CT_PATH;
    nextCtImportWarnings = null;
  },

  __setNextCtImportWarningsForTests(warnings: string[]): void {
    nextCtImportWarnings = [...warnings];
  },

  async listProcesses(): Promise<ProcessSummary[]> {
    return processPool;
  },

  async attachProcess(pid: number): Promise<SessionInfo> {
    const process = processPool.find((p) => p.pid === pid);
    if (!process) {
      throw new Error(`Process with PID ${pid} not found`);
    }
    const memory = generateMemory(pid);
    const demoTargetIndex = 2048;
    const demoLevel1Index = 2052;
    const demoLevel2Index = 2056;
    memory[demoLevel1Index] = indexToAddress(demoTargetIndex);
    memory[demoLevel2Index] = indexToAddress(demoLevel1Index);

    state.session = {
      info: {
        pid,
        process_name: process.name,
        attached: true
      },
      memory,
      baseline: [...memory],
      results: [],
      history: [],
      watchMap: new Map<number, WatchEntry>(),
      tick: 0,
      active: false,
      cancelRequested: false,
      valueType: "i32",
      pointerRows: [],
      pointerTargetAddress: null
    };
    return state.session.info;
  },

  async detachProcess(): Promise<void> {
    state.session = null;
  },

  async sessionInfo(): Promise<SessionInfo | null> {
    return state.session?.info ?? null;
  },

  async firstScan(request: ScanRequest): Promise<PagedScanResults> {
    const session = ensureSession();
    session.cancelRequested = false;
    const targets = parseTarget(request);
    if (
      request.mode !== "exact" &&
      request.mode !== "bigger_than" &&
      request.mode !== "smaller_than" &&
      request.mode !== "between" &&
      request.mode !== "unknown_initial"
    ) {
      throw new Error("First scan supports exact/bigger_than/smaller_than/between/unknown_initial");
    }

    const [start, end] = resolveScanBounds(request, session.memory.length);
    const indices: number[] = [];
    for (let idx = start; idx < end; idx += 1) {
      if (session.cancelRequested) {
        throw new Error("Scan canceled by user");
      }
      const raw = session.memory[idx];
      const current = toNumeric(raw, request.value_type);
      const keep =
        request.mode === "unknown_initial"
          ? true
          : applyScanFilter(request, current, current, targets);
      if (keep) {
        indices.push(idx);
      }
    }

    session.results = indices;
    session.baseline = [...session.memory];
    session.history = [];
    session.active = true;
    session.valueType = request.value_type;
    return buildPage(session, request.page ?? 0, request.page_size ?? 250);
  },

  async nextScan(request: ScanRequest): Promise<PagedScanResults> {
    const session = ensureSession();
    session.cancelRequested = false;
    if (!session.active) {
      throw new Error("No active scan");
    }

    const targets = parseTarget(request);
    session.history.push({
      results: [...session.results],
      baseline: [...session.baseline]
    });
    if (session.history.length > 16) {
      session.history.shift();
    }
    const previous = [...session.baseline];
    applyTick(session);

    const source =
      session.results.length > 0
        ? session.results
        : session.memory.map((_, idx) => idx);

    const nextResults: number[] = [];
    for (const index of source) {
      if (session.cancelRequested) {
        throw new Error("Scan canceled by user");
      }
      const current = toNumeric(session.memory[index], request.value_type);
      const before = toNumeric(previous[index], request.value_type);
      if (applyScanFilter(request, current, before, targets)) {
        nextResults.push(index);
      }
    }
    session.results = nextResults;

    session.baseline = [...session.memory];
    session.valueType = request.value_type;
    return buildPage(session, request.page ?? 0, request.page_size ?? 250);
  },

  async undoScan(): Promise<PagedScanResults> {
    const session = ensureSession();
    const snapshot = session.history.pop();
    if (!snapshot) {
      throw new Error("No previous scan state to undo");
    }
    session.results = snapshot.results;
    session.baseline = snapshot.baseline;
    return buildPage(session, 0, 250);
  },

  async pointerScan(request: PointerScanRequest): Promise<PointerScanResults> {
    const session = ensureSession();
    const [start, end] = resolvePointerBounds(request, session.memory.length);
    const maxDepth = Math.min(Math.max(request.max_depth ?? 2, 1), 5);
    const maxOffset = Math.min(Math.max(request.max_offset ?? 0x400, 0), 0x100000);
    const maxResults = Math.min(Math.max(request.max_results ?? 2000, 1), 20000);
    const target = request.target_address;

    const seeds = session.memory
      .slice(start, end)
      .map((value, idx) => ({
        address: indexToAddress(start + idx),
        pointedValue: Math.trunc(value)
      }));

    const rows: PointerCandidate[] = [];
    const seen = new Set<string>();
    let frontier: Array<{ requiredTarget: number; suffixOffsets: number[] }> = [
      { requiredTarget: target, suffixOffsets: [] }
    ];

    for (let depth = 1; depth <= maxDepth; depth += 1) {
      const nextFrontier: Array<{ requiredTarget: number; suffixOffsets: number[] }> = [];
      for (const chain of frontier) {
        for (const seed of seeds) {
          const delta = chain.requiredTarget - seed.pointedValue;
          if (Math.abs(delta) > maxOffset) {
            continue;
          }
          const offsets = [delta, ...chain.suffixOffsets];
          const key = `${seed.address}:${offsets.join(",")}`;
          if (seen.has(key)) {
            continue;
          }
          seen.add(key);
          rows.push({
            base_address: seed.address,
            offsets,
            depth,
            resolved_address: target,
            valid: true
          });
          nextFrontier.push({
            requiredTarget: seed.address,
            suffixOffsets: offsets
          });
          if (rows.length >= maxResults) {
            break;
          }
        }
        if (rows.length >= maxResults) {
          break;
        }
      }
      frontier = nextFrontier;
      if (frontier.length === 0 || rows.length >= maxResults) {
        break;
      }
    }

    rows.sort((left, right) => {
      if (left.depth !== right.depth) return left.depth - right.depth;
      if (left.base_address !== right.base_address) return left.base_address - right.base_address;
      return left.offsets.join(",").localeCompare(right.offsets.join(","));
    });

    session.pointerRows = rows;
    session.pointerTargetAddress = target;
    return {
      total: rows.length,
      rows
    };
  },

  async revalidatePointerScan(): Promise<PointerScanResults> {
    const session = ensureSession();
    if (session.pointerRows.length === 0 || session.pointerTargetAddress == null) {
      throw new Error("No pointer scan exists. Run pointer scan first.");
    }

    const target = session.pointerTargetAddress;
    const refreshed = session.pointerRows.map((candidate) => {
      let currentAddress = candidate.base_address;
      let valid = true;
      for (const offset of candidate.offsets) {
        try {
          const index = addressToIndex(currentAddress);
          currentAddress = Math.trunc(session.memory[index]) + offset;
        } catch {
          valid = false;
          break;
        }
      }
      return {
        ...candidate,
        resolved_address: currentAddress,
        valid: valid && currentAddress === target
      };
    });

    refreshed.sort((left, right) => {
      if (left.valid !== right.valid) return left.valid ? -1 : 1;
      if (left.depth !== right.depth) return left.depth - right.depth;
      return left.base_address - right.base_address;
    });
    session.pointerRows = refreshed;

    return {
      total: refreshed.length,
      rows: refreshed
    };
  },

  async getScanResults(page = 0, pageSize = 250): Promise<PagedScanResults> {
    const session = ensureSession();
    if (!session.active) {
      throw new Error("No active scan");
    }
    return buildPage(session, page, pageSize);
  },

  async cancelScan(): Promise<void> {
    const session = ensureSession();
    session.cancelRequested = true;
  },

  async writeMemory(request: WriteMemoryRequest): Promise<WriteMemoryResult> {
    try {
      const session = ensureSession();
      const index = addressToIndex(request.address);
      session.memory[index] = fromNumeric(request.value, request.value_type);
      session.baseline[index] = session.memory[index];
      return {
        address: request.address,
        status: "ok",
        message: "Write applied successfully",
        error_kind: null,
        error_code: null
      };
    } catch (error) {
      const message = error instanceof Error ? error.message : "Write failed";
      const errorKind = message.toLowerCase().includes("invalid")
        ? "INVALID_VALUE"
        : "WRITE_ERROR";
      return {
        address: request.address,
        status: "error",
        message,
        error_kind: errorKind,
        error_code: null
      };
    }
  },

  async writeWatchValue(request: WriteWatchRequest): Promise<WriteMemoryResult> {
    const session = ensureSession();
    const watch = session.watchMap.get(request.address);
    if (!watch) {
      return {
        address: request.address,
        status: "error",
        message: "Watch address not found",
        error_kind: "INVALID_ADDRESS",
        error_code: null
      };
    }

    const result = await this.writeMemory({
      address: watch.address,
      value_type: request.value_type,
      value: request.value
    });
    if (result.status === "ok") {
      session.watchMap.set(request.address, {
        ...watch,
        value_type: request.value_type,
        value: request.value
      });
    }
    return result;
  },

  async addWatch(entry: WatchEntry): Promise<WatchEntry> {
    const session = ensureSession();
    session.watchMap.set(entry.address, entry);
    return entry;
  },

  async removeWatch(address: number): Promise<void> {
    const session = ensureSession();
    session.watchMap.delete(address);
  },

  async setWatchFrozen(address: number, frozen: boolean): Promise<void> {
    const session = ensureSession();
    const watch = session.watchMap.get(address);
    if (!watch) {
      return;
    }
    watch.frozen = frozen;
    session.watchMap.set(address, watch);
  },

  async updateWatch(request: UpdateWatchRequest): Promise<WatchEntry> {
    const session = ensureSession();
    const current = session.watchMap.get(request.address);
    if (!current) {
      throw new Error("Watch address not found");
    }

    const alias = request.alias?.trim() ? request.alias.trim() : null;
    const value = request.value.trim() ? request.value.trim() : current.value;
    const _ = fromNumeric(value, request.value_type);
    const updated: WatchEntry = {
      address: request.address,
      address_expression: current.address_expression ?? null,
      pointer_offsets: current.pointer_offsets ?? null,
      value_type: request.value_type,
      value,
      alias,
      group_path: current.group_path ?? null,
      frozen: current.frozen
    };
    session.watchMap.set(request.address, updated);
    return updated;
  },

  async listWatch(): Promise<WatchEntry[]> {
    const session = ensureSession();
    return [...session.watchMap.values()].map((watch) => {
      try {
        const index = addressToIndex(watch.address);
        const liveValue = isFloat(watch.value_type)
          ? toNumeric(session.memory[index], watch.value_type).toFixed(3)
          : String(Math.trunc(toNumeric(session.memory[index], watch.value_type)));
        return {
          ...watch,
          value: liveValue
        };
      } catch {
        return watch;
      }
    });
  },

  async tickProcess(): Promise<void> {
    const session = ensureSession();
    applyTick(session);
    session.baseline = [...session.memory];
  },

  async pickSaveWatchTablePath(): Promise<string | null> {
    return lastDialogPath;
  },

  async pickLoadWatchTablePath(): Promise<string | null> {
    if (savedWatchTables.size > 0) {
      const paths = [...savedWatchTables.keys()];
      const latest = paths[paths.length - 1];
      if (latest) {
        lastDialogPath = latest;
      }
    }
    return lastDialogPath;
  },

  async pickSaveCheatEngineTablePath(): Promise<string | null> {
    if (!lastDialogPath.toLowerCase().endsWith(".ct")) {
      lastDialogPath = DEFAULT_CT_PATH;
    }
    return lastDialogPath;
  },

  async saveWatchTable(path?: string): Promise<string> {
    const session = ensureSession();
    const resolvedPath = normalizeTablePath(path);
    const snapshot = [...session.watchMap.values()].map((entry) => ({ ...entry }));
    savedWatchTables.set(resolvedPath, snapshot);
    lastDialogPath = resolvedPath;
    return resolvedPath;
  },

  async saveCheatEngineTable(path?: string): Promise<string> {
    const session = ensureSession();
    const resolvedPath = normalizeCheatTablePath(path);
    const snapshot = [...session.watchMap.values()].map((entry) => ({ ...entry }));
    savedWatchTables.set(resolvedPath, snapshot);
    lastDialogPath = resolvedPath;
    return resolvedPath;
  },

  async loadWatchTable(path?: string): Promise<WatchEntry[]> {
    const session = ensureSession();
    const resolvedPath = normalizeTablePath(path);
    const restored = (savedWatchTables.get(resolvedPath) ?? []).map((entry) => ({ ...entry }));
    session.watchMap = new Map(restored.map((entry) => [entry.address, entry]));
    return restored;
  },

  async loadCheatEngineTable(path: string): Promise<CtImportSummary> {
    if (!path.toLowerCase().endsWith(".ct")) {
      throw new Error("Cheat Engine import requires a .ct file");
    }

    const session = ensureSession();
    const resolvedPath = normalizeCheatTablePath(path);
    const restored = (savedWatchTables.get(resolvedPath) ?? []).map((entry) => ({ ...entry }));
    session.watchMap = new Map(restored.map((entry) => [entry.address, entry]));
    lastDialogPath = resolvedPath;
    const warnings = nextCtImportWarnings ?? [];
    nextCtImportWarnings = null;
    return {
      imported: restored.length,
      skipped: 0,
      warnings,
      entries: restored
    };
  }
};
