import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api } from "./lib/api";
import { parseOptionalScanRange } from "./lib/address";
import type {
  PagedScanResults,
  PointerScanResults,
  ProcessSummary,
  ScanMode,
  ScanRequest,
  ScanResultRow,
  SessionInfo,
  ValueType,
  WatchEntry,
  WriteMemoryResult
} from "./types";

const VALUE_TYPES: ValueType[] = [
  "i8", "i16", "i32", "i64",
  "u8", "u16", "u32", "u64",
  "f32", "f64",
  "byte_array"
];

const SCAN_MODES: ScanMode[] = [
  "exact",
  "bigger_than",
  "smaller_than",
  "between",
  "unknown_initial",
  "changed",
  "unchanged",
  "increased",
  "decreased"
];
const BYTE_ARRAY_SCAN_MODES: ScanMode[] = ["exact", "changed", "unchanged"];

const PAGE_SIZE_OPTIONS = [100, 250, 500, 1000];
const LIVE_INTERVAL_OPTIONS = [250, 500, 1000, 1500];

const DEFAULT_PAGE_SIZE = 250;

const DEFAULT_REQUEST: ScanRequest = {
  value_type: "i32",
  mode: "exact",
  value: null,
  secondary_value: null,
  invert_match: false,
  input_is_hex: false,
  fast_scan: true,
  alignment: 4,
  scan_writable: false,
  scan_executable: false,
  scan_copy_on_write: false,
  aob_offsets: null,
  page: 0,
  page_size: DEFAULT_PAGE_SIZE
};

type WatchDraft = {
  alias: string;
  value_type: ValueType;
  value: string;
};

type TableKind = "scan" | "watch";

type ColumnResizeState = {
  table: TableKind;
  index: number;
  startX: number;
  startWidth: number;
} | null;

type WatchDisplayRow =
  | {
      kind: "group";
      key: string;
      depth: number;
      label: string;
      childCount: number;
      hidden: boolean;
    }
  | {
      kind: "entry";
      key: string;
      watch: WatchEntry;
      depth: number;
      hidden: boolean;
    };

type StatusTone = "neutral" | "success" | "warn" | "info";
type StatusOptions = {
  autoClearMs?: number;
};

const WATCH_GROUP_KEY_SEPARATOR = "\u241F";

function formatAddress(address: number): string {
  return `0x${address.toString(16).toUpperCase()}`;
}

function formatOffsets(offsets: number[]): string {
  if (offsets.length === 0) {
    return "[]";
  }
  return offsets
    .map((offset) => (offset >= 0 ? `+0x${offset.toString(16).toUpperCase()}` : `-0x${Math.abs(offset).toString(16).toUpperCase()}`))
    .join(", ");
}

function formatWatchAddress(watch: WatchEntry): string {
  const expression = watch.address_expression?.trim();
  if (expression && expression.length > 0) {
    return expression;
  }
  return formatAddress(watch.address);
}

function normalizeWatchGroupPath(watch: WatchEntry): string[] {
  return (watch.group_path ?? [])
    .map((segment) => segment.trim())
    .filter((segment) => segment.length > 0);
}

function toWatchGroupKey(path: string[]): string {
  return path.join(WATCH_GROUP_KEY_SEPARATOR);
}

function modeLabel(mode: ScanMode): string {
  return mode.replace(/_/g, " ");
}

function processGlyph(process: ProcessSummary): string {
  const source = (process.window_title || process.name).trim();
  const match = source.match(/[A-Za-z0-9]/);
  return (match?.[0] ?? "?").toUpperCase();
}

function formatClock(value: number | null): string {
  if (!value) return "--:--:--";
  return new Date(value).toLocaleTimeString();
}

function tableDisplayName(path: string | null): string | null {
  if (!path) {
    return null;
  }
  const normalized = path.replace(/\\/g, "/");
  const chunks = normalized.split("/");
  const candidate = chunks[chunks.length - 1]?.trim();
  return candidate && candidate.length > 0 ? candidate : path;
}

function canonicalCtPath(path: string): string {
  const trimmed = path.trim();
  if (!trimmed) {
    return "watch-table.ct";
  }

  const normalized = trimmed.toLowerCase();
  if (normalized.endsWith(".ct")) {
    return trimmed;
  }
  if (normalized.endsWith(".memtable.json")) {
    return `${trimmed.slice(0, -".memtable.json".length)}.ct`;
  }
  if (normalized.endsWith(".json")) {
    return `${trimmed.slice(0, -".json".length)}.ct`;
  }
  return `${trimmed}.ct`;
}

function toWatchDraft(watch: WatchEntry): WatchDraft {
  return {
    alias: watch.alias ?? "",
    value_type: watch.value_type,
    value: watch.value
  };
}

function totalPages(page: PagedScanResults): number {
  return Math.max(Math.ceil(page.total / page.page_size), 1);
}

function parseAddressInput(value: string): number | null {
  const raw = value.trim();
  if (!raw) {
    return null;
  }
  const normalized = raw.toLowerCase().startsWith("0x") ? raw.slice(2) : raw;
  const parsed = Number.parseInt(normalized, 16);
  if (Number.isNaN(parsed) || parsed < 0) {
    return null;
  }
  return parsed;
}

function parseUnsignedInput(value: string): number | null {
  const raw = value.trim();
  if (!raw) {
    return null;
  }
  const normalized = raw.toLowerCase().startsWith("0x") ? raw.slice(2) : raw;
  const radix = raw.toLowerCase().startsWith("0x") ? 16 : 10;
  const parsed = Number.parseInt(normalized, radix);
  if (Number.isNaN(parsed) || parsed < 0) {
    return null;
  }
  return parsed;
}

export default function App() {
  /* ── State ── */
  const [processes, setProcesses] = useState<ProcessSummary[]>([]);
  const [processQuery, setProcessQuery] = useState("");
  const [selectedPid, setSelectedPid] = useState<number | null>(null);
  const [session, setSession] = useState<SessionInfo | null>(null);
  const [showProcessPicker, setShowProcessPicker] = useState(false);

  const [scanRequest, setScanRequest] = useState<ScanRequest>(DEFAULT_REQUEST);
  const [scanRangeStart, setScanRangeStart] = useState("");
  const [scanRangeEnd, setScanRangeEnd] = useState("");
  const [scanInProgress, setScanInProgress] = useState(false);
  const [scanPage, setScanPage] = useState<PagedScanResults>({
    total: 0, page: 0, page_size: DEFAULT_PAGE_SIZE, rows: []
  });

  const [watchList, setWatchList] = useState<WatchEntry[]>([]);
  const [watchDrafts, setWatchDrafts] = useState<Record<number, WatchDraft>>({});
  const [collapsedWatchGroups, setCollapsedWatchGroups] = useState<Record<string, boolean>>({});
  const [selectedWatchAddresses, setSelectedWatchAddresses] = useState<Record<number, boolean>>({});

  const [writeValues, setWriteValues] = useState<Record<number, string>>({});
  const [writeResults, setWriteResults] = useState<Record<number, WriteMemoryResult>>({});

  const [scanPreviousValues, setScanPreviousValues] = useState<Record<number, string>>({});
  const [scanChangedRows, setScanChangedRows] = useState<Record<number, boolean>>({});
  const [watchPreviousValues, setWatchPreviousValues] = useState<Record<number, string>>({});
  const [watchChangedRows, setWatchChangedRows] = useState<Record<number, boolean>>({});

  const [liveRefresh, setLiveRefresh] = useState(true);
  const [liveRefreshMs, setLiveRefreshMs] = useState(500);
  const [lastLiveSyncAt, setLastLiveSyncAt] = useState<number | null>(null);

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [status, setStatus] = useState<string>("Ready");
  const [statusTone, setStatusTone] = useState<StatusTone>("neutral");
  const [statusPulseKey, setStatusPulseKey] = useState(0);
  const [ctImportWarnings, setCtImportWarnings] = useState<string[]>([]);
  const [activeTablePath, setActiveTablePath] = useState<string | null>(null);
  const [manualAddress, setManualAddress] = useState("");
  const [manualValue, setManualValue] = useState("");
  const [manualAlias, setManualAlias] = useState("");
  const [manualType, setManualType] = useState<ValueType>("i32");
  const [pointerTarget, setPointerTarget] = useState("");
  const [pointerMaxDepth, setPointerMaxDepth] = useState(2);
  const [pointerMaxOffset, setPointerMaxOffset] = useState("0x400");
  const [pointerMaxResults, setPointerMaxResults] = useState(2000);
  const [pointerExpanded, setPointerExpanded] = useState(false);
  const [pointerResults, setPointerResults] = useState<PointerScanResults>({
    total: 0,
    rows: []
  });

  /* ── Resize state ── */
  const [watchPanelHeight, setWatchPanelHeight] = useState(180);
  const [scannerPanelWidth, setScannerPanelWidth] = useState(280);
  const [isResizingV, setIsResizingV] = useState(false);
  const [isResizingH, setIsResizingH] = useState(false);
  const [scanColumnWidths, setScanColumnWidths] = useState<number[]>([136, 92, 92, 240, 38]);
  const [watchColumnWidths, setWatchColumnWidths] = useState<number[]>([170, 130, 70, 82, 82, 124, 132]);
  const [columnResize, setColumnResize] = useState<ColumnResizeState>(null);
  const appRef = useRef<HTMLDivElement>(null);
  const statusResetTimerRef = useRef<number | null>(null);
  const writeResultTimersRef = useRef<Map<number, number>>(new Map());

  /* ── Window size tracker (temporary) ── */
  const [windowSize, setWindowSize] = useState({ w: window.innerWidth, h: window.innerHeight });
  useEffect(() => {
    const handleResize = () => setWindowSize({ w: window.innerWidth, h: window.innerHeight });
    window.addEventListener('resize', handleResize);
    return () => window.removeEventListener('resize', handleResize);
  }, []);

  const scanInitialRef = useRef<Record<number, string>>({});
  const watchInitialRef = useRef<Record<number, string>>({});

  const hasAttachedProcess = Boolean(session?.attached);
  const selectedProcess =
    selectedPid === null ? null : processes.find((p) => p.pid === selectedPid) ?? null;
  const statusSymbol =
    statusTone === "success" ? "✔" : statusTone === "warn" ? "⚠" : "•";
  const activeTableName = tableDisplayName(activeTablePath);

  const filteredProcesses = useMemo(() => {
    const query = processQuery.trim().toLowerCase();
    if (!query) return processes;
    return processes.filter((process) => {
      const haystack = [
        process.name, process.window_title ?? "",
        process.exe_path ?? "", String(process.pid)
      ].join(" ").toLowerCase();
      return haystack.includes(query);
    });
  }, [processQuery, processes]);

  const pageSummary = useMemo(() => {
    const pages = totalPages(scanPage);
    return `${scanPage.total.toLocaleString()} results | page ${scanPage.page + 1}/${pages}`;
  }, [scanPage]);
  const availableScanModes = useMemo(
    () => (scanRequest.value_type === "byte_array" ? BYTE_ARRAY_SCAN_MODES : SCAN_MODES),
    [scanRequest.value_type]
  );
  const watchDisplayRows = useMemo<WatchDisplayRow[]>(() => {
    if (watchList.length === 0) {
      return [];
    }

    const sorted = [...watchList].sort((left, right) => {
      const leftPath = normalizeWatchGroupPath(left).join("\u0001");
      const rightPath = normalizeWatchGroupPath(right).join("\u0001");
      return leftPath.localeCompare(rightPath) || left.address - right.address;
    });

    const groupCounts = new Map<string, number>();
    for (const watch of sorted) {
      const path = normalizeWatchGroupPath(watch);
      for (let depth = 0; depth < path.length; depth += 1) {
        const key = toWatchGroupKey(path.slice(0, depth + 1));
        groupCounts.set(key, (groupCounts.get(key) ?? 0) + 1);
      }
    }

    const seenGroups = new Set<string>();
    const rows: WatchDisplayRow[] = [];

    for (const watch of sorted) {
      const path = normalizeWatchGroupPath(watch);
      let hiddenByAncestor = false;

      for (let depth = 0; depth < path.length; depth += 1) {
        const partial = path.slice(0, depth + 1);
        const key = toWatchGroupKey(partial);
        if (!seenGroups.has(key)) {
          rows.push({
            kind: "group",
            key,
            depth,
            label: path[depth] ?? "Group",
            childCount: groupCounts.get(key) ?? 0,
            hidden: hiddenByAncestor
          });
          seenGroups.add(key);
        }
        if (collapsedWatchGroups[key]) {
          hiddenByAncestor = true;
        }
      }

      rows.push({
        kind: "entry",
        key: `entry-${watch.address}`,
        watch,
        depth: path.length,
        hidden: hiddenByAncestor
      });
    }

    return rows;
  }, [collapsedWatchGroups, watchList]);
  const selectedWatches = useMemo(
    () => watchList.filter((watch) => Boolean(selectedWatchAddresses[watch.address])),
    [watchList, selectedWatchAddresses]
  );
  const selectedWatchCount = selectedWatches.length;
  const allWatchesSelected = watchList.length > 0 && selectedWatchCount === watchList.length;

  useEffect(() => {
    if (!availableScanModes.includes(scanRequest.mode)) {
      setScanRequest((prev) => ({ ...prev, mode: availableScanModes[0] }));
    }
  }, [availableScanModes, scanRequest.mode]);

  /* ── Resize handlers ── */
  const handleResizeVStart = useCallback((e: React.MouseEvent) => {
    e.preventDefault();
    setIsResizingV(true);
  }, []);

  const handleResizeHStart = useCallback((e: React.MouseEvent) => {
    e.preventDefault();
    setIsResizingH(true);
  }, []);

  const handleColumnResizeStart = useCallback(
    (table: TableKind, index: number, e: React.MouseEvent) => {
      e.preventDefault();
      e.stopPropagation();
      const widths = table === "scan" ? scanColumnWidths : watchColumnWidths;
      const startWidth = widths[index];
      if (startWidth === undefined) {
        return;
      }
      setColumnResize({
        table,
        index,
        startX: e.clientX,
        startWidth
      });
    },
    [scanColumnWidths, watchColumnWidths]
  );

  useEffect(() => {
    if (!isResizingV && !isResizingH) return;

    const handleMouseMove = (e: MouseEvent) => {
      if (!appRef.current) return;
      const appRect = appRef.current.getBoundingClientRect();
      
      if (isResizingV) {
        const newHeight = appRect.bottom - e.clientY - 18;
        setWatchPanelHeight(Math.max(60, Math.min(newHeight, appRect.height - 150)));
      }
      
      if (isResizingH) {
        const newWidth = appRect.right - e.clientX;
        setScannerPanelWidth(Math.max(240, Math.min(newWidth, appRect.width - 250)));
      }
    };

    const handleMouseUp = () => {
      setIsResizingV(false);
      setIsResizingH(false);
    };

    document.addEventListener('mousemove', handleMouseMove);
    document.addEventListener('mouseup', handleMouseUp);
    return () => {
      document.removeEventListener('mousemove', handleMouseMove);
      document.removeEventListener('mouseup', handleMouseUp);
    };
  }, [isResizingV, isResizingH]);

  useEffect(() => {
    if (!columnResize) {
      return;
    }

    const minWidthsByTable: Record<TableKind, number[]> = {
      scan: [110, 70, 70, 120, 30],
      watch: [130, 90, 60, 70, 70, 100, 110]
    };

    const handleMove = (e: MouseEvent) => {
      const delta = e.clientX - columnResize.startX;
      const minWidth = minWidthsByTable[columnResize.table][columnResize.index] ?? 60;
      const nextWidth = Math.max(minWidth, Math.round(columnResize.startWidth + delta));

      if (columnResize.table === "scan") {
        setScanColumnWidths((prev) => {
          const next = [...prev];
          next[columnResize.index] = nextWidth;
          return next;
        });
        return;
      }

      setWatchColumnWidths((prev) => {
        const next = [...prev];
        next[columnResize.index] = nextWidth;
        return next;
      });
    };

    const handleUp = () => setColumnResize(null);
    const prevCursor = document.body.style.cursor;
    const prevSelect = document.body.style.userSelect;
    document.body.style.cursor = "col-resize";
    document.body.style.userSelect = "none";

    window.addEventListener("mousemove", handleMove);
    window.addEventListener("mouseup", handleUp);
    return () => {
      document.body.style.cursor = prevCursor;
      document.body.style.userSelect = prevSelect;
      window.removeEventListener("mousemove", handleMove);
      window.removeEventListener("mouseup", handleUp);
    };
  }, [columnResize]);

  /* ── Snapshot helpers ── */
  function resetScanSnapshots() {
    scanInitialRef.current = {};
    setScanPreviousValues({});
    setScanChangedRows({});
  }

  function resetWatchSnapshots() {
    watchInitialRef.current = {};
    setWatchPreviousValues({});
    setWatchChangedRows({});
  }

  function seedWatchSnapshots(entries: WatchEntry[]) {
    resetWatchSnapshots();
    for (const entry of entries) {
      watchInitialRef.current[entry.address] = entry.value;
    }
  }

  function applyScanDiff(rows: ScanResultRow[]) {
    const previousValues: Record<number, string> = {};
    const changedFlags: Record<number, boolean> = {};
    for (const row of rows) {
      if (scanInitialRef.current[row.address] === undefined) {
        scanInitialRef.current[row.address] = row.value;
      }
      const initialValue = scanInitialRef.current[row.address];
      previousValues[row.address] = initialValue;
      changedFlags[row.address] = initialValue !== row.value;
    }
    setScanPreviousValues(previousValues);
    setScanChangedRows(changedFlags);
  }

  function applyWatchDiff(entries: WatchEntry[]) {
    const previousValues: Record<number, string> = {};
    const changedFlags: Record<number, boolean> = {};
    for (const watch of entries) {
      if (watchInitialRef.current[watch.address] === undefined) {
        watchInitialRef.current[watch.address] = watch.value;
      }
      const initialValue = watchInitialRef.current[watch.address];
      previousValues[watch.address] = initialValue;
      changedFlags[watch.address] = initialValue !== watch.value;
    }
    setWatchPreviousValues(previousValues);
    setWatchChangedRows(changedFlags);
  }

  function clearWriteResultTimer(address: number) {
    const timerId = writeResultTimersRef.current.get(address);
    if (timerId !== undefined) {
      window.clearTimeout(timerId);
      writeResultTimersRef.current.delete(address);
    }
  }

  function clearAllWriteResultTimers() {
    for (const timerId of writeResultTimersRef.current.values()) {
      window.clearTimeout(timerId);
    }
    writeResultTimersRef.current.clear();
  }

  function storeWriteResult(
    address: number,
    result: WriteMemoryResult,
    autoClearMs = 3200
  ) {
    setWriteResults((prev) => ({ ...prev, [address]: result }));
    clearWriteResultTimer(address);
    const timerId = window.setTimeout(() => {
      setWriteResults((prev) => {
        if (!(address in prev)) {
          return prev;
        }
        const next = { ...prev };
        delete next[address];
        return next;
      });
      writeResultTimersRef.current.delete(address);
    }, autoClearMs);
    writeResultTimersRef.current.set(address, timerId);
  }

  function resetWriteResultState() {
    clearAllWriteResultTimers();
    setWriteResults({});
  }

  function announceStatus(
    message: string,
    tone: StatusTone = "info",
    options?: StatusOptions
  ) {
    if (statusResetTimerRef.current !== null) {
      window.clearTimeout(statusResetTimerRef.current);
      statusResetTimerRef.current = null;
    }

    setStatus(message);
    setStatusTone(tone);
    setStatusPulseKey((prev) => prev + 1);

    if (tone === "neutral") {
      return;
    }

    const autoClearMs = options?.autoClearMs ?? 3200;
    statusResetTimerRef.current = window.setTimeout(() => {
      setStatus("Ready");
      setStatusTone("neutral");
      statusResetTimerRef.current = null;
    }, autoClearMs);
  }

  useEffect(() => {
    return () => {
      if (statusResetTimerRef.current !== null) {
        window.clearTimeout(statusResetTimerRef.current);
      }
      clearAllWriteResultTimers();
    };
  }, []);

  /* ── API helpers ── */
  async function refreshProcesses() {
    const loadedProcesses = await api.listProcesses();
    setProcesses(loadedProcesses);
    setSelectedPid((current) => {
      if (current !== null && loadedProcesses.some((p) => p.pid === current)) return current;
      return loadedProcesses[0]?.pid ?? null;
    });
  }

  async function refreshResults(page = scanPage.page) {
    const results = await api.getScanResults(page, scanRequest.page_size ?? DEFAULT_PAGE_SIZE);
    setScanPage(results);
    applyScanDiff(results.rows);
  }

  async function refreshResultsIfScanExists(page = scanPage.page) {
    try {
      await refreshResults(page);
    } catch (err) {
      const message =
        err instanceof Error ? err.message.toLowerCase() : String(err).toLowerCase();
      // Loading/using a watch table is valid without an active scan.
      if (message.includes("no active scan exists")) {
        return;
      }
      throw err;
    }
  }

  async function refreshWatch() {
    const watches = await api.listWatch();
    setWatchList(watches);
    applyWatchDiff(watches);
  }

  async function autosaveActiveTable() {
    if (!activeTablePath || !hasAttachedProcess) {
      return;
    }

    const normalizedPath = activeTablePath.toLowerCase().trim();
    try {
      if (normalizedPath.endsWith(".ct")) {
        await api.saveCheatEngineTable(activeTablePath);
        return;
      }
      if (normalizedPath.endsWith(".json")) {
        const migratedPath = canonicalCtPath(activeTablePath);
        const savedPath = await api.saveCheatEngineTable(migratedPath);
        if (savedPath !== activeTablePath) {
          setActiveTablePath(savedPath);
        }
        return;
      }
      const fallbackPath = canonicalCtPath(activeTablePath);
      const savedPath = await api.saveCheatEngineTable(fallbackPath);
      if (savedPath !== activeTablePath) {
        setActiveTablePath(savedPath);
      }
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Project autosave failed"
      );
    }
  }

  async function bootstrap() {
    setBusy(true);
    setError(null);
    try {
      const [loadedProcesses, currentSession] = await Promise.all([
        api.listProcesses(), api.sessionInfo()
      ]);
      setProcesses(loadedProcesses);
      setSelectedPid(currentSession?.pid ?? loadedProcesses[0]?.pid ?? null);
      setSession(currentSession);
      if (currentSession) {
        const [results, watches] = await Promise.all([
          api.getScanResults(0, scanRequest.page_size ?? DEFAULT_PAGE_SIZE).catch(() => ({
            total: 0, page: 0, page_size: DEFAULT_PAGE_SIZE, rows: []
          })),
          api.listWatch().catch(() => [])
        ]);
        setScanPage(results);
        setWatchList(watches);
        applyScanDiff(results.rows);
        applyWatchDiff(watches);
      }
      announceStatus("Environment loaded", "success");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to bootstrap app");
    } finally {
      setBusy(false);
    }
  }

  useEffect(() => { void bootstrap(); }, []);

  useEffect(() => {
    setWatchDrafts((prev) => {
      const next: Record<number, WatchDraft> = {};
      for (const watch of watchList) {
        next[watch.address] = prev[watch.address] ?? toWatchDraft(watch);
      }
      return next;
    });
  }, [watchList]);

  useEffect(() => {
    const validKeys = new Set<string>();
    for (const watch of watchList) {
      const path = normalizeWatchGroupPath(watch);
      for (let depth = 0; depth < path.length; depth += 1) {
        validKeys.add(toWatchGroupKey(path.slice(0, depth + 1)));
      }
    }

    setCollapsedWatchGroups((prev) => {
      const next: Record<string, boolean> = {};
      let changed = false;
      for (const [key, value] of Object.entries(prev)) {
        if (validKeys.has(key)) {
          next[key] = value;
        } else {
          changed = true;
        }
      }
      return changed ? next : prev;
    });
  }, [watchList]);

  useEffect(() => {
    const validAddresses = new Set(watchList.map((watch) => watch.address));
    setSelectedWatchAddresses((prev) => {
      const next: Record<number, boolean> = {};
      let changed = false;
      for (const [key, selected] of Object.entries(prev)) {
        const address = Number(key);
        if (Number.isNaN(address)) {
          changed = true;
          continue;
        }
        if (validAddresses.has(address) && selected) {
          next[address] = true;
        } else {
          changed = true;
        }
      }
      return changed ? next : prev;
    });
  }, [watchList]);

  useEffect(() => {
    if (!hasAttachedProcess || !liveRefresh) return;
    let disposed = false;
    let inFlight = false;
    const loop = async () => {
      if (inFlight || scanInProgress) return;
      inFlight = true;
      try {
        await api.tickProcess().catch(() => undefined);
        const [results, watches] = await Promise.all([
          api.getScanResults(scanPage.page, scanRequest.page_size ?? DEFAULT_PAGE_SIZE).catch(() => null),
          api.listWatch().catch(() => null)
        ]);
        if (disposed) return;
        if (results) { setScanPage(results); applyScanDiff(results.rows); }
        if (watches) { setWatchList(watches); applyWatchDiff(watches); }
        setLastLiveSyncAt(Date.now());
      } finally { inFlight = false; }
    };
    void loop();
    const timer = window.setInterval(() => { void loop(); }, liveRefreshMs);
    return () => { disposed = true; window.clearInterval(timer); };
  }, [hasAttachedProcess, liveRefresh, liveRefreshMs, scanInProgress, scanPage.page, scanRequest.page_size]);

  /* ── Action runners ── */
  async function runAction(
    label: string,
    action: () => Promise<void>,
    options?: { toggleBusy?: boolean }
  ) {
    const toggleBusy = options?.toggleBusy ?? true;
    if (toggleBusy) {
      setBusy(true);
    }
    setError(null);
    try { await action(); announceStatus(label, "success"); }
    catch (err) { setError(err instanceof Error ? err.message : `Action failed: ${label}`); }
    finally {
      if (toggleBusy) {
        setBusy(false);
      }
    }
  }

  async function runScanAction(label: string, action: () => Promise<void>) {
    setBusy(true); setScanInProgress(true); setError(null);
    try { await action(); announceStatus(label, "success"); }
    catch (err) {
      const message = err instanceof Error ? err.message : `Action failed: ${label}`;
      if (message.toLowerCase().includes("scan canceled")) announceStatus("Scan canceled", "warn");
      else setError(message);
    }
    finally { setScanInProgress(false); setBusy(false); }
  }

  async function saveTableWithDialog() {
    setBusy(true); setError(null);
    try {
      const selectedPath = await api.pickSaveCheatEngineTablePath();
      if (!selectedPath) {
        announceStatus("Save canceled", "warn");
        return;
      }
      const savedPath = await api.saveCheatEngineTable(selectedPath);
      setActiveTablePath(savedPath);
      announceStatus(`Table saved: ${savedPath}`, "success");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save table");
    } finally {
      setBusy(false);
    }
  }

  async function loadTableWithDialog() {
    setBusy(true); setError(null);
    try {
      const selectedPath = await api.pickLoadWatchTablePath();
      if (!selectedPath) {
        announceStatus("Load canceled", "warn");
        return;
      }

      const isCheatTable = selectedPath.toLowerCase().endsWith(".ct");
      if (isCheatTable) {
        const summary = await api.loadCheatEngineTable(selectedPath);
        setActiveTablePath(selectedPath);
        setCtImportWarnings(summary.warnings);
        setWatchDrafts({});
        setCollapsedWatchGroups({});
        setSelectedWatchAddresses({});
        setWatchList(summary.entries);
        seedWatchSnapshots(summary.entries);
        applyWatchDiff(summary.entries);
        await refreshWatch();

        const tone = summary.skipped > 0 ? "warn" : "success";
        const message =
          summary.skipped > 0
            ? `CT imported: ${summary.imported} entries (${summary.skipped} skipped)`
            : `CT imported: ${summary.imported} entries`;
        announceStatus(message, tone, { autoClearMs: 4800 });
        return;
      }

      const loaded = await api.loadWatchTable(selectedPath);
      const migratedPath = canonicalCtPath(selectedPath);
      const savedCtPath = await api.saveCheatEngineTable(migratedPath);
      setActiveTablePath(savedCtPath);
      setCtImportWarnings([]);
      setWatchDrafts({});
      setCollapsedWatchGroups({});
      setSelectedWatchAddresses({});
      setWatchList(loaded);
      seedWatchSnapshots(loaded);
      applyWatchDiff(loaded);
      await refreshWatch();
      announceStatus(
        `Legacy table migrated to CT: ${savedCtPath} (${loaded.length} entries)`,
        "warn",
        { autoClearMs: 5200 }
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load table");
    } finally {
      setBusy(false);
    }
  }

  /* ── Watch draft helpers ── */
  function updateWatchDraft(address: number, patch: Partial<WatchDraft>) {
    setWatchDrafts((prev) => {
      const current = prev[address] ?? { alias: "", value_type: scanRequest.value_type, value: "" };
      return { ...prev, [address]: { ...current, ...patch } };
    });
  }

  async function saveWatchDraft(watch: WatchEntry) {
    const draft = watchDrafts[watch.address] ?? toWatchDraft(watch);
    await api.updateWatch({
      address: watch.address,
      alias: draft.alias.trim() ? draft.alias.trim() : null,
      value_type: draft.value_type,
      value: draft.value
    });
    await refreshWatch();
    await autosaveActiveTable();
  }

  async function writeWatchDraft(watch: WatchEntry) {
    const draft = watchDrafts[watch.address] ?? toWatchDraft(watch);
    const valueToWrite = draft.value.trim() ? draft.value : watch.value;
    const writeResult = await api.writeWatchValue({
      address: watch.address, value_type: draft.value_type, value: valueToWrite
    });
    storeWriteResult(watch.address, writeResult);
    if (writeResult.status === "ok") {
      await api.updateWatch({
        address: watch.address,
        alias: draft.alias.trim() ? draft.alias.trim() : null,
        value_type: draft.value_type,
        value: valueToWrite
      });
      await Promise.all([refreshResultsIfScanExists(), refreshWatch()]);
      await autosaveActiveTable();
    }
  }

  function toggleWatchSelected(address: number, selected: boolean) {
    setSelectedWatchAddresses((prev) => {
      if (!selected) {
        if (!prev[address]) {
          return prev;
        }
        const next = { ...prev };
        delete next[address];
        return next;
      }
      return { ...prev, [address]: true };
    });
  }

  function setAllWatchSelected(selected: boolean) {
    if (!selected) {
      setSelectedWatchAddresses({});
      return;
    }
    const next: Record<number, boolean> = {};
    for (const watch of watchList) {
      next[watch.address] = true;
    }
    setSelectedWatchAddresses(next);
  }

  async function batchSetWatchFrozen(frozen: boolean) {
    if (selectedWatches.length === 0) {
      throw new Error("Select at least one watch entry first.");
    }

    const outcomes = await Promise.allSettled(
      selectedWatches.map(async (watch) => {
        await api.setWatchFrozen(watch.address, frozen);
      })
    );
    const failed = outcomes.filter((result) => result.status === "rejected").length;
    const succeeded = outcomes.length - failed;
    if (succeeded > 0) {
      await refreshWatch();
      await autosaveActiveTable();
    }
    if (failed > 0) {
      throw new Error(
        `Batch ${frozen ? "freeze" : "unfreeze"} completed with errors (${succeeded}/${outcomes.length} succeeded).`
      );
    }
  }

  async function batchRemoveSelectedWatches() {
    if (selectedWatches.length === 0) {
      throw new Error("Select at least one watch entry first.");
    }

    const outcomes = await Promise.allSettled(
      selectedWatches.map(async (watch) => {
        await api.removeWatch(watch.address);
        delete watchInitialRef.current[watch.address];
      })
    );
    const failed = outcomes.filter((result) => result.status === "rejected").length;
    const succeeded = outcomes.length - failed;
    if (succeeded > 0) {
      await refreshWatch();
      await autosaveActiveTable();
    }
    setSelectedWatchAddresses({});
    if (failed > 0) {
      throw new Error(`Batch remove completed with errors (${succeeded}/${outcomes.length} succeeded).`);
    }
  }

  async function batchWriteSelectedWatches() {
    if (selectedWatches.length === 0) {
      throw new Error("Select at least one watch entry first.");
    }

    let succeeded = 0;
    for (const watch of selectedWatches) {
      const draft = watchDrafts[watch.address] ?? toWatchDraft(watch);
      const valueToWrite = draft.value.trim() ? draft.value : watch.value;
      const result = await api.writeWatchValue({
        address: watch.address,
        value_type: draft.value_type,
        value: valueToWrite
      });
      storeWriteResult(watch.address, result);
      if (result.status !== "ok") {
        continue;
      }
      await api.updateWatch({
        address: watch.address,
        alias: draft.alias.trim() ? draft.alias.trim() : null,
        value_type: draft.value_type,
        value: valueToWrite
      });
      succeeded += 1;
    }

    if (succeeded > 0) {
      await Promise.all([refreshResultsIfScanExists(), refreshWatch()]);
      await autosaveActiveTable();
    }
    if (succeeded !== selectedWatches.length) {
      throw new Error(
        `Batch write completed with errors (${succeeded}/${selectedWatches.length} succeeded).`
      );
    }
  }

  async function addManualWatch() {
    const address = parseAddressInput(manualAddress);
    if (address === null) {
      throw new Error("Invalid manual address. Use hex like 0x1234ABCD");
    }

    await api.addWatch({
      address,
      alias: manualAlias.trim() ? manualAlias.trim() : null,
      frozen: false,
      value_type: manualType,
      value: manualValue.trim()
    });
    await refreshWatch();
    await autosaveActiveTable();
    setManualAddress("");
    setManualValue("");
    setManualAlias("");
  }

  function buildPointerRequest() {
    const targetAddress = parseAddressInput(pointerTarget);
    if (targetAddress === null) {
      throw new Error("Invalid pointer target address. Use hex like 0x1234ABCD");
    }
    const maxOffset = parseUnsignedInput(pointerMaxOffset);
    if (maxOffset === null) {
      throw new Error("Invalid pointer max offset. Use decimal or hex (e.g. 1024 or 0x400)");
    }
    const range = parseOptionalScanRange(scanRangeStart, scanRangeEnd);
    return {
      target_address: targetAddress,
      max_depth: Math.max(1, Math.min(5, pointerMaxDepth)),
      max_offset: maxOffset,
      max_results: Math.max(1, Math.min(20000, pointerMaxResults)),
      ...range
    };
  }

  function buildRequest(page = 0): ScanRequest {
    const range = parseOptionalScanRange(scanRangeStart, scanRangeEnd);
    const defaultAlignment = scanRequest.value_type === "byte_array" ? 1 : 4;
    return {
      ...scanRequest, ...range,
      value: scanRequest.value?.trim() ? scanRequest.value.trim() : null,
      secondary_value: scanRequest.secondary_value?.trim()
        ? scanRequest.secondary_value.trim()
        : null,
      aob_offsets:
        scanRequest.value_type === "byte_array" && scanRequest.aob_offsets?.trim()
          ? scanRequest.aob_offsets.trim()
          : null,
      invert_match: Boolean(scanRequest.invert_match),
      input_is_hex: scanRequest.value_type === "byte_array" ? false : Boolean(scanRequest.input_is_hex),
      fast_scan: scanRequest.fast_scan ?? true,
      alignment: scanRequest.alignment ?? defaultAlignment,
      scan_writable: Boolean(scanRequest.scan_writable),
      scan_executable: Boolean(scanRequest.scan_executable),
      scan_copy_on_write: Boolean(scanRequest.scan_copy_on_write),
      page, page_size: scanRequest.page_size ?? DEFAULT_PAGE_SIZE
    };
  }

  const canGoPrev = scanPage.page > 0;
  const canGoNext = scanPage.page + 1 < totalPages(scanPage);

  function renderResizableHeader(label: string, table: TableKind, index: number, isLast = false) {
    const active = columnResize?.table === table && columnResize.index === index;
    return (
      <th>
        <span className="th-label">{label}</span>
        {!isLast && (
          <span
            className={`col-resizer${active ? " active" : ""}`}
            role="separator"
            aria-label={`Resize ${label} column`}
            title={`Drag to resize ${label}`}
            onMouseDown={(e) => handleColumnResizeStart(table, index, e)}
          />
        )}
      </th>
    );
  }

  /* ══════════════════════════════════
     RENDER — Cheat Engine compact layout
     ══════════════════════════════════ */
  return (
    <div className="app" ref={appRef}>

      {/* ── TOOLBAR ── */}
      <header className="toolbar">
        <span className="toolbar-brand">MemEngine</span>
        {activeTableName && (
          <>
            <span className="toolbar-sep" />
            <span className="toolbar-project" title={activeTablePath ?? undefined}>
              {activeTableName}
            </span>
          </>
        )}
        <span className="toolbar-sep" />

        <div className="toolbar-process">
          <button
            onClick={() => {
              void runAction("Process list refreshed", refreshProcesses);
              setShowProcessPicker(true);
            }}
          >
            {hasAttachedProcess
              ? `${session?.process_name ?? "Process"}`
              : "Open Process"}
          </button>
          {hasAttachedProcess && (
            <>
              <span className="toolbar-pid">PID {session?.pid}</span>
              <span className="toolbar-status attached">Attached</span>
              <button
                disabled={busy}
                onClick={() =>
                  void runAction("Process detached", async () => {
                    await api.detachProcess();
                    setSession(null);
                    setActiveTablePath(null);
                    setCtImportWarnings([]);
                    setScanPage({ total: 0, page: 0, page_size: DEFAULT_PAGE_SIZE, rows: [] });
                    setWatchList([]); setWatchDrafts({}); setCollapsedWatchGroups({}); setSelectedWatchAddresses({}); resetWriteResultState(); setWriteValues({});
                    setPointerResults({ total: 0, rows: [] });
                    setPointerTarget("");
                    setPointerExpanded(false);
                    resetScanSnapshots(); resetWatchSnapshots();
                  })
                }
              >
                Detach
              </button>
            </>
          )}
          {!hasAttachedProcess && (
            <span className="toolbar-status detached">No process</span>
          )}
        </div>

        <span className="toolbar-spacer" />

        <div className="toolbar-actions">
          <label className="live-toggle">
            <input
              type="checkbox"
              checked={liveRefresh}
              onChange={(e) => setLiveRefresh(e.target.checked)}
            />
            Live
          </label>
          <select
            value={String(liveRefreshMs)}
            title="Live refresh interval"
            onChange={(e) => setLiveRefreshMs(Number(e.target.value))}
          >
            {LIVE_INTERVAL_OPTIONS.map((ms) => (
              <option key={ms} value={ms}>
                {ms}ms
              </option>
            ))}
          </select>
          <span className="toolbar-sep" />
          <button
            disabled={busy || !hasAttachedProcess}
            onClick={() => void saveTableWithDialog()}
          >
            Save Table
          </button>
          <button
            disabled={busy || !hasAttachedProcess}
            onClick={() => void loadTableWithDialog()}
          >
            Load Table
          </button>
        </div>
      </header>

      {/* ── WORKSPACE: Results + Scanner ── */}
      <div className="workspace">

        {/* ── LEFT: Scan Results ── */}
        <section className="results-panel">
          <div className="panel-header">
            <h2>Scan Results</h2>
            <span className="spacer" />
            <span className="info">{pageSummary}</span>
            <button
              className="btn-sm"
              disabled={busy || !hasAttachedProcess}
              onClick={() => void runAction("Results refreshed", () => refreshResults())}
            >
              Refresh
            </button>
          </div>

          <div className="results-scroll">
            <table className="tbl tbl-results">
              <colgroup>
                <col className="col-addr" style={{ width: `${scanColumnWidths[0]}px` }} />
                <col className="col-val" style={{ width: `${scanColumnWidths[1]}px` }} />
                <col className="col-prev" style={{ width: `${scanColumnWidths[2]}px` }} />
                <col className="col-write" style={{ width: `${scanColumnWidths[3]}px` }} />
                <col className="col-act" style={{ width: `${scanColumnWidths[4]}px` }} />
              </colgroup>
              <thead>
                <tr>
                  {renderResizableHeader("Address", "scan", 0)}
                  {renderResizableHeader("Value", "scan", 1)}
                  {renderResizableHeader("Previous", "scan", 2)}
                  {renderResizableHeader("Write", "scan", 3)}
                  {renderResizableHeader("+", "scan", 4, true)}
                </tr>
              </thead>
              <tbody>
                {scanPage.rows.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="empty-msg">
                      No results — run a scan first
                    </td>
                  </tr>
                ) : (
                  scanPage.rows.map((row) => {
                    const changed = scanChangedRows[row.address] ?? false;
                    return (
                      <tr key={row.address}>
                        <td className="mono">{formatAddress(row.address)}</td>
                        <td className={`mono${changed ? " changed" : ""}`}>{row.value}</td>
                        <td className={`mono${changed ? " changed" : ""}`}>
                          {scanPreviousValues[row.address] ?? row.value}
                        </td>
                        <td>
                          <div className="write-inline">
                            <input
                              value={writeValues[row.address] ?? row.value}
                              onChange={(e) =>
                                setWriteValues((prev) => ({ ...prev, [row.address]: e.target.value }))
                              }
                            />
                            <button
                              className="btn-sm"
                              disabled={busy || !hasAttachedProcess}
                              onClick={() =>
                                void runAction(`Write ${formatAddress(row.address)}`, async () => {
                                  const result = await api.writeMemory({
                                    address: row.address,
                                    value_type: scanRequest.value_type,
                                    value: writeValues[row.address] ?? row.value
                                  });
                                  storeWriteResult(row.address, result);
                                  if (result.status === "ok") await refreshResults();
                                })
                              }
                            >
                              W
                            </button>
                          </div>
                          {writeResults[row.address] && (
                            <small className={`write-msg ${writeResults[row.address].status === "ok" ? "ok" : "error"}`}>
                              {writeResults[row.address].message}
                            </small>
                          )}
                        </td>
                        <td>
                          <button
                            className="btn-sm btn-accent"
                            disabled={busy || !hasAttachedProcess}
                            title="Add to watch list"
                            onClick={() =>
                              void runAction(`Watch ${formatAddress(row.address)}`, async () => {
                                await api.addWatch({
                                  address: row.address, alias: null, frozen: false,
                                  value_type: scanRequest.value_type,
                                  value: writeValues[row.address] ?? row.value
                                });
                                await refreshWatch();
                                await autosaveActiveTable();
                              })
                            }
                          >
                            +
                          </button>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>

          <div className="pagination-bar">
            <button
              className="btn-sm"
              disabled={busy || !canGoPrev}
              onClick={() => void runAction("Prev page", () => refreshResults(scanPage.page - 1))}
            >
              ◄
            </button>
            <span>Page {scanPage.page + 1} / {totalPages(scanPage)}</span>
            <button
              className="btn-sm"
              disabled={busy || !canGoNext}
              onClick={() => void runAction("Next page", () => refreshResults(scanPage.page + 1))}
            >
              ►
            </button>
            <span className="spacer" />
            <span>{scanPage.total.toLocaleString()} hits</span>
          </div>
        </section>

        {/* ── Horizontal resize handle ── */}
        <div
          className={`resize-handle-h${isResizingH ? ' dragging' : ''}`}
          onMouseDown={handleResizeHStart}
          title="Drag to resize Scanner"
        />

        {/* ── RIGHT: Scanner controls ── */}
        <section className="scanner-panel" style={{ width: scannerPanelWidth }}>
          <div className="panel-header">
            <h2>Scanner</h2>
            <span className="spacer" />
            <span className="info" style={{ color: hasAttachedProcess ? "#22C55E" : undefined }}>
              {hasAttachedProcess ? "● Active" : "○ Idle"}
            </span>
          </div>

          <div className="scanner-body">
            <div className="scan-buttons">
              <button
                className="btn-primary"
                disabled={busy || !hasAttachedProcess}
                onClick={() =>
                  void runScanAction("First scan completed", async () => {
                    resetScanSnapshots();
                    const page = await api.firstScan(buildRequest(0));
                    setScanPage(page);
                    applyScanDiff(page.rows);
                  })
                }
              >
                First Scan
              </button>
              <button
                className="btn-accent"
                disabled={busy || !hasAttachedProcess}
                onClick={() =>
                  void runScanAction("Next scan completed", async () => {
                    const page = await api.nextScan(buildRequest(0));
                    setScanPage(page);
                    applyScanDiff(page.rows);
                  })
                }
              >
                Next Scan
              </button>
              <button
                disabled={busy || !hasAttachedProcess}
                onClick={() =>
                  void runAction("Scan state restored", async () => {
                    const page = await api.undoScan();
                    setScanPage(page);
                    applyScanDiff(page.rows);
                  })
                }
              >
                Undo
              </button>
              <button
                className="btn-danger"
                disabled={!hasAttachedProcess || !scanInProgress}
                onClick={() =>
                  void api
                    .cancelScan()
                    .then(() => announceStatus("Cancel requested", "warn"))
                    .catch((err) =>
                      setError(err instanceof Error ? err.message : "Failed to cancel")
                    )
                }
              >
                Stop
              </button>
            </div>

            {scanInProgress && (
              <div className="scan-progress" role="progressbar" aria-label="Scan in progress">
                <div className="scan-progress-bar" />
              </div>
            )}

            <div className="field">
              <label>Value</label>
              <input
                type="text"
                placeholder={
                  scanRequest.value_type === "byte_array"
                    ? "AOB pattern, ex: 8B 45 ?? 89"
                    : "value (required for exact/bigger/smaller/between)"
                }
                value={scanRequest.value ?? ""}
                onChange={(e) => setScanRequest((prev) => ({ ...prev, value: e.target.value }))}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && hasAttachedProcess) {
                    e.preventDefault();
                    void runScanAction("Next scan completed", async () => {
                      const page = await api.nextScan(buildRequest(0));
                      setScanPage(page);
                      applyScanDiff(page.rows);
                    });
                  }
                }}
              />
            </div>

            <div className="field-row">
              <div className="field">
                <label>Value Type</label>
                <select
                  value={scanRequest.value_type}
                  onChange={(e) =>
                    setScanRequest((prev) => {
                      const nextType = e.target.value as ValueType;
                      return {
                        ...prev,
                        value_type: nextType,
                        input_is_hex: nextType === "byte_array" ? false : prev.input_is_hex,
                        alignment:
                          nextType === "byte_array"
                            ? prev.alignment ?? 1
                            : prev.alignment ?? 4
                      };
                    })
                  }
                >
                  {VALUE_TYPES.map((vt) => (
                    <option key={vt} value={vt}>{vt}</option>
                  ))}
                </select>
              </div>

              <div className="field">
                <label>Scan Mode</label>
                <select
                  value={scanRequest.mode}
                  onChange={(e) =>
                    setScanRequest((prev) => ({ ...prev, mode: e.target.value as ScanMode }))
                  }
                >
                  {availableScanModes.map((m) => (
                    <option key={m} value={m}>{modeLabel(m)}</option>
                  ))}
                </select>
              </div>

              <div className="field">
                <label>Page Size</label>
                <select
                  value={String(scanRequest.page_size ?? DEFAULT_PAGE_SIZE)}
                  onChange={(e) =>
                    setScanRequest((prev) => ({
                      ...prev,
                      page_size: Number(e.target.value)
                    }))
                  }
                >
                  {PAGE_SIZE_OPTIONS.map((size) => (
                    <option key={size} value={size}>{size}</option>
                  ))}
                </select>
              </div>
            </div>

            {scanRequest.mode === "between" && (
              <div className="field">
                <label>Value 2 (Between)</label>
                <input
                  type="text"
                  placeholder="upper/lower bound"
                  value={scanRequest.secondary_value ?? ""}
                  onChange={(e) =>
                    setScanRequest((prev) => ({ ...prev, secondary_value: e.target.value }))
                  }
                />
              </div>
            )}

            {scanRequest.value_type === "byte_array" && (
              <div className="field">
                <label>AOB Offsets</label>
                <input
                  type="text"
                  placeholder="optional: 0x10, -8, 32"
                  value={scanRequest.aob_offsets ?? ""}
                  onChange={(e) =>
                    setScanRequest((prev) => ({ ...prev, aob_offsets: e.target.value }))
                  }
                />
              </div>
            )}

            <div className="scan-toggle-row">
              {scanRequest.value_type !== "byte_array" && (
                <label className="live-toggle">
                  <input
                    type="checkbox"
                    checked={Boolean(scanRequest.input_is_hex)}
                    onChange={(e) =>
                      setScanRequest((prev) => ({ ...prev, input_is_hex: e.target.checked }))
                    }
                  />
                  Hex
                </label>
              )}
              <label className="live-toggle">
                <input
                  type="checkbox"
                  checked={Boolean(scanRequest.invert_match)}
                  onChange={(e) =>
                    setScanRequest((prev) => ({ ...prev, invert_match: e.target.checked }))
                  }
                />
                Not
              </label>
              <label className="live-toggle">
                <input
                  type="checkbox"
                  checked={Boolean(scanRequest.fast_scan)}
                  onChange={(e) =>
                    setScanRequest((prev) => ({ ...prev, fast_scan: e.target.checked }))
                  }
                />
                Fast Scan
              </label>
            </div>

            <div className="scan-advanced-row">
              <div className="field alignment-field">
                <label>Alignment</label>
                <input
                  type="number"
                  min={1}
                  value={scanRequest.alignment ?? (scanRequest.value_type === "byte_array" ? 1 : 4)}
                  onChange={(e) =>
                    setScanRequest((prev) => ({
                      ...prev,
                      alignment: Math.max(1, Number(e.target.value) || 1)
                    }))
                  }
                />
              </div>
              <div className="scan-perms-row">
              <label className="live-toggle">
                <input
                  type="checkbox"
                  checked={Boolean(scanRequest.scan_writable)}
                  onChange={(e) =>
                    setScanRequest((prev) => ({ ...prev, scan_writable: e.target.checked }))
                  }
                />
                Writable
              </label>
              <label className="live-toggle">
                <input
                  type="checkbox"
                  checked={Boolean(scanRequest.scan_executable)}
                  onChange={(e) =>
                    setScanRequest((prev) => ({ ...prev, scan_executable: e.target.checked }))
                  }
                />
                Executable
              </label>
              <label className="live-toggle">
                <input
                  type="checkbox"
                  checked={Boolean(scanRequest.scan_copy_on_write)}
                  onChange={(e) =>
                    setScanRequest((prev) => ({ ...prev, scan_copy_on_write: e.target.checked }))
                  }
                />
                CopyOnWrite
              </label>
              </div>
            </div>

            <div className="field-row address-range-row">
              <div className="field">
                <label>Start Addr</label>
                <input
                  type="text"
                  placeholder="0x10000000"
                  style={{ fontFamily: "var(--mono)" }}
                  value={scanRangeStart}
                  onChange={(e) => setScanRangeStart(e.target.value)}
                />
              </div>
              <div className="field">
                <label>End Addr</label>
                <input
                  type="text"
                  placeholder="0x7FFFFFFF"
                  style={{ fontFamily: "var(--mono)" }}
                  value={scanRangeEnd}
                  onChange={(e) => setScanRangeEnd(e.target.value)}
                />
              </div>
            </div>

            <div className="pointer-tool">
              <div className="pointer-head">
                <button
                  className="btn-sm"
                  onClick={() => setPointerExpanded((prev) => !prev)}
                >
                  {pointerExpanded ? "Hide" : "Show"} Pointer Scan
                </button>
                <span className="spacer" />
                <span className="info">{pointerResults.total} chains</span>
              </div>
              {pointerExpanded && (
                <>
                  <div className="pointer-row">
                    <input
                      className="mono"
                      type="text"
                      placeholder="Target addr (hex)"
                      value={pointerTarget}
                      onChange={(e) => setPointerTarget(e.target.value)}
                    />
                    <input
                      type="number"
                      min={1}
                      max={5}
                      value={pointerMaxDepth}
                      onChange={(e) =>
                        setPointerMaxDepth(Math.max(1, Math.min(5, Number(e.target.value) || 1)))
                      }
                      title="Max depth"
                    />
                    <input
                      className="mono"
                      type="text"
                      value={pointerMaxOffset}
                      onChange={(e) => setPointerMaxOffset(e.target.value)}
                      title="Max offset (hex or decimal)"
                    />
                    <input
                      type="number"
                      min={1}
                      max={20000}
                      value={pointerMaxResults}
                      onChange={(e) =>
                        setPointerMaxResults(Math.max(1, Math.min(20000, Number(e.target.value) || 1)))
                      }
                      title="Max results"
                    />
                  </div>
                  <div className="pointer-actions">
                    <button
                      className="btn-sm btn-accent"
                      disabled={busy || !hasAttachedProcess}
                      onClick={() =>
                        void runScanAction("Pointer scan completed", async () => {
                          const result = await api.pointerScan(buildPointerRequest());
                          setPointerResults(result);
                        })
                      }
                    >
                      Find Pointers
                    </button>
                    <button
                      className="btn-sm"
                      disabled={busy || !hasAttachedProcess || pointerResults.total === 0}
                      onClick={() =>
                        void runScanAction("Pointer chains revalidated", async () => {
                          const result = await api.revalidatePointerScan();
                          setPointerResults(result);
                        })
                      }
                    >
                      Revalidate
                    </button>
                  </div>
                  <div className="pointer-list">
                    <table className="tbl tbl-pointer">
                      <colgroup>
                        <col className="col-base" />
                        <col className="col-depth" />
                        <col className="col-offsets" />
                        <col className="col-resolved" />
                        <col className="col-state" />
                        <col className="col-pact" />
                      </colgroup>
                      <thead>
                        <tr>
                          <th>Base</th>
                          <th>D</th>
                          <th>Offsets</th>
                          <th>Resolved</th>
                          <th>State</th>
                          <th>Act</th>
                        </tr>
                      </thead>
                      <tbody>
                        {pointerResults.rows.length === 0 ? (
                          <tr>
                            <td colSpan={6} className="empty-msg">No pointer chains</td>
                          </tr>
                        ) : (
                          pointerResults.rows.slice(0, 120).map((row) => (
                            <tr key={`${row.base_address}-${row.depth}-${row.offsets.join(",")}`}>
                              <td className="mono">{formatAddress(row.base_address)}</td>
                              <td>{row.depth}</td>
                              <td className="mono">{formatOffsets(row.offsets)}</td>
                              <td className={`mono${row.valid ? "" : " changed"}`}>
                                {formatAddress(row.resolved_address)}
                              </td>
                              <td className={row.valid ? "ptr-ok" : "ptr-bad"}>
                                {row.valid ? "valid" : "invalid"}
                              </td>
                              <td>
                                <button
                                  className="btn-sm"
                                  title="Add base to watch list"
                                  onClick={() =>
                                    void runAction("Pointer base added to watch", async () => {
                                    await api.addWatch({
                                      address: row.base_address,
                                      alias: `ptr d${row.depth}`,
                                      frozen: false,
                                      value_type: "u64",
                                      value: ""
                                    });
                                    await refreshWatch();
                                    await autosaveActiveTable();
                                  })
                                }
                              >
                                  +
                                </button>
                              </td>
                            </tr>
                          ))
                        )}
                      </tbody>
                    </table>
                  </div>
                </>
              )}
            </div>

            <div className="scanner-process-info">
              <strong>Process: </strong>
              {selectedProcess
                ? selectedProcess.window_title || `${selectedProcess.name} (PID ${selectedProcess.pid})`
                : "none"}
            </div>
          </div>
        </section>
      </div>

      {/* ── RESIZE HANDLE (vertical for Watch List) ── */}
      <div
        className={`resize-handle${isResizingV ? ' dragging' : ''}`}
        onMouseDown={handleResizeVStart}
        title="Drag to resize Watch List"
      />

      {/* ── WATCH LIST ── */}
      <section className="watch-panel" style={{ height: watchPanelHeight }}>
        <div className="panel-header">
          <h2>Watch List</h2>
          <span className="info">{watchList.length} items</span>
          <span className="spacer" />
          <button
            className="btn-sm"
            disabled={busy || !hasAttachedProcess}
            onClick={() => void runAction("Watch refreshed", refreshWatch)}
          >
            Refresh
          </button>
        </div>

        <div className="manual-add-row">
          <input
            className="mono"
            placeholder="Address (hex)"
            value={manualAddress}
            onChange={(e) => setManualAddress(e.target.value)}
          />
          <select
            value={manualType}
            onChange={(e) => setManualType(e.target.value as ValueType)}
          >
            {VALUE_TYPES.map((vt) => (
              <option key={vt} value={vt}>{vt}</option>
            ))}
          </select>
          <input
            placeholder="Value (optional)"
            value={manualValue}
            onChange={(e) => setManualValue(e.target.value)}
          />
          <input
            placeholder="Alias"
            value={manualAlias}
            onChange={(e) => setManualAlias(e.target.value)}
          />
          <button
            className="btn-sm btn-accent"
            disabled={busy || !hasAttachedProcess}
            onClick={() => void runAction("Manual watch added", addManualWatch)}
          >
            Add Address Manually
          </button>
        </div>

        <div className="watch-batch-row">
          <button
            className="btn-sm"
            disabled={busy || !hasAttachedProcess || watchList.length === 0}
            onClick={() => setAllWatchSelected(!allWatchesSelected)}
          >
            {allWatchesSelected ? "Unselect All" : "Select All"}
          </button>
          <button
            className="btn-sm"
            disabled={busy || selectedWatchCount === 0}
            onClick={() => setAllWatchSelected(false)}
          >
            Clear
          </button>
          <span className="watch-batch-count">{selectedWatchCount} selected</span>
          <span className="spacer" />
          <button
            className="btn-sm"
            disabled={busy || selectedWatchCount === 0}
            onClick={() =>
              void runAction("Batch write completed", () => batchWriteSelectedWatches())
            }
          >
            Write Selected
          </button>
          <button
            className="btn-sm btn-accent"
            disabled={busy || selectedWatchCount === 0}
            onClick={() =>
              void runAction("Batch freeze completed", () => batchSetWatchFrozen(true))
            }
          >
            Freeze Selected
          </button>
          <button
            className="btn-sm"
            disabled={busy || selectedWatchCount === 0}
            onClick={() =>
              void runAction("Batch unfreeze completed", () => batchSetWatchFrozen(false))
            }
          >
            Unfreeze Selected
          </button>
          <button
            className="btn-sm btn-danger"
            disabled={busy || selectedWatchCount === 0}
            onClick={() =>
              void runAction("Batch remove completed", () => batchRemoveSelectedWatches())
            }
          >
            Remove Selected
          </button>
        </div>

        {ctImportWarnings.length > 0 && (
          <div className="ct-warning-panel" role="status" aria-live="polite">
            <div className="ct-warning-head">
              <strong>CT import warnings ({ctImportWarnings.length})</strong>
              <button className="btn-sm" onClick={() => setCtImportWarnings([])}>
                Dismiss
              </button>
            </div>
            <ul className="ct-warning-list">
              {ctImportWarnings.slice(0, 4).map((warning, index) => (
                <li key={`ct-warning-${index}`}>{warning}</li>
              ))}
              {ctImportWarnings.length > 4 && <li>{`... ${ctImportWarnings.length - 4} more`}</li>}
            </ul>
          </div>
        )}

        <div className="watch-scroll">
          <table className="tbl tbl-watch">
            <colgroup>
              <col className="col-addr" style={{ width: `${watchColumnWidths[0]}px` }} />
              <col className="col-alias" style={{ width: `${watchColumnWidths[1]}px` }} />
              <col className="col-type" style={{ width: `${watchColumnWidths[2]}px` }} />
              <col className="col-val" style={{ width: `${watchColumnWidths[3]}px` }} />
              <col className="col-prev" style={{ width: `${watchColumnWidths[4]}px` }} />
              <col className="col-wval" style={{ width: `${watchColumnWidths[5]}px` }} />
              <col className="col-act" style={{ width: `${watchColumnWidths[6]}px` }} />
            </colgroup>
            <thead>
              <tr>
                {renderResizableHeader("Address", "watch", 0)}
                {renderResizableHeader("Description", "watch", 1)}
                {renderResizableHeader("Type", "watch", 2)}
                {renderResizableHeader("Value", "watch", 3)}
                {renderResizableHeader("Previous", "watch", 4)}
                {renderResizableHeader("Write", "watch", 5)}
                {renderResizableHeader("Actions", "watch", 6, true)}
              </tr>
            </thead>
            <tbody>
              {watchDisplayRows.length === 0 ? (
                <tr>
                  <td colSpan={7} className="empty-msg">
                    No watch entries — add addresses from scan results
                  </td>
                </tr>
              ) : (
                watchDisplayRows.map((row) => {
                  if (row.hidden) {
                    return null;
                  }

                  if (row.kind === "group") {
                    const collapsed = Boolean(collapsedWatchGroups[row.key]);
                    return (
                      <tr key={`group-${row.key}`} className="watch-group-row">
                        <td colSpan={7}>
                          <button
                            type="button"
                            className="watch-group-toggle"
                            onClick={() =>
                              setCollapsedWatchGroups((prev) => ({
                                ...prev,
                                [row.key]: !collapsed
                              }))
                            }
                          >
                            <span className="watch-group-chevron">{collapsed ? "+" : "-"}</span>
                            <span
                              className="watch-group-label"
                              style={{ paddingLeft: `${row.depth * 12}px` }}
                            >
                              {row.label}
                            </span>
                            <span className="watch-group-meta">{row.childCount}</span>
                          </button>
                        </td>
                      </tr>
                    );
                  }

                  const watch = row.watch;
                  const draft = watchDrafts[watch.address] ?? toWatchDraft(watch);
                  const writeResult = writeResults[watch.address];
                  const changed = watchChangedRows[watch.address] ?? false;
                  return (
                    <tr key={row.key} className={watch.frozen ? "frozen-row" : ""}>
                      <td
                        className="mono"
                        title={
                          watch.address_expression?.trim()
                            ? `${watch.address_expression} (${formatAddress(watch.address)})`
                            : undefined
                        }
                      >
                        <span
                          className="watch-entry-address"
                          style={{ paddingLeft: `${row.depth * 12}px` }}
                        >
                          {formatWatchAddress(watch)}
                        </span>
                      </td>
                      <td>
                        <input
                          type="text"
                          value={draft.alias}
                          placeholder="alias"
                          style={{ width: "100%", height: 22, fontSize: 11 }}
                          onChange={(e) =>
                            updateWatchDraft(watch.address, { alias: e.target.value })
                          }
                        />
                      </td>
                      <td>
                        <select
                          value={draft.value_type}
                          style={{ width: "100%", height: 22, fontSize: 11 }}
                          onChange={(e) =>
                            updateWatchDraft(watch.address, { value_type: e.target.value as ValueType })
                          }
                        >
                          {VALUE_TYPES.map((vt) => (
                            <option key={vt} value={vt}>{vt}</option>
                          ))}
                        </select>
                      </td>
                      <td className={`mono${changed ? " changed" : ""}`}>{watch.value}</td>
                      <td className={`mono${changed ? " changed" : ""}`}>
                        {watchPreviousValues[watch.address] ?? watch.value}
                      </td>
                      <td>
                        <input
                          type="text"
                          className="mono"
                          value={draft.value}
                          placeholder="value"
                          style={{ width: "100%", height: 22, fontSize: 11 }}
                          onChange={(e) =>
                            updateWatchDraft(watch.address, { value: e.target.value })
                          }
                        />
                        {writeResult && (
                          <small className={`write-msg ${writeResult.status === "ok" ? "ok" : "error"}`}>
                            {writeResult.message}
                          </small>
                        )}
                      </td>
                      <td>
                        <div className="watch-acts">
                          <label className="watch-select-toggle" title="Select for batch actions">
                            <input
                              type="checkbox"
                              aria-label={`Select watch ${formatWatchAddress(watch)}`}
                              checked={Boolean(selectedWatchAddresses[watch.address])}
                              onChange={(e) => toggleWatchSelected(watch.address, e.target.checked)}
                            />
                          </label>
                          <button
                            className="btn-sm"
                            disabled={busy}
                            title="Write value to memory"
                            onClick={() =>
                              void runAction(
                                "Watch written",
                                () => writeWatchDraft(watch),
                                { toggleBusy: false }
                              )
                            }
                          >
                            W
                          </button>
                          <button
                            className="btn-sm"
                            disabled={busy}
                            title="Save alias/type changes"
                            onClick={() =>
                              void runAction(
                                "Watch saved",
                                () => saveWatchDraft(watch),
                                { toggleBusy: false }
                              )
                            }
                          >
                            S
                          </button>
                          <button
                            className={`btn-sm ${watch.frozen ? "btn-danger" : "btn-accent"}`}
                            disabled={busy}
                            title={watch.frozen ? "Unfreeze" : "Freeze"}
                            onClick={() =>
                              void runAction("Freeze toggled", async () => {
                                await api.setWatchFrozen(watch.address, !watch.frozen);
                                await refreshWatch();
                                await autosaveActiveTable();
                              })
                            }
                          >
                            {watch.frozen ? "❄" : "F"}
                          </button>
                          <button
                            className="btn-sm btn-danger"
                            disabled={busy}
                            title="Remove from watch list"
                            onClick={() =>
                              void runAction("Watch removed", async () => {
                                await api.removeWatch(watch.address);
                                delete watchInitialRef.current[watch.address];
                                toggleWatchSelected(watch.address, false);
                                await refreshWatch();
                                await autosaveActiveTable();
                              })
                            }
                          >
                            ✕
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* ── STATUS BAR ── */}
      <footer className="statusbar" role="status" aria-live="polite">
        <span style={{ color: '#F59E0B', fontWeight: 700 }}>{windowSize.w}x{windowSize.h}</span>
        <span className="toolbar-sep" />
        <span>{hasAttachedProcess ? `● ${session?.process_name}` : "○ Detached"}</span>
        <span key={statusPulseKey} className={`status-pill status-${statusTone}`}>
          {statusSymbol} {status}
        </span>
        <span className="spacer" />
        <span>Sync: {formatClock(lastLiveSyncAt)}</span>
        {busy && <span style={{ color: "var(--warn)" }}>Working...</span>}
        {error && (
          <span
            className="error-indicator"
            title={error}
            onClick={() => setError(null)}
          >
            ⚠ {error}
          </span>
        )}
      </footer>

      {/* ── PROCESS PICKER MODAL ── */}
      {showProcessPicker && (
        <div className="modal-overlay" onClick={() => setShowProcessPicker(false)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <div className="modal-head">
              <h3>Select Process</h3>
              <span className="spacer" />
              <button
                className="btn-sm"
                onClick={() => void runAction("Refreshed processes", refreshProcesses)}
              >
                Refresh
              </button>
              <button className="btn-sm" onClick={() => setShowProcessPicker(false)}>
                ✕
              </button>
            </div>

            <div className="modal-search">
              <input
                type="text"
                placeholder="Filter by name, title, PID, path..."
                value={processQuery}
                onChange={(e) => setProcessQuery(e.target.value)}
                autoFocus
              />
            </div>

            <div className="modal-list" role="listbox" aria-label="Process list">
              {filteredProcesses.length === 0 ? (
                <div style={{ padding: 16, textAlign: "center", color: "var(--text-dim)" }}>
                  No matching processes
                </div>
              ) : (
                filteredProcesses.map((process) => (
                  <button
                    key={process.pid}
                    className={`modal-proc ${selectedPid === process.pid ? "selected" : ""}`}
                    onClick={() => setSelectedPid(process.pid)}
                    onDoubleClick={() => {
                      setSelectedPid(process.pid);
                      void runAction("Process attached", async () => {
                        const info = await api.attachProcess(process.pid);
                        setSession(info);
                        setCtImportWarnings([]);
                        setScanPage({ total: 0, page: 0, page_size: DEFAULT_PAGE_SIZE, rows: [] });
                        setWatchList([]); setWatchDrafts({}); setCollapsedWatchGroups({}); setSelectedWatchAddresses({}); resetWriteResultState(); setWriteValues({});
                        setPointerResults({ total: 0, rows: [] });
                        setPointerTarget("");
                        setPointerExpanded(false);
                        resetScanSnapshots(); resetWatchSnapshots();
                        setShowProcessPicker(false);
                      });
                    }}
                  >
                    <span className="modal-proc-icon">
                      {process.icon_data_url ? (
                        <img src={process.icon_data_url} alt="" />
                      ) : (
                        processGlyph(process)
                      )}
                    </span>
                    <span className="modal-proc-info">
                      <span className="modal-proc-name">
                        {process.window_title || process.name}
                      </span>
                      <span className="modal-proc-path">
                        {process.exe_path || process.name}
                      </span>
                    </span>
                    <span className="modal-proc-pid">PID {process.pid}</span>
                  </button>
                ))
              )}
            </div>

            <div className="modal-foot">
              <span style={{ fontSize: 11, color: "var(--text-dim)", marginRight: "auto" }}>
                {filteredProcesses.length} processes — double-click to attach
              </span>
              <button
                className="btn-primary"
                disabled={busy || selectedPid === null}
                onClick={() =>
                  void runAction("Process attached", async () => {
                    const info = await api.attachProcess(selectedPid!);
                    setSession(info);
                    setCtImportWarnings([]);
                    setScanPage({ total: 0, page: 0, page_size: DEFAULT_PAGE_SIZE, rows: [] });
                    setWatchList([]); setWatchDrafts({}); setCollapsedWatchGroups({}); setSelectedWatchAddresses({}); resetWriteResultState(); setWriteValues({});
                    setPointerResults({ total: 0, rows: [] });
                    setPointerTarget("");
                    setPointerExpanded(false);
                    resetScanSnapshots(); resetWatchSnapshots();
                    setShowProcessPicker(false);
                  })
                }
              >
                Attach
              </button>
              <button onClick={() => setShowProcessPicker(false)}>Cancel</button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
