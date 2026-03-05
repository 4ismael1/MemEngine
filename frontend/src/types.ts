export type ValueType =
  | "i8"
  | "i16"
  | "i32"
  | "i64"
  | "u8"
  | "u16"
  | "u32"
  | "u64"
  | "f32"
  | "f64"
  | "string"
  | "byte_array";

export type ScanMode =
  | "exact"
  | "bigger_than"
  | "smaller_than"
  | "between"
  | "unknown_initial"
  | "increased"
  | "decreased"
  | "changed"
  | "unchanged";

export interface ProcessSummary {
  pid: number;
  name: string;
  architecture: string;
  exe_path?: string | null;
  window_title?: string | null;
  icon_data_url?: string | null;
}

export interface SessionInfo {
  pid: number;
  process_name: string;
  attached: boolean;
}

export interface ScanRequest {
  value_type: ValueType;
  mode: ScanMode;
  value?: string | null;
  secondary_value?: string | null;
  invert_match?: boolean | null;
  input_is_hex?: boolean | null;
  fast_scan?: boolean | null;
  alignment?: number | null;
  scan_writable?: boolean | null;
  scan_executable?: boolean | null;
  scan_copy_on_write?: boolean | null;
  aob_offsets?: string | null;
  page?: number;
  page_size?: number;
  start_address?: number;
  end_address?: number;
}

export interface ScanResultRow {
  address: number;
  value: string;
}

export interface PagedScanResults {
  total: number;
  page: number;
  page_size: number;
  rows: ScanResultRow[];
}

export interface WriteMemoryRequest {
  address: number;
  value_type: ValueType;
  value: string;
}

export interface WriteWatchRequest {
  address: number;
  value_type: ValueType;
  value: string;
}

export type WriteStatus = "ok" | "error";

export interface WriteMemoryResult {
  address: number;
  status: WriteStatus;
  message: string;
  error_kind?: string | null;
  error_code?: number | null;
}

export interface WatchEntry {
  address: number;
  address_expression?: string | null;
  pointer_offsets?: number[] | null;
  value_type: ValueType;
  value: string;
  alias?: string | null;
  group_path?: string[] | null;
  frozen: boolean;
}

export interface UpdateWatchRequest {
  address: number;
  value_type: ValueType;
  value: string;
  alias?: string | null;
}

export interface PointerScanRequest {
  target_address: number;
  max_depth?: number | null;
  max_offset?: number | null;
  max_results?: number | null;
  start_address?: number;
  end_address?: number;
}

export interface PointerCandidate {
  base_address: number;
  offsets: number[];
  depth: number;
  resolved_address: number;
  valid: boolean;
}

export interface PointerScanResults {
  total: number;
  rows: PointerCandidate[];
}

export interface CtImportSummary {
  imported: number;
  skipped: number;
  warnings: string[];
  entries: WatchEntry[];
}
