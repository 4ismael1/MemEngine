use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ValueType {
    I8,
    I16,
    I32,
    I64,
    U8,
    U16,
    U32,
    U64,
    F32,
    F64,
    String,
    ByteArray,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScanMode {
    Exact,
    BiggerThan,
    SmallerThan,
    Between,
    UnknownInitial,
    Increased,
    Decreased,
    Changed,
    Unchanged,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProcessSummary {
    pub pid: u32,
    pub name: String,
    pub architecture: String,
    pub exe_path: Option<String>,
    pub window_title: Option<String>,
    pub icon_data_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionInfo {
    pub pid: u32,
    pub process_name: String,
    pub attached: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScanRequest {
    pub value_type: ValueType,
    pub mode: ScanMode,
    pub value: Option<String>,
    pub secondary_value: Option<String>,
    pub invert_match: Option<bool>,
    pub input_is_hex: Option<bool>,
    pub fast_scan: Option<bool>,
    pub alignment: Option<u64>,
    pub scan_writable: Option<bool>,
    pub scan_executable: Option<bool>,
    pub scan_copy_on_write: Option<bool>,
    pub aob_offsets: Option<String>,
    pub page: Option<u32>,
    pub page_size: Option<u32>,
    pub start_address: Option<u64>,
    pub end_address: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WriteMemoryRequest {
    pub address: u64,
    pub value_type: ValueType,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WriteStatus {
    Ok,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WriteMemoryResult {
    pub address: u64,
    pub status: WriteStatus,
    pub message: String,
    pub error_kind: Option<String>,
    pub error_code: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScanResultRow {
    pub address: u64,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PagedScanResults {
    pub total: usize,
    pub page: u32,
    pub page_size: u32,
    pub rows: Vec<ScanResultRow>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WatchEntry {
    pub address: u64,
    pub address_expression: Option<String>,
    pub pointer_offsets: Option<Vec<i64>>,
    pub value_type: ValueType,
    pub value: String,
    pub alias: Option<String>,
    pub group_path: Option<Vec<String>>,
    pub frozen: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateWatchRequest {
    pub address: u64,
    pub value_type: ValueType,
    pub value: String,
    pub alias: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WriteWatchRequest {
    pub address: u64,
    pub value_type: ValueType,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PointerScanRequest {
    pub target_address: u64,
    pub max_depth: Option<u8>,
    pub max_offset: Option<u64>,
    pub max_results: Option<u32>,
    pub start_address: Option<u64>,
    pub end_address: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PointerCandidate {
    pub base_address: u64,
    pub offsets: Vec<i64>,
    pub depth: u8,
    pub resolved_address: u64,
    pub valid: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PointerScanResults {
    pub total: usize,
    pub rows: Vec<PointerCandidate>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CtImportSummary {
    pub imported: usize,
    pub skipped: usize,
    pub warnings: Vec<String>,
    pub entries: Vec<WatchEntry>,
}
