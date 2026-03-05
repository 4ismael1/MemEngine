use std::{
    collections::{BTreeMap, HashMap, HashSet},
    ffi::c_void,
    fs,
    mem::size_of,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, OnceLock,
    },
};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::ct_table::{build_cheat_table_xml, parse_cheat_table_xml};
use crate::models::{
    CtImportSummary, PagedScanResults, PointerCandidate, PointerScanRequest, PointerScanResults,
    ProcessSummary, ScanMode, ScanRequest, ScanResultRow, SessionInfo, UpdateWatchRequest,
    ValueType, WatchEntry, WriteMemoryRequest, WriteMemoryResult, WriteStatus, WriteWatchRequest,
};

const DEFAULT_PAGE_SIZE: u32 = 250;
const MAX_PAGE_SIZE: u32 = 5000;
const SCAN_READ_CHUNK_SIZE: usize = 64 * 1024;
const DEFAULT_POINTER_MAX_DEPTH: u8 = 2;
const MAX_POINTER_DEPTH: u8 = 5;
const DEFAULT_POINTER_MAX_OFFSET: u64 = 0x400;
const MAX_POINTER_MAX_OFFSET: u64 = 0x100000;
const DEFAULT_POINTER_MAX_RESULTS: u32 = 2000;
const MAX_POINTER_MAX_RESULTS: u32 = 20000;
const WATCH_TABLE_VERSION: u8 = 1;

#[derive(Debug, Clone)]
pub struct ProtectionIssue {
    pub kind: &'static str,
    pub operation: &'static str,
    pub code: u32,
    pub address: Option<u64>,
    pub size: Option<usize>,
}

impl std::fmt::Display for ProtectionIssue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.operation == "open_process" && self.code == 5 {
            return write!(
                f,
                "[{}] access denied while attaching process (code={}). Try running MemEngine as Administrator. Protected or anti-cheat processes may still refuse access.",
                self.kind, self.code
            );
        }
        match (self.address, self.size) {
            (Some(address), Some(size)) => write!(
                f,
                "[{}] operation={} code={} address=0x{:X} size={}",
                self.kind, self.operation, self.code, address, size
            ),
            _ => write!(
                f,
                "[{}] operation={} code={}",
                self.kind, self.operation, self.code
            ),
        }
    }
}

#[derive(Debug, Error)]
pub enum EngineError {
    #[error("No process is currently attached")]
    NotAttached,
    #[error("Process with PID {0} was not found")]
    ProcessNotFound(u32),
    #[error("Unsupported value type for current operation")]
    UnsupportedValueType,
    #[error("Value is required for exact mode")]
    MissingValue,
    #[error("Second value is required for between mode")]
    MissingSecondaryValue,
    #[error("Invalid value format: {0}")]
    InvalidValue(String),
    #[error("Address is invalid or out of scan range")]
    InvalidAddress,
    #[error("Invalid scan range. Both start_address and end_address are required and start must be < end.")]
    InvalidScanRange,
    #[error("This scan mode requires an existing baseline")]
    InvalidScanModeForFirstScan,
    #[error("Scan mode is not supported for selected value type")]
    InvalidScanModeForValueType,
    #[error("No active scan exists. Run first scan first.")]
    NoActiveScan,
    #[error("No pointer scan exists. Run pointer scan first.")]
    NoPointerScan,
    #[error("No previous scan state to undo")]
    NoScanHistory,
    #[error("Watch table checksum mismatch")]
    WatchTableChecksumMismatch,
    #[error("Scan request value_type does not match current active scan")]
    ValueTypeMismatch,
    #[error("Memory write verification failed")]
    WriteVerificationFailed,
    #[error("Scan canceled by user")]
    ScanCancelled,
    #[cfg(not(windows))]
    #[error("Unsupported platform. Real process memory access requires Windows.")]
    UnsupportedPlatform,
    #[error("{0}")]
    Protection(ProtectionIssue),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Copy)]
struct ScanRange {
    start: u64,
    end: u64,
}

#[derive(Debug, Clone)]
struct MemoryRegion {
    start: u64,
    end: u64,
    writable: bool,
    executable: bool,
    copy_on_write: bool,
}

#[derive(Debug, Clone)]
struct ScanState {
    value_type: ValueType,
    read_size: usize,
    matches: Vec<u64>,
    baseline: BTreeMap<u64, Vec<u8>>,
    history: Vec<ScanSnapshot>,
}

#[derive(Debug, Clone)]
struct ScanSnapshot {
    matches: Vec<u64>,
    baseline: BTreeMap<u64, Vec<u8>>,
}

#[derive(Debug, Clone)]
struct PointerScanState {
    target_address: u64,
    pointer_size: usize,
    candidates: Vec<PointerCandidate>,
}

#[derive(Debug, Clone, Copy)]
struct ParsedTargets {
    primary: Option<f64>,
    secondary: Option<f64>,
}

#[derive(Debug, Clone)]
struct BytePattern {
    bytes: Vec<u8>,
    wildcard: Vec<bool>,
}

#[derive(Debug, Clone, Copy)]
struct PointerSeed {
    address: u64,
    pointed_value: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WatchTableEnvelope {
    version: u8,
    checksum: String,
    entries: BTreeMap<u64, WatchEntry>,
}

type RegionScanOutput = (Vec<u64>, BTreeMap<u64, Vec<u8>>);

struct AttachedSession {
    info: SessionInfo,
    process: ProcessHandle,
    scan_state: Option<ScanState>,
    pointer_state: Option<PointerScanState>,
    watch_list: BTreeMap<u64, WatchEntry>,
}

impl AttachedSession {
    fn build_page(&self, page: u32, page_size: u32) -> Result<PagedScanResults, EngineError> {
        let scan_state = self.scan_state.as_ref().ok_or(EngineError::NoActiveScan)?;
        let normalized_size = page_size.clamp(1, MAX_PAGE_SIZE);
        let start = (page as usize).saturating_mul(normalized_size as usize);
        let end = start
            .saturating_add(normalized_size as usize)
            .min(scan_state.matches.len());
        let value_size = scan_state.read_size.max(1);

        let rows = if start >= scan_state.matches.len() {
            Vec::new()
        } else {
            let mut rows = Vec::with_capacity(end - start);
            for address in &scan_state.matches[start..end] {
                let mut value_bytes = vec![0_u8; value_size];
                let value = match self.process.read_exact(*address, &mut value_bytes) {
                    Ok(()) => value_string_from_bytes(&value_bytes, &scan_state.value_type)?,
                    Err(EngineError::Protection(issue)) => format!("<{}:{}>", issue.kind, issue.code),
                    Err(_) => "<unreadable>".to_string(),
                };
                rows.push(ScanResultRow {
                    address: *address,
                    value,
                });
            }
            rows
        };

        Ok(PagedScanResults {
            total: scan_state.matches.len(),
            page,
            page_size: normalized_size,
            rows,
        })
    }
}

pub struct Engine {
    session: Option<AttachedSession>,
    scan_cancel_flag: Arc<AtomicBool>,
}

impl Default for Engine {
    fn default() -> Self {
        Self::with_cancel_flag(Arc::new(AtomicBool::new(false)))
    }
}

impl Engine {
    pub fn with_cancel_flag(scan_cancel_flag: Arc<AtomicBool>) -> Self {
        Self {
            session: None,
            scan_cancel_flag,
        }
    }

    pub fn request_scan_cancel(&self) {
        self.scan_cancel_flag.store(true, Ordering::SeqCst);
    }

    pub fn clear_scan_cancel(&self) {
        self.scan_cancel_flag.store(false, Ordering::SeqCst);
    }

    fn is_scan_cancel_requested(cancel_flag: &AtomicBool) -> bool {
        cancel_flag.load(Ordering::Relaxed)
    }

    pub fn list_processes() -> Vec<ProcessSummary> {
        let mut sys = sysinfo::System::new_all();
        sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
        let titles_by_pid = collect_window_titles_by_pid();

        let mut items: Vec<ProcessSummary> = sys
            .processes()
            .iter()
            .map(|(pid, process)| {
                let exe_path = process.exe().map(|path| path.to_string_lossy().to_string());
                let icon_data_url = exe_path
                    .as_deref()
                    .and_then(load_process_icon_data_url_cached);
                ProcessSummary {
                    pid: pid.as_u32(),
                    name: process.name().to_string_lossy().to_string(),
                    architecture: "unknown".to_string(),
                    exe_path,
                    window_title: titles_by_pid.get(&pid.as_u32()).cloned(),
                    icon_data_url,
                }
            })
            .collect();

        items.sort_by(|a, b| {
            let title_a = a.window_title.as_deref().unwrap_or("");
            let title_b = b.window_title.as_deref().unwrap_or("");
            title_a
                .cmp(title_b)
                .then(a.name.cmp(&b.name))
                .then(a.pid.cmp(&b.pid))
        });
        items
    }

    pub fn attach(&mut self, pid: u32) -> Result<SessionInfo, EngineError> {
        let process = Self::list_processes()
            .into_iter()
            .find(|item| item.pid == pid)
            .ok_or(EngineError::ProcessNotFound(pid))?;

        let process_handle = ProcessHandle::open(pid)?;
        let info = SessionInfo {
            pid,
            process_name: process.name,
            attached: true,
        };
        self.session = Some(AttachedSession {
            info: info.clone(),
            process: process_handle,
            scan_state: None,
            pointer_state: None,
            watch_list: BTreeMap::new(),
        });
        Ok(info)
    }

    pub fn detach(&mut self) {
        self.session = None;
    }

    pub fn session_info(&self) -> Option<SessionInfo> {
        self.session.as_ref().map(|session| session.info.clone())
    }

    pub fn first_scan(&mut self, request: &ScanRequest) -> Result<PagedScanResults, EngineError> {
        let cancel_flag = self.scan_cancel_flag.clone();
        if Self::is_scan_cancel_requested(cancel_flag.as_ref()) {
            return Err(EngineError::ScanCancelled);
        }

        let session = self.session.as_mut().ok_or(EngineError::NotAttached)?;
        let scan_range = resolve_scan_range(request)?;
        let targets = parse_scan_targets(request)?;
        let aob_pattern = if request.value_type == ValueType::ByteArray {
            Some(parse_byte_pattern(
                request.value.as_deref().ok_or(EngineError::MissingValue)?,
            )?)
        } else {
            None
        };

        if matches!(
            request.mode,
            ScanMode::Increased | ScanMode::Decreased | ScanMode::Changed | ScanMode::Unchanged
        ) {
            return Err(EngineError::InvalidScanModeForFirstScan);
        }

        let regions = session.process.query_regions(scan_range)?;
        let mut matches = Vec::new();
        let mut baseline = BTreeMap::new();

        for region in regions {
            if request.scan_writable.unwrap_or(false) && !region.writable {
                continue;
            }
            if request.scan_executable.unwrap_or(false) && !region.executable {
                continue;
            }
            if request.scan_copy_on_write.unwrap_or(false) && !region.copy_on_write {
                continue;
            }

            if Self::is_scan_cancel_requested(cancel_flag.as_ref()) {
                return Err(EngineError::ScanCancelled);
            }

            let (region_matches, region_baseline) = if let Some(pattern) = aob_pattern.as_ref() {
                scan_first_region_bytes(
                    &session.process,
                    &region,
                    request,
                    pattern,
                    cancel_flag.as_ref(),
                )?
            } else {
                scan_first_region(
                    &session.process,
                    &region,
                    request,
                    targets,
                    cancel_flag.as_ref(),
                )?
            };
            matches.extend(region_matches);
            baseline.extend(region_baseline);
        }

        let read_size = if let Some(pattern) = aob_pattern.as_ref() {
            pattern.bytes.len()
        } else {
            value_type_size(&request.value_type)?
        };
        if request.value_type == ValueType::ByteArray {
            if let Some(offsets_raw) = request.aob_offsets.as_deref() {
                let offsets = parse_offsets(offsets_raw)?;
                if !offsets.is_empty() {
                    let mut expanded = Vec::new();
                    let mut expanded_baseline = BTreeMap::new();
                    for address in &matches {
                        for offset in &offsets {
                            let target_addr = if *offset >= 0 {
                                address.saturating_add(*offset as u64)
                            } else {
                                address.saturating_sub(offset.unsigned_abs())
                            };
                            let mut bytes = vec![0_u8; read_size];
                            if session.process.read_exact(target_addr, &mut bytes).is_ok() {
                                expanded.push(target_addr);
                                expanded_baseline.insert(target_addr, bytes);
                            }
                        }
                    }
                    if !expanded.is_empty() {
                        matches = expanded;
                        baseline = expanded_baseline;
                    }
                }
            }
        }
        matches.sort_unstable();
        matches.dedup();

        session.scan_state = Some(ScanState {
            value_type: request.value_type.clone(),
            read_size,
            matches,
            baseline,
            history: Vec::new(),
        });

        let page = request.page.unwrap_or(0);
        let page_size = request.page_size.unwrap_or(DEFAULT_PAGE_SIZE);
        session.build_page(page, page_size)
    }

    pub fn next_scan(&mut self, request: &ScanRequest) -> Result<PagedScanResults, EngineError> {
        let cancel_flag = self.scan_cancel_flag.clone();
        if Self::is_scan_cancel_requested(cancel_flag.as_ref()) {
            return Err(EngineError::ScanCancelled);
        }

        let session = self.session.as_mut().ok_or(EngineError::NotAttached)?;
        let scan_state = session.scan_state.as_mut().ok_or(EngineError::NoActiveScan)?;
        if scan_state.value_type != request.value_type {
            return Err(EngineError::ValueTypeMismatch);
        }

        let value_size = scan_state.read_size.max(1);
        let targets = parse_scan_targets(request)?;
        let aob_pattern = if request.value_type == ValueType::ByteArray {
            match request.mode {
                ScanMode::Exact => Some(parse_byte_pattern(
                    request.value.as_deref().ok_or(EngineError::MissingValue)?,
                )?),
                ScanMode::Changed | ScanMode::Unchanged => None,
                _ => return Err(EngineError::InvalidScanModeForValueType),
            }
        } else {
            None
        };

        let mut next_matches = Vec::new();
        let mut next_baseline = BTreeMap::new();
        let mut current_bytes = vec![0_u8; value_size];

        scan_state.history.push(ScanSnapshot {
            matches: scan_state.matches.clone(),
            baseline: scan_state.baseline.clone(),
        });
        if scan_state.history.len() > 16 {
            scan_state.history.remove(0);
        }

        for address in &scan_state.matches {
            if Self::is_scan_cancel_requested(cancel_flag.as_ref()) {
                return Err(EngineError::ScanCancelled);
            }

            let read_result = session.process.read_exact(*address, &mut current_bytes);
            if let Err(EngineError::Protection(_)) = read_result {
                continue;
            }
            read_result?;

            let before = scan_state
                .baseline
                .get(address)
                .cloned()
                .unwrap_or_else(|| current_bytes.clone());

            let keep = if request.value_type == ValueType::ByteArray {
                match request.mode {
                    ScanMode::Exact => {
                        let pattern = aob_pattern
                            .as_ref()
                            .ok_or(EngineError::MissingValue)?;
                        byte_pattern_matches(&current_bytes, pattern)
                    }
                    ScanMode::Changed => current_bytes != before,
                    ScanMode::Unchanged => current_bytes == before,
                    _ => return Err(EngineError::InvalidScanModeForValueType),
                }
            } else {
                let current_value = numeric_from_bytes(&current_bytes, &request.value_type)?;
                let previous_value = numeric_from_bytes(&before, &request.value_type)?;
                eval_scan_mode(
                    request.mode.clone(),
                    current_value,
                    previous_value,
                    targets,
                    &request.value_type,
                )?
            };
            let keep = apply_invert(keep, request.invert_match.unwrap_or(false));

            if keep {
                next_matches.push(*address);
                next_baseline.insert(*address, current_bytes.clone());
            }
        }

        scan_state.matches = next_matches;
        scan_state.baseline = next_baseline;

        let page = request.page.unwrap_or(0);
        let page_size = request.page_size.unwrap_or(DEFAULT_PAGE_SIZE);
        session.build_page(page, page_size)
    }

    pub fn undo_scan(&mut self) -> Result<PagedScanResults, EngineError> {
        let session = self.session.as_mut().ok_or(EngineError::NotAttached)?;
        let scan_state = session.scan_state.as_mut().ok_or(EngineError::NoActiveScan)?;
        let snapshot = scan_state.history.pop().ok_or(EngineError::NoScanHistory)?;
        scan_state.matches = snapshot.matches;
        scan_state.baseline = snapshot.baseline;
        session.build_page(0, DEFAULT_PAGE_SIZE)
    }

    pub fn get_scan_results(&self, page: u32, page_size: u32) -> Result<PagedScanResults, EngineError> {
        let session = self.session.as_ref().ok_or(EngineError::NotAttached)?;
        session.build_page(page, page_size)
    }

    pub fn pointer_scan(
        &mut self,
        request: &PointerScanRequest,
    ) -> Result<PointerScanResults, EngineError> {
        let cancel_flag = self.scan_cancel_flag.clone();
        if Self::is_scan_cancel_requested(cancel_flag.as_ref()) {
            return Err(EngineError::ScanCancelled);
        }

        let session = self.session.as_mut().ok_or(EngineError::NotAttached)?;
        let range = resolve_pointer_scan_range(request)?;
        let pointer_size = pointer_type_size();
        let max_depth = request
            .max_depth
            .unwrap_or(DEFAULT_POINTER_MAX_DEPTH)
            .clamp(1, MAX_POINTER_DEPTH);
        let max_offset = request
            .max_offset
            .unwrap_or(DEFAULT_POINTER_MAX_OFFSET)
            .min(MAX_POINTER_MAX_OFFSET);
        let max_results = request
            .max_results
            .unwrap_or(DEFAULT_POINTER_MAX_RESULTS)
            .clamp(1, MAX_POINTER_MAX_RESULTS) as usize;

        let regions = session.process.query_regions(range)?;
        let mut seeds = Vec::new();
        for region in regions {
            if Self::is_scan_cancel_requested(cancel_flag.as_ref()) {
                return Err(EngineError::ScanCancelled);
            }
            let mut region_seeds = collect_pointer_seeds(
                &session.process,
                &region,
                pointer_size,
                cancel_flag.as_ref(),
            )?;
            seeds.append(&mut region_seeds);
        }

        let target = request.target_address;
        let max_offset_i128 = i128::from(max_offset);
        let mut seen = HashSet::<(u64, Vec<i64>)>::new();
        let mut candidates = Vec::<PointerCandidate>::new();
        let mut frontier = vec![(target, Vec::<i64>::new())];

        for depth in 1..=max_depth {
            let mut next_frontier = Vec::<(u64, Vec<i64>)>::new();
            for (required_target, suffix_offsets) in &frontier {
                if Self::is_scan_cancel_requested(cancel_flag.as_ref()) {
                    return Err(EngineError::ScanCancelled);
                }

                for seed in &seeds {
                    let delta = i128::from(*required_target) - i128::from(seed.pointed_value);
                    if delta.abs() > max_offset_i128 {
                        continue;
                    }
                    let offset = delta as i64;
                    let mut offsets = Vec::with_capacity(suffix_offsets.len() + 1);
                    offsets.push(offset);
                    offsets.extend_from_slice(suffix_offsets);

                    if !seen.insert((seed.address, offsets.clone())) {
                        continue;
                    }

                    candidates.push(PointerCandidate {
                        base_address: seed.address,
                        offsets: offsets.clone(),
                        depth,
                        resolved_address: target,
                        valid: true,
                    });
                    next_frontier.push((seed.address, offsets));

                    if candidates.len() >= max_results {
                        break;
                    }
                }
                if candidates.len() >= max_results {
                    break;
                }
            }
            frontier = next_frontier;
            if frontier.is_empty() || candidates.len() >= max_results {
                break;
            }
        }

        candidates.sort_by(|a, b| {
            a.depth
                .cmp(&b.depth)
                .then(a.base_address.cmp(&b.base_address))
                .then(a.offsets.cmp(&b.offsets))
        });

        session.pointer_state = Some(PointerScanState {
            target_address: target,
            pointer_size,
            candidates: candidates.clone(),
        });

        Ok(PointerScanResults {
            total: candidates.len(),
            rows: candidates,
        })
    }

    pub fn revalidate_pointer_scan(&mut self) -> Result<PointerScanResults, EngineError> {
        let cancel_flag = self.scan_cancel_flag.clone();
        if Self::is_scan_cancel_requested(cancel_flag.as_ref()) {
            return Err(EngineError::ScanCancelled);
        }

        let session = self.session.as_mut().ok_or(EngineError::NotAttached)?;
        let pointer_state = session.pointer_state.as_mut().ok_or(EngineError::NoPointerScan)?;

        let mut refreshed = pointer_state.candidates.clone();
        for candidate in &mut refreshed {
            if Self::is_scan_cancel_requested(cancel_flag.as_ref()) {
                return Err(EngineError::ScanCancelled);
            }
            match resolve_pointer_candidate(
                &session.process,
                candidate.base_address,
                &candidate.offsets,
                pointer_state.pointer_size,
            ) {
                Ok(resolved) => {
                    candidate.resolved_address = resolved;
                    candidate.valid = resolved == pointer_state.target_address;
                }
                Err(EngineError::Protection(_)) => {
                    candidate.valid = false;
                }
                Err(_) => {
                    candidate.valid = false;
                }
            }
        }

        refreshed.sort_by(|a, b| {
            b.valid
                .cmp(&a.valid)
                .then(a.depth.cmp(&b.depth))
                .then(a.base_address.cmp(&b.base_address))
        });
        pointer_state.candidates = refreshed.clone();

        Ok(PointerScanResults {
            total: refreshed.len(),
            rows: refreshed,
        })
    }

    fn try_write_memory(&mut self, request: &WriteMemoryRequest) -> Result<(), EngineError> {
        let session = self.session.as_mut().ok_or(EngineError::NotAttached)?;
        let bytes = value_bytes_from_input(&request.value, &request.value_type)?;
        session.process.write_exact(request.address, &bytes)?;

        let mut verify = vec![0_u8; bytes.len()];
        session.process.read_exact(request.address, &mut verify)?;
        if verify != bytes {
            return Err(EngineError::WriteVerificationFailed);
        }

        if let Some(scan_state) = session.scan_state.as_mut() {
            if scan_state.value_type == request.value_type && scan_state.baseline.contains_key(&request.address)
            {
                scan_state.baseline.insert(request.address, bytes);
            }
        }

        Ok(())
    }

    pub fn write_memory(&mut self, request: &WriteMemoryRequest) -> WriteMemoryResult {
        match self.try_write_memory(request) {
            Ok(()) => WriteMemoryResult {
                address: request.address,
                status: WriteStatus::Ok,
                message: "Write applied successfully".to_string(),
                error_kind: None,
                error_code: None,
            },
            Err(error) => write_result_from_error(request.address, error),
        }
    }

    fn try_write_watch_value(&mut self, request: &WriteWatchRequest) -> Result<u64, EngineError> {
        let session = self.session.as_mut().ok_or(EngineError::NotAttached)?;
        let current = session
            .watch_list
            .get(&request.address)
            .cloned()
            .ok_or(EngineError::InvalidAddress)?;
        let resolved_address = resolve_watch_runtime_address(&session.process, &current)?;
        let bytes = value_bytes_from_input(&request.value, &request.value_type)?;
        session.process.write_exact(resolved_address, &bytes)?;

        let mut verify = vec![0_u8; bytes.len()];
        session.process.read_exact(resolved_address, &mut verify)?;
        if verify != bytes {
            return Err(EngineError::WriteVerificationFailed);
        }

        if let Some(watch) = session.watch_list.get_mut(&request.address) {
            watch.value_type = request.value_type.clone();
            watch.value = request.value.clone();
        }

        Ok(resolved_address)
    }

    pub fn write_watch_value(&mut self, request: &WriteWatchRequest) -> WriteMemoryResult {
        match self.try_write_watch_value(request) {
            Ok(resolved_address) => WriteMemoryResult {
                address: request.address,
                status: WriteStatus::Ok,
                message: format!("Watch write applied (resolved 0x{resolved_address:X})"),
                error_kind: None,
                error_code: None,
            },
            Err(error) => write_result_from_error(request.address, error),
        }
    }

    pub fn add_watch(&mut self, mut entry: WatchEntry) -> Result<WatchEntry, EngineError> {
        let session = self.session.as_mut().ok_or(EngineError::NotAttached)?;
        let value_size = match entry.value_type {
            ValueType::ByteArray => {
                resolve_byte_array_size(&entry.value, session.scan_state.as_ref(), entry.address)?
            }
            _ => value_type_size(&entry.value_type)?,
        };

        if entry.value.trim().is_empty() {
            let mut value_bytes = vec![0_u8; value_size];
            let resolved_address = resolve_watch_runtime_address(&session.process, &entry)?;
            session.process.read_exact(resolved_address, &mut value_bytes)?;
            entry.value = value_string_from_bytes(&value_bytes, &entry.value_type)?;
        } else {
            let _ = value_bytes_from_input(&entry.value, &entry.value_type)?;
        }

        session.watch_list.insert(entry.address, entry.clone());
        Ok(entry)
    }

    pub fn set_watch_frozen(&mut self, address: u64, frozen: bool) -> Result<(), EngineError> {
        let session = self.session.as_mut().ok_or(EngineError::NotAttached)?;
        let watch = session
            .watch_list
            .get_mut(&address)
            .ok_or(EngineError::InvalidAddress)?;
        watch.frozen = frozen;
        Ok(())
    }

    pub fn update_watch(&mut self, request: &UpdateWatchRequest) -> Result<WatchEntry, EngineError> {
        let session = self.session.as_mut().ok_or(EngineError::NotAttached)?;
        let current = session
            .watch_list
            .get(&request.address)
            .cloned()
            .ok_or(EngineError::InvalidAddress)?;

        let alias = request
            .alias
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(ToOwned::to_owned);
        let value_type = request.value_type.clone();
        let mut value = request.value.trim().to_string();
        let value_size = match value_type {
            ValueType::ByteArray => {
                let reference = if value.is_empty() && current.value_type == ValueType::ByteArray {
                    current.value.as_str()
                } else {
                    value.as_str()
                };
                resolve_byte_array_size(reference, session.scan_state.as_ref(), request.address)?
            }
            _ => value_type_size(&value_type)?,
        };

        if value.is_empty() {
            let mut value_bytes = vec![0_u8; value_size];
            let watch_for_resolution = WatchEntry {
                address: request.address,
                address_expression: current.address_expression.clone(),
                pointer_offsets: current.pointer_offsets.clone(),
                value_type: value_type.clone(),
                value: current.value.clone(),
                alias: current.alias.clone(),
                group_path: current.group_path.clone(),
                frozen: current.frozen,
            };
            let resolved_address =
                resolve_watch_runtime_address(&session.process, &watch_for_resolution)?;
            session.process.read_exact(resolved_address, &mut value_bytes)?;
            value = value_string_from_bytes(&value_bytes, &value_type)?;
        } else {
            let _ = value_bytes_from_input(&value, &value_type)?;
        }

        let updated = WatchEntry {
            address: request.address,
            address_expression: current.address_expression,
            pointer_offsets: current.pointer_offsets,
            value_type,
            value,
            alias,
            group_path: current.group_path,
            frozen: current.frozen,
        };

        session.watch_list.insert(request.address, updated.clone());
        Ok(updated)
    }

    pub fn remove_watch(&mut self, address: u64) -> Result<(), EngineError> {
        let session = self.session.as_mut().ok_or(EngineError::NotAttached)?;
        session.watch_list.remove(&address);
        Ok(())
    }

    pub fn list_watch(&self) -> Result<Vec<WatchEntry>, EngineError> {
        let session = self.session.as_ref().ok_or(EngineError::NotAttached)?;
        let mut items = Vec::with_capacity(session.watch_list.len());
        for watch in session.watch_list.values() {
            let mut current = watch.clone();

            let value_size = match watch.value_type {
                ValueType::ByteArray => {
                    resolve_byte_array_size(&watch.value, session.scan_state.as_ref(), watch.address).ok()
                }
                _ => value_type_size(&watch.value_type).ok(),
            };
            if let Some(value_size) = value_size {
                let mut value_bytes = vec![0_u8; value_size];
                if let Ok(resolved_address) = resolve_watch_runtime_address(&session.process, watch) {
                    if session
                        .process
                        .read_exact(resolved_address, &mut value_bytes)
                        .is_ok()
                    {
                        if let Ok(value) = value_string_from_bytes(&value_bytes, &watch.value_type) {
                            current.value = value;
                        }
                    }
                }
            }

            items.push(current);
        }
        Ok(items)
    }

    pub fn tick_process(&mut self) -> Result<(), EngineError> {
        let session = self.session.as_mut().ok_or(EngineError::NotAttached)?;

        let mut first_error: Option<EngineError> = None;
        for watch in session.watch_list.values() {
            if !watch.frozen {
                continue;
            }
            let value_bytes = value_bytes_from_input(&watch.value, &watch.value_type)?;
            let resolved_address = match resolve_watch_runtime_address(&session.process, watch) {
                Ok(address) => address,
                Err(err) => {
                    if first_error.is_none() {
                        first_error = Some(err);
                    }
                    continue;
                }
            };
            if let Err(err) = session.process.write_exact(resolved_address, &value_bytes) {
                if first_error.is_none() {
                    first_error = Some(err);
                }
            }
        }

        if let Some(error) = first_error {
            Err(error)
        } else {
            Ok(())
        }
    }

    pub fn save_watch_table(&self, path: &Path) -> Result<(), EngineError> {
        let session = self.session.as_ref().ok_or(EngineError::NotAttached)?;
        let checksum = compute_watch_table_checksum(&session.watch_list)?;
        let payload = WatchTableEnvelope {
            version: WATCH_TABLE_VERSION,
            checksum,
            entries: session.watch_list.clone(),
        };
        let data = serde_json::to_string_pretty(&payload)?;
        write_text_file_with_backup(path, &data)?;
        Ok(())
    }

    pub fn load_watch_table(&mut self, path: &Path) -> Result<Vec<WatchEntry>, EngineError> {
        let session = self.session.as_mut().ok_or(EngineError::NotAttached)?;
        let content = fs::read_to_string(path)?;
        let parsed = serde_json::from_str::<WatchTableEnvelope>(&content);
        let map = match parsed {
            Ok(payload) => {
                let expected = compute_watch_table_checksum(&payload.entries)?;
                if !payload.checksum.eq_ignore_ascii_case(&expected) {
                    return Err(EngineError::WatchTableChecksumMismatch);
                }
                payload.entries
            }
            Err(_) => serde_json::from_str::<BTreeMap<u64, WatchEntry>>(&content)?,
        };
        session.watch_list = map;
        Ok(session.watch_list.values().cloned().collect())
    }

    pub fn load_cheat_engine_table(&mut self, path: &Path) -> Result<CtImportSummary, EngineError> {
        let session = self.session.as_mut().ok_or(EngineError::NotAttached)?;
        let content = fs::read_to_string(path)?;
        let mut summary = parse_cheat_table_xml(&content).map_err(EngineError::InvalidValue)?;

        let mut deduped = BTreeMap::<u64, WatchEntry>::new();
        let mut duplicate_count = 0_usize;
        let mut unresolved_expression_count = 0_usize;

        for (index, mut entry) in summary.entries.into_iter().enumerate() {
            let has_expression = entry
                .address_expression
                .as_deref()
                .map(str::trim)
                .is_some_and(|value| !value.is_empty());

            if has_expression {
                match resolve_watch_base_address(&session.process, &entry) {
                    Ok(resolved) => {
                        entry.address = resolved;
                    }
                    Err(_) => {
                        unresolved_expression_count =
                            unresolved_expression_count.saturating_add(1);
                        if entry.address == 0 {
                            entry.address = allocate_virtual_watch_address(
                                &deduped,
                                index as u64,
                            );
                        }
                    }
                }
            }

            if deduped.insert(entry.address, entry).is_some() {
                duplicate_count = duplicate_count.saturating_add(1);
            }
        }

        if unresolved_expression_count > 0 {
            summary.warnings.push(format!(
                "{unresolved_expression_count} entries use unresolved module expressions and were kept as virtual watch addresses"
            ));
        }

        if duplicate_count > 0 {
            summary.warnings.push(format!(
                "{duplicate_count} duplicated address entries were merged (last entry kept)"
            ));
        }

        session.watch_list = deduped;

        let entries: Vec<WatchEntry> = session.watch_list.values().cloned().collect();
        summary.imported = entries.len();
        summary.entries = entries;
        Ok(summary)
    }

    pub fn save_cheat_engine_table(&self, path: &Path) -> Result<(), EngineError> {
        let session = self.session.as_ref().ok_or(EngineError::NotAttached)?;
        let entries: Vec<WatchEntry> = session.watch_list.values().cloned().collect();
        let xml = build_cheat_table_xml(&entries).map_err(EngineError::InvalidValue)?;
        write_text_file_with_backup(path, &xml)?;
        Ok(())
    }
}

fn allocate_virtual_watch_address(entries: &BTreeMap<u64, WatchEntry>, sequence: u64) -> u64 {
    const VIRTUAL_START: u64 = 0x001F_0000_0000_0000;
    let mut candidate = VIRTUAL_START.saturating_sub(sequence);

    while candidate == 0 || entries.contains_key(&candidate) {
        candidate = candidate.saturating_sub(1);
    }

    candidate
}

pub struct SharedState {
    pub engine: Arc<Mutex<Engine>>,
    pub scan_cancel_flag: Arc<AtomicBool>,
}

impl Default for SharedState {
    fn default() -> Self {
        let scan_cancel_flag = Arc::new(AtomicBool::new(false));
        let engine = Arc::new(Mutex::new(Engine::with_cancel_flag(scan_cancel_flag.clone())));
        Self {
            engine,
            scan_cancel_flag,
        }
    }
}

#[cfg(windows)]
struct ProcessHandle {
    handle: windows_sys::Win32::Foundation::HANDLE,
    pid: u32,
    writable: bool,
}

#[cfg(windows)]
// SAFETY: HANDLE is an OS-owned token; access is synchronized by the outer engine mutex.
unsafe impl Send for ProcessHandle {}

#[cfg(windows)]
// SAFETY: Shared access does not violate invariants because mutable operations are mutex-guarded.
unsafe impl Sync for ProcessHandle {}

#[cfg(windows)]
impl Drop for ProcessHandle {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: Handle was obtained from OpenProcess and remains owned by this struct.
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.handle);
            }
        }
    }
}

#[cfg(windows)]
impl ProcessHandle {
    fn open(pid: u32) -> Result<Self, EngineError> {
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
            PROCESS_VM_OPERATION, PROCESS_VM_READ, PROCESS_VM_WRITE,
        };

        try_enable_debug_privilege();

        let writable_attempts = [
            PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION,
            PROCESS_QUERY_LIMITED_INFORMATION
                | PROCESS_VM_READ
                | PROCESS_VM_WRITE
                | PROCESS_VM_OPERATION,
        ];

        let mut code = windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;
        for desired in writable_attempts {
            // SAFETY: OpenProcess is called with PID provided by caller and fixed flags.
            let full_access = unsafe { OpenProcess(desired, 0, pid) };
            if !full_access.is_null() {
                return Ok(Self {
                    handle: full_access,
                    pid,
                    writable: true,
                });
            }
            code = last_os_error_code();
            if code != windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED {
                break;
            }
        }

        if code == windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED {
            let read_only_attempts = [
                PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ,
            ];
            for flags in read_only_attempts {
                // SAFETY: OpenProcess is called with PID provided by caller and fixed flags.
                let read_only = unsafe { OpenProcess(flags, 0, pid) };
                if !read_only.is_null() {
                    return Ok(Self {
                        handle: read_only,
                        pid,
                        writable: false,
                    });
                }
                code = last_os_error_code();
            }
        }

        Err(EngineError::Protection(classify_protection_issue(
            "open_process",
            code,
            None,
            None,
            false,
        )))
    }

    fn query_regions(&self, range: Option<ScanRange>) -> Result<Vec<MemoryRegion>, EngineError> {
        use windows_sys::Win32::System::Memory::{VirtualQueryEx, MEM_COMMIT, MEMORY_BASIC_INFORMATION};

        let mut regions = Vec::new();
        let mut cursor = range.map_or(0_usize, |scan_range| scan_range.start as usize);
        loop {
            let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
            // SAFETY: VirtualQueryEx reads memory metadata from the target process into a valid buffer.
            let queried = unsafe {
                VirtualQueryEx(
                    self.handle,
                    cursor as *const c_void,
                    &mut mbi,
                    size_of::<MEMORY_BASIC_INFORMATION>(),
                )
            };
            if queried == 0 {
                break;
            }

            let base = mbi.BaseAddress as usize;
            let size = mbi.RegionSize;
            if size == 0 {
                break;
            }

            let region_start = base as u64;
            let region_end = region_start.saturating_add(size as u64);
            let next = base.saturating_add(size);
            if next <= cursor {
                break;
            }
            cursor = next;

            if let Some(scan_range) = range {
                if region_end <= scan_range.start {
                    continue;
                }
                if region_start >= scan_range.end {
                    break;
                }
            }

            let state = mbi.State;
            if state != MEM_COMMIT {
                continue;
            }

            let protect = mbi.Protect;
            if !is_readable_protection(protect) {
                continue;
            }
            let writable = is_writable_protection(protect);
            let executable = is_executable_protection(protect);
            let copy_on_write = is_copy_on_write_protection(protect);

            let start = range.map_or(region_start, |scan_range| region_start.max(scan_range.start));
            let end = range.map_or(region_end, |scan_range| region_end.min(scan_range.end));
            if start < end {
                regions.push(MemoryRegion {
                    start,
                    end,
                    writable,
                    executable,
                    copy_on_write,
                });
            }
        }

        Ok(regions)
    }

    fn read_exact(&self, address: u64, output: &mut [u8]) -> Result<(), EngineError> {
        use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;

        let mut bytes_read = 0_usize;
        // SAFETY: Pointers reference valid buffers and lengths for ReadProcessMemory.
        let ok = unsafe {
            ReadProcessMemory(
                self.handle,
                address as *const c_void,
                output.as_mut_ptr() as *mut c_void,
                output.len(),
                &mut bytes_read as *mut usize,
            )
        };
        if ok == 0 {
            let code = last_os_error_code();
            return Err(EngineError::Protection(classify_protection_issue(
                "read_memory",
                code,
                Some(address),
                Some(output.len()),
                false,
            )));
        }

        if bytes_read != output.len() {
            return Err(EngineError::Protection(classify_protection_issue(
                "read_memory",
                windows_sys::Win32::Foundation::ERROR_PARTIAL_COPY,
                Some(address),
                Some(output.len()),
                false,
            )));
        }

        Ok(())
    }

    fn write_exact(&self, address: u64, input: &[u8]) -> Result<(), EngineError> {
        use windows_sys::Win32::System::Diagnostics::Debug::WriteProcessMemory;

        if !self.writable {
            return Err(EngineError::Protection(ProtectionIssue {
                kind: "PERMISSION_DENIED",
                operation: "write_memory",
                code: windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED,
                address: Some(address),
                size: Some(input.len()),
            }));
        }

        let mut bytes_written = 0_usize;
        // SAFETY: Pointers reference valid buffers and lengths for WriteProcessMemory.
        let ok = unsafe {
            WriteProcessMemory(
                self.handle,
                address as *mut c_void,
                input.as_ptr() as *const c_void,
                input.len(),
                &mut bytes_written as *mut usize,
            )
        };
        if ok == 0 {
            let code = last_os_error_code();
            return Err(EngineError::Protection(classify_protection_issue(
                "write_memory",
                code,
                Some(address),
                Some(input.len()),
                true,
            )));
        }

        if bytes_written != input.len() {
            return Err(EngineError::Protection(classify_protection_issue(
                "write_memory",
                windows_sys::Win32::Foundation::ERROR_PARTIAL_COPY,
                Some(address),
                Some(input.len()),
                true,
            )));
        }

        Ok(())
    }

    fn module_base_address(&self, module_name: &str) -> Result<u64, EngineError> {
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, MODULEENTRY32W,
            TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32,
        };

        let target = normalize_module_name(module_name);
        if target.is_empty() {
            return Err(EngineError::InvalidValue("module name is empty".to_string()));
        }

        // SAFETY: Snapshot call has no aliasing requirements and uses a valid PID.
        let snapshot =
            unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, self.pid) };
        if snapshot == INVALID_HANDLE_VALUE {
            return Err(EngineError::Protection(classify_protection_issue(
                "module_snapshot",
                last_os_error_code(),
                None,
                None,
                false,
            )));
        }

        let mut entry: MODULEENTRY32W = unsafe { std::mem::zeroed() };
        entry.dwSize = size_of::<MODULEENTRY32W>() as u32;

        let mut found: Option<u64> = None;
        // SAFETY: entry points to a valid initialized buffer with correct dwSize.
        let mut has_item = unsafe { Module32FirstW(snapshot, &mut entry) } != 0;
        while has_item {
            let raw_name = widestring_from_fixed_buf(&entry.szModule);
            let normalized = normalize_module_name(&raw_name);
            if !normalized.is_empty() && normalized == target {
                found = Some(entry.modBaseAddr as usize as u64);
                break;
            }
            // SAFETY: entry remains valid across iteration with unchanged dwSize.
            has_item = unsafe { Module32NextW(snapshot, &mut entry) } != 0;
        }

        // SAFETY: snapshot was returned by CreateToolhelp32Snapshot.
        unsafe {
            CloseHandle(snapshot);
        }

        found.ok_or_else(|| {
            EngineError::InvalidValue(format!("module '{module_name}' was not found in process"))
        })
    }
}

#[cfg(not(windows))]
struct ProcessHandle;

#[cfg(not(windows))]
impl ProcessHandle {
    fn open(_pid: u32) -> Result<Self, EngineError> {
        Err(EngineError::UnsupportedPlatform)
    }

    fn query_regions(&self, _range: Option<ScanRange>) -> Result<Vec<MemoryRegion>, EngineError> {
        Err(EngineError::UnsupportedPlatform)
    }

    fn read_exact(&self, _address: u64, _output: &mut [u8]) -> Result<(), EngineError> {
        Err(EngineError::UnsupportedPlatform)
    }

    fn write_exact(&self, _address: u64, _input: &[u8]) -> Result<(), EngineError> {
        Err(EngineError::UnsupportedPlatform)
    }

    fn module_base_address(&self, _module_name: &str) -> Result<u64, EngineError> {
        Err(EngineError::UnsupportedPlatform)
    }
}

#[cfg(windows)]
fn try_enable_debug_privilege() {
    use windows_sys::Win32::{
        Foundation::CloseHandle,
        Security::{
            AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED,
            TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
        },
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };

    let mut token = std::ptr::null_mut();
    // SAFETY: OpenProcessToken is called for current process with a valid out pointer.
    let opened = unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
    };
    if opened == 0 || token.is_null() {
        return;
    }

    let mut luid = unsafe { std::mem::zeroed() };
    let name: Vec<u16> = "SeDebugPrivilege"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: LookupPrivilegeValueW reads a null-terminated string and writes to a valid LUID pointer.
    let looked_up = unsafe { LookupPrivilegeValueW(std::ptr::null(), name.as_ptr(), &mut luid) };
    if looked_up != 0 {
        let privileges = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        // SAFETY: Token handle is valid and privileges points to initialized TOKEN_PRIVILEGES.
        unsafe {
            AdjustTokenPrivileges(
                token,
                0,
                &privileges,
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            );
        }
    }

    // SAFETY: Token handle was returned by OpenProcessToken and is owned locally.
    unsafe {
        CloseHandle(token);
    }
}

#[cfg(windows)]
fn last_os_error_code() -> u32 {
    // SAFETY: GetLastError has no preconditions.
    unsafe { windows_sys::Win32::Foundation::GetLastError() }
}

#[cfg(windows)]
fn widestring_from_fixed_buf(buf: &[u16]) -> String {
    let len = buf.iter().position(|item| *item == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}

#[cfg(windows)]
fn normalize_module_name(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"');
    let basename = trimmed
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(trimmed)
        .trim();
    basename.to_ascii_lowercase()
}

#[cfg(not(windows))]
fn last_os_error_code() -> u32 {
    0
}

#[cfg(windows)]
fn is_readable_protection(protect: u32) -> bool {
    use windows_sys::Win32::System::Memory::{
        PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOCACHE,
        PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOMBINE, PAGE_WRITECOPY,
    };

    if protect & PAGE_GUARD != 0 || protect & PAGE_NOACCESS != 0 {
        return false;
    }

    let normalized = protect & !(PAGE_GUARD | PAGE_NOCACHE | PAGE_WRITECOMBINE);
    matches!(
        normalized,
        PAGE_READONLY
            | PAGE_READWRITE
            | PAGE_WRITECOPY
            | PAGE_EXECUTE_READ
            | PAGE_EXECUTE_READWRITE
            | PAGE_EXECUTE_WRITECOPY
    )
}

#[cfg(not(windows))]
fn is_readable_protection(_protect: u32) -> bool {
    false
}

#[cfg(windows)]
fn is_writable_protection(protect: u32) -> bool {
    use windows_sys::Win32::System::Memory::{
        PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOCACHE, PAGE_NOACCESS,
        PAGE_READWRITE, PAGE_WRITECOMBINE, PAGE_WRITECOPY,
    };

    if protect & PAGE_GUARD != 0 || protect & PAGE_NOACCESS != 0 {
        return false;
    }

    let normalized = protect & !(PAGE_GUARD | PAGE_NOCACHE | PAGE_WRITECOMBINE);
    matches!(
        normalized,
        PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
    )
}

#[cfg(not(windows))]
fn is_writable_protection(_protect: u32) -> bool {
    false
}

#[cfg(windows)]
fn is_executable_protection(protect: u32) -> bool {
    use windows_sys::Win32::System::Memory::{
        PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD,
        PAGE_NOCACHE, PAGE_NOACCESS, PAGE_WRITECOMBINE,
    };

    if protect & PAGE_GUARD != 0 || protect & PAGE_NOACCESS != 0 {
        return false;
    }

    let normalized = protect & !(PAGE_GUARD | PAGE_NOCACHE | PAGE_WRITECOMBINE);
    matches!(
        normalized,
        PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
    )
}

#[cfg(not(windows))]
fn is_executable_protection(_protect: u32) -> bool {
    false
}

#[cfg(windows)]
fn is_copy_on_write_protection(protect: u32) -> bool {
    use windows_sys::Win32::System::Memory::{
        PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOCACHE, PAGE_NOACCESS, PAGE_WRITECOMBINE,
        PAGE_WRITECOPY,
    };

    if protect & PAGE_GUARD != 0 || protect & PAGE_NOACCESS != 0 {
        return false;
    }

    let normalized = protect & !(PAGE_GUARD | PAGE_NOCACHE | PAGE_WRITECOMBINE);
    matches!(normalized, PAGE_WRITECOPY | PAGE_EXECUTE_WRITECOPY)
}

#[cfg(not(windows))]
fn is_copy_on_write_protection(_protect: u32) -> bool {
    false
}

#[cfg(windows)]
static PROCESS_ICON_CACHE: OnceLock<Mutex<HashMap<String, Option<String>>>> = OnceLock::new();

#[cfg(windows)]
fn process_icon_cache() -> &'static Mutex<HashMap<String, Option<String>>> {
    PROCESS_ICON_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

#[cfg(windows)]
fn load_process_icon_data_url_cached(exe_path: &str) -> Option<String> {
    let normalized = exe_path.trim();
    if normalized.is_empty() {
        return None;
    }

    {
        let cache = process_icon_cache().lock();
        if let Some(cached) = cache.get(normalized) {
            return cached.clone();
        }
    }

    let extracted = extract_icon_data_url_from_exe(normalized);
    let mut cache = process_icon_cache().lock();
    cache.insert(normalized.to_string(), extracted.clone());
    extracted
}

#[cfg(not(windows))]
fn load_process_icon_data_url_cached(_exe_path: &str) -> Option<String> {
    None
}

#[cfg(windows)]
fn extract_icon_data_url_from_exe(exe_path: &str) -> Option<String> {
    use base64::Engine as _;
    use windows_sys::Win32::Graphics::Gdi::{
        BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CreateCompatibleDC, CreateDIBSection, DIB_RGB_COLORS,
        DeleteDC, DeleteObject, GetDC, ReleaseDC, SelectObject,
    };
    use windows_sys::Win32::UI::Shell::{SHFILEINFOW, SHGFI_ICON, SHGFI_SMALLICON, SHGetFileInfoW};
    use windows_sys::Win32::UI::WindowsAndMessaging::{DI_NORMAL, DestroyIcon, DrawIconEx};

    const ICON_SIZE: i32 = 16;
    let wide_path: Vec<u16> = exe_path.encode_utf16().chain(std::iter::once(0)).collect();
    let mut shell_info: SHFILEINFOW = unsafe { std::mem::zeroed() };

    // SAFETY: wide_path is a valid null-terminated UTF-16 path and shell_info points to writable memory.
    let icon_loaded = unsafe {
        SHGetFileInfoW(
            wide_path.as_ptr(),
            0,
            &mut shell_info,
            std::mem::size_of::<SHFILEINFOW>() as u32,
            SHGFI_ICON | SHGFI_SMALLICON,
        )
    };
    if icon_loaded == 0 || shell_info.hIcon.is_null() {
        return None;
    }

    let hicon = shell_info.hIcon;
    let mut data_url = None;
    // SAFETY: GetDC with null HWND requests screen DC and must be released with ReleaseDC.
    let screen_dc = unsafe { GetDC(std::ptr::null_mut()) };
    if !screen_dc.is_null() {
        // SAFETY: screen_dc is valid and may be used to create a compatible memory DC.
        let mem_dc = unsafe { CreateCompatibleDC(screen_dc) };
        if !mem_dc.is_null() {
            let mut bitmap_info: BITMAPINFO = unsafe { std::mem::zeroed() };
            bitmap_info.bmiHeader = BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: ICON_SIZE,
                biHeight: -ICON_SIZE,
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB,
                ..unsafe { std::mem::zeroed() }
            };

            let mut bits_ptr: *mut c_void = std::ptr::null_mut();
            // SAFETY: bitmap_info is initialized for a 32-bpp top-down DIB and bits_ptr is writable.
            let dib_bitmap = unsafe {
                CreateDIBSection(
                    mem_dc,
                    &bitmap_info,
                    DIB_RGB_COLORS,
                    &mut bits_ptr,
                    std::ptr::null_mut(),
                    0,
                )
            };

            if !dib_bitmap.is_null() && !bits_ptr.is_null() {
                // SAFETY: dib_bitmap is a valid bitmap object for mem_dc.
                let previous_obj = unsafe { SelectObject(mem_dc, dib_bitmap as _) };
                // SAFETY: hicon and mem_dc are valid handles. Draws icon to the DIB surface.
                unsafe {
                    DrawIconEx(
                        mem_dc,
                        0,
                        0,
                        hicon,
                        ICON_SIZE,
                        ICON_SIZE,
                        0,
                        std::ptr::null_mut(),
                        DI_NORMAL,
                    );
                }

                let byte_len = (ICON_SIZE * ICON_SIZE * 4) as usize;
                // SAFETY: bits_ptr references ICON_SIZE*ICON_SIZE*4 bytes for the DIB section.
                let bgra = unsafe { std::slice::from_raw_parts(bits_ptr as *const u8, byte_len) };
                let mut rgba = bgra.to_vec();
                for px in rgba.chunks_exact_mut(4) {
                    px.swap(0, 2);
                }

                let mut encoded_png = Vec::new();
                let mut encoder =
                    png::Encoder::new(&mut encoded_png, ICON_SIZE as u32, ICON_SIZE as u32);
                encoder.set_color(png::ColorType::Rgba);
                encoder.set_depth(png::BitDepth::Eight);
                if encoder
                    .write_header()
                    .and_then(|mut writer| writer.write_image_data(&rgba))
                    .is_ok()
                {
                    let base64_png = base64::engine::general_purpose::STANDARD.encode(encoded_png);
                    data_url = Some(format!("data:image/png;base64,{base64_png}"));
                }

                // SAFETY: previous_obj is the previous selected object returned by SelectObject.
                unsafe {
                    SelectObject(mem_dc, previous_obj);
                }
                // SAFETY: dib_bitmap is a GDI object created by CreateDIBSection.
                unsafe {
                    DeleteObject(dib_bitmap as _);
                }
            }
            // SAFETY: mem_dc was created by CreateCompatibleDC.
            unsafe {
                DeleteDC(mem_dc);
            }
        }
        // SAFETY: screen_dc was acquired by GetDC(0).
        unsafe {
            ReleaseDC(std::ptr::null_mut(), screen_dc);
        }
    }
    // SAFETY: hicon was returned by SHGetFileInfoW with SHGFI_ICON.
    unsafe {
        DestroyIcon(hicon);
    }

    data_url
}

#[cfg(not(windows))]
fn extract_icon_data_url_from_exe(_exe_path: &str) -> Option<String> {
    None
}

#[cfg(windows)]
fn collect_window_titles_by_pid() -> HashMap<u32, String> {
    use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetWindowTextLengthW, GetWindowTextW, GetWindowThreadProcessId, IsWindowVisible,
    };

    unsafe extern "system" fn enum_windows_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
        // SAFETY: lparam is a valid pointer to HashMap<u32, String> provided by collect_window_titles_by_pid.
        let titles: &mut HashMap<u32, String> = unsafe { &mut *(lparam as *mut HashMap<u32, String>) };

        // SAFETY: IsWindowVisible expects a valid HWND from EnumWindows callback.
        let visible = unsafe { IsWindowVisible(hwnd) };
        if visible == 0 {
            return 1;
        }

        // SAFETY: GetWindowTextLengthW expects a valid HWND from EnumWindows callback.
        let text_len = unsafe { GetWindowTextLengthW(hwnd) };
        if text_len <= 0 {
            return 1;
        }

        let mut pid: u32 = 0;
        // SAFETY: Output pointer to pid is valid for write.
        unsafe {
            GetWindowThreadProcessId(hwnd, &mut pid as *mut u32);
        }
        if pid == 0 {
            return 1;
        }

        let mut buffer = vec![0_u16; (text_len as usize) + 1];
        // SAFETY: Buffer is valid and sized to text_len+1 utf16 code units.
        let copied = unsafe { GetWindowTextW(hwnd, buffer.as_mut_ptr(), (text_len + 1) as i32) };
        if copied <= 0 {
            return 1;
        }

        let title = String::from_utf16_lossy(&buffer[..copied as usize]);
        let normalized = title.trim();
        if normalized.is_empty() {
            return 1;
        }

        match titles.get(&pid) {
            Some(existing) if existing.len() >= normalized.len() => {}
            _ => {
                titles.insert(pid, normalized.to_string());
            }
        }

        1
    }

    let mut titles = HashMap::<u32, String>::new();
    // SAFETY: Callback and lparam pointer remain valid for the duration of the call.
    unsafe {
        EnumWindows(
            Some(enum_windows_proc),
            (&mut titles as *mut HashMap<u32, String>) as isize,
        );
    }
    titles
}

#[cfg(not(windows))]
fn collect_window_titles_by_pid() -> HashMap<u32, String> {
    HashMap::new()
}

fn classify_protection_issue(
    operation: &'static str,
    code: u32,
    address: Option<u64>,
    size: Option<usize>,
    is_write: bool,
) -> ProtectionIssue {
    let kind = if operation == "open_process"
        && code == windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED
    {
        "PROCESS_GUARD"
    } else if code == windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED {
        "PERMISSION_DENIED"
    } else if code == windows_sys::Win32::Foundation::ERROR_PARTIAL_COPY {
        if is_write {
            "PARTIAL_WRITE"
        } else {
            "PARTIAL_READ"
        }
    } else {
        "PROTECTED_REGION"
    };

    ProtectionIssue {
        kind,
        operation,
        code,
        address,
        size,
    }
}

fn write_result_from_error(address: u64, error: EngineError) -> WriteMemoryResult {
    let message = safe_error_message(&error);
    let (error_kind, error_code) = match error {
        EngineError::Protection(issue) => (Some(issue.kind.to_string()), Some(issue.code)),
        EngineError::InvalidValue(_) => (Some("INVALID_VALUE".to_string()), None),
        EngineError::InvalidAddress => (Some("INVALID_ADDRESS".to_string()), None),
        EngineError::WriteVerificationFailed => (Some("VERIFY_FAILED".to_string()), None),
        EngineError::NotAttached => (Some("NOT_ATTACHED".to_string()), None),
        EngineError::UnsupportedValueType => (Some("UNSUPPORTED_VALUE_TYPE".to_string()), None),
        EngineError::ScanCancelled => (Some("SCAN_CANCELED".to_string()), None),
        _ => (Some("WRITE_ERROR".to_string()), None),
    };

    WriteMemoryResult {
        address,
        status: WriteStatus::Error,
        message,
        error_kind,
        error_code,
    }
}

fn safe_error_message(error: &EngineError) -> String {
    match error {
        EngineError::InvalidValue(_) => "Invalid value format".to_string(),
        EngineError::Io(_) => "I/O error".to_string(),
        EngineError::Serde(_) => "Serialization error".to_string(),
        _ => error.to_string(),
    }
}

fn scan_first_region(
    process: &ProcessHandle,
    region: &MemoryRegion,
    request: &ScanRequest,
    targets: ParsedTargets,
    cancel_flag: &AtomicBool,
) -> Result<RegionScanOutput, EngineError> {
    let value_size = value_type_size(&request.value_type)?;
    let default_step = value_size as u64;
    let scan_step = if request.fast_scan.unwrap_or(true) {
        request.alignment.unwrap_or(default_step).max(1)
    } else {
        1
    };
    let mut matches = Vec::new();
    let mut baseline = BTreeMap::new();
    let mut address = align_up(region.start, scan_step);

    if request.fast_scan.unwrap_or(true) {
        let mut chunk = vec![0_u8; SCAN_READ_CHUNK_SIZE];
        while address.saturating_add(value_size as u64) <= region.end {
            if cancel_flag.load(Ordering::Relaxed) {
                return Err(EngineError::ScanCancelled);
            }

            let remaining = (region.end.saturating_sub(address)) as usize;
            let read_len = remaining.min(SCAN_READ_CHUNK_SIZE);
            if read_len < value_size {
                break;
            }
            let output = &mut chunk[..read_len];

            match process.read_exact(address, output) {
                Ok(()) => {
                    let mut offset = 0_usize;
                    while offset + value_size <= read_len {
                        let value_bytes = &output[offset..offset + value_size];
                        let current = numeric_from_bytes(value_bytes, &request.value_type)?;
                        let keep = eval_scan_mode(
                            request.mode.clone(),
                            current,
                            current,
                            targets,
                            &request.value_type,
                        )?;
                        let keep = apply_invert(keep, request.invert_match.unwrap_or(false));

                        if keep {
                            let hit_address = address.saturating_add(offset as u64);
                            matches.push(hit_address);
                            baseline.insert(hit_address, value_bytes.to_vec());
                        }
                        offset = offset.saturating_add(scan_step as usize);
                    }
                }
                Err(EngineError::Protection(_)) => break,
                Err(error) => return Err(error),
            }

            address = align_up(address.saturating_add(read_len as u64), scan_step);
        }
    } else {
        let mut value_bytes = vec![0_u8; value_size];
        while address.saturating_add(value_size as u64) <= region.end {
            if cancel_flag.load(Ordering::Relaxed) {
                return Err(EngineError::ScanCancelled);
            }
            match process.read_exact(address, &mut value_bytes) {
                Ok(()) => {
                    let current = numeric_from_bytes(&value_bytes, &request.value_type)?;
                    let keep = eval_scan_mode(
                        request.mode.clone(),
                        current,
                        current,
                        targets,
                        &request.value_type,
                    )?;
                    let keep = apply_invert(keep, request.invert_match.unwrap_or(false));
                    if keep {
                        matches.push(address);
                        baseline.insert(address, value_bytes.clone());
                    }
                }
                Err(EngineError::Protection(_)) => {
                    address = address.saturating_add(scan_step);
                    continue;
                }
                Err(error) => return Err(error),
            }
            address = address.saturating_add(scan_step);
        }
    }

    Ok((matches, baseline))
}

fn scan_first_region_bytes(
    process: &ProcessHandle,
    region: &MemoryRegion,
    request: &ScanRequest,
    pattern: &BytePattern,
    cancel_flag: &AtomicBool,
) -> Result<RegionScanOutput, EngineError> {
    let pattern_len = pattern.bytes.len();
    let scan_step = if request.fast_scan.unwrap_or(true) {
        request.alignment.unwrap_or(1).max(1)
    } else {
        1
    };

    if pattern_len == 0 {
        return Err(EngineError::InvalidValue("byte array pattern is empty".to_string()));
    }

    let mut matches = Vec::new();
    let mut baseline = BTreeMap::new();

    let mut address = align_up(region.start, scan_step);
    let mut bytes = vec![0_u8; pattern_len];

    while address.saturating_add(pattern_len as u64) <= region.end {
        if cancel_flag.load(Ordering::Relaxed) {
            return Err(EngineError::ScanCancelled);
        }

        match process.read_exact(address, &mut bytes) {
            Ok(()) => {
                let keep = byte_pattern_matches(&bytes, pattern);
                let keep = apply_invert(keep, request.invert_match.unwrap_or(false));
                if keep {
                    matches.push(address);
                    baseline.insert(address, bytes.clone());
                }
            }
            Err(EngineError::Protection(_)) => {
                address = address.saturating_add(scan_step);
                continue;
            }
            Err(error) => return Err(error),
        }

        address = address.saturating_add(scan_step);
    }

    Ok((matches, baseline))
}

fn pointer_type_size() -> usize {
    size_of::<usize>()
}

fn resolve_pointer_scan_range(request: &PointerScanRequest) -> Result<Option<ScanRange>, EngineError> {
    match (request.start_address, request.end_address) {
        (None, None) => Ok(None),
        (Some(start), Some(end)) if start < end => Ok(Some(ScanRange { start, end })),
        _ => Err(EngineError::InvalidScanRange),
    }
}

fn collect_pointer_seeds(
    process: &ProcessHandle,
    region: &MemoryRegion,
    pointer_size: usize,
    cancel_flag: &AtomicBool,
) -> Result<Vec<PointerSeed>, EngineError> {
    let scan_step = pointer_size as u64;
    let mut seeds = Vec::new();
    let mut address = align_up(region.start, scan_step);
    let mut chunk = vec![0_u8; SCAN_READ_CHUNK_SIZE];

    while address.saturating_add(pointer_size as u64) <= region.end {
        if cancel_flag.load(Ordering::Relaxed) {
            return Err(EngineError::ScanCancelled);
        }
        let remaining = (region.end.saturating_sub(address)) as usize;
        let read_len = remaining.min(SCAN_READ_CHUNK_SIZE);
        if read_len < pointer_size {
            break;
        }
        let output = &mut chunk[..read_len];
        match process.read_exact(address, output) {
            Ok(()) => {
                let mut offset = 0_usize;
                while offset + pointer_size <= read_len {
                    let value_bytes = &output[offset..offset + pointer_size];
                    let pointed_value = pointer_value_from_bytes(value_bytes)?;
                    seeds.push(PointerSeed {
                        address: address.saturating_add(offset as u64),
                        pointed_value,
                    });
                    offset = offset.saturating_add(pointer_size);
                }
            }
            Err(EngineError::Protection(_)) => break,
            Err(error) => return Err(error),
        }

        address = align_up(address.saturating_add(read_len as u64), scan_step);
    }

    Ok(seeds)
}

fn pointer_value_from_bytes(bytes: &[u8]) -> Result<u64, EngineError> {
    match bytes.len() {
        8 => Ok(u64::from_le_bytes(
            bytes.try_into().map_err(|_| EngineError::InvalidAddress)?,
        )),
        4 => Ok(u32::from_le_bytes(
            bytes.try_into().map_err(|_| EngineError::InvalidAddress)?,
        ) as u64),
        _ => Err(EngineError::InvalidValue(
            "invalid pointer size for target process".to_string(),
        )),
    }
}

fn resolve_pointer_candidate(
    process: &ProcessHandle,
    base_address: u64,
    offsets: &[i64],
    pointer_size: usize,
) -> Result<u64, EngineError> {
    let mut current = base_address;
    let mut bytes = vec![0_u8; pointer_size];

    for offset in offsets {
        process.read_exact(current, &mut bytes)?;
        let raw = i128::from(pointer_value_from_bytes(&bytes)?);
        let next = raw + i128::from(*offset);
        if next < 0 || next > i128::from(u64::MAX) {
            return Err(EngineError::InvalidAddress);
        }
        current = next as u64;
    }

    Ok(current)
}

fn resolve_watch_runtime_address(
    process: &ProcessHandle,
    watch: &WatchEntry,
) -> Result<u64, EngineError> {
    let (base, mut expression_offsets) = resolve_watch_expression(process, watch)?;
    if let Some(offsets) = watch.pointer_offsets.as_ref() {
        expression_offsets.extend(offsets.iter().copied());
    }

    if expression_offsets.is_empty() {
        return Ok(base);
    }

    // CE offset chains are stored from outer-most to inner-most in table XML.
    // The runtime dereference must apply them in reverse order.
    let mut runtime_offsets = expression_offsets;
    runtime_offsets.reverse();
    resolve_pointer_candidate(process, base, &runtime_offsets, pointer_type_size())
}

fn resolve_watch_base_address(process: &ProcessHandle, watch: &WatchEntry) -> Result<u64, EngineError> {
    let (base, _offsets) = resolve_watch_expression(process, watch)?;
    Ok(base)
}

fn resolve_watch_expression(
    process: &ProcessHandle,
    watch: &WatchEntry,
) -> Result<(u64, Vec<i64>), EngineError> {
    let expression = watch
        .address_expression
        .as_deref()
        .map(str::trim)
        .filter(|raw| !raw.is_empty());

    let Some(expression) = expression else {
        return Ok((watch.address, Vec::new()));
    };

    if expression.contains('[') || expression.contains(']') {
        let parsed = parse_watch_pointer_expression(expression)?;
        let base = resolve_simple_watch_base_address(process, &parsed.base_expression)?;
        return Ok((base, parsed.pointer_offsets));
    }

    let base = resolve_simple_watch_base_address(process, expression)?;
    Ok((base, Vec::new()))
}

fn resolve_simple_watch_base_address(
    process: &ProcessHandle,
    expression: &str,
) -> Result<u64, EngineError> {
    match parse_watch_address_expression(expression)? {
        WatchAddressExpression::Absolute(address) => Ok(address),
        WatchAddressExpression::ModuleOffset { module, offset } => {
            let module_base = process.module_base_address(&module)?;
            let next = i128::from(module_base) + i128::from(offset);
            if next < 0 || next > i128::from(u64::MAX) {
                return Err(EngineError::InvalidAddress);
            }
            Ok(next as u64)
        }
    }
}

struct ParsedWatchPointerExpression {
    base_expression: String,
    // CE-compatible pointer chain order (outer-most to inner-most).
    pointer_offsets: Vec<i64>,
}

enum WatchAddressExpression {
    Absolute(u64),
    ModuleOffset { module: String, offset: i64 },
}

fn parse_watch_address_expression(raw: &str) -> Result<WatchAddressExpression, EngineError> {
    if let Ok(address) = parse_watch_absolute_address(raw) {
        return Ok(WatchAddressExpression::Absolute(address));
    }

    let (module, offset) = parse_watch_module_expression(raw)?;
    Ok(WatchAddressExpression::ModuleOffset { module, offset })
}

fn parse_watch_absolute_address(raw: &str) -> Result<u64, EngineError> {
    let value = raw.trim();
    if value.is_empty() {
        return Err(EngineError::InvalidValue("address is empty".to_string()));
    }

    if let Some(hex) = value.strip_prefix("0x").or_else(|| value.strip_prefix("0X")) {
        return u64::from_str_radix(hex, 16)
            .map_err(|_| EngineError::InvalidValue("invalid address".to_string()));
    }
    if let Some(hex) = value.strip_prefix('$') {
        return u64::from_str_radix(hex, 16)
            .map_err(|_| EngineError::InvalidValue("invalid address".to_string()));
    }

    if value.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return u64::from_str_radix(value, 16)
            .or_else(|_| value.parse::<u64>())
            .map_err(|_| EngineError::InvalidValue("invalid address".to_string()));
    }

    value
        .parse::<u64>()
        .map_err(|_| EngineError::InvalidValue("invalid address".to_string()))
}

fn parse_watch_module_expression(raw: &str) -> Result<(String, i64), EngineError> {
    let expression = raw.trim();
    if expression.is_empty() {
        return Err(EngineError::InvalidValue("address expression is empty".to_string()));
    }

    let operator_index = expression
        .char_indices()
        .skip(1)
        .find_map(|(index, ch)| (ch == '+' || ch == '-').then_some(index));

    let module = operator_index
        .map(|index| &expression[..index])
        .unwrap_or(expression)
        .trim()
        .trim_matches('"')
        .trim();
    if module.is_empty() {
        return Err(EngineError::InvalidValue("module name is empty".to_string()));
    }

    let offset = if let Some(index) = operator_index {
        let offset_raw = expression[index..].trim();
        let sign = if offset_raw.starts_with('-') { -1_i64 } else { 1_i64 };
        let unsigned = offset_raw.trim_start_matches(['+', '-']).trim();
        let offset_unsigned = parse_watch_number(unsigned)? as i64;
        sign.saturating_mul(offset_unsigned)
    } else {
        0
    };

    Ok((module.to_string(), offset))
}

fn parse_watch_pointer_expression(raw: &str) -> Result<ParsedWatchPointerExpression, EngineError> {
    let expression = raw.trim();
    if !expression.starts_with('[') {
        return Err(EngineError::InvalidValue(
            "pointer address expression must start with '['".to_string(),
        ));
    }

    let (base_expression, pointer_offsets) = parse_watch_pointer_chain(expression)?;
    if pointer_offsets.is_empty() {
        return Err(EngineError::InvalidValue(
            "pointer expression did not produce pointer offsets".to_string(),
        ));
    }

    Ok(ParsedWatchPointerExpression {
        base_expression,
        pointer_offsets,
    })
}

fn parse_watch_pointer_chain(raw: &str) -> Result<(String, Vec<i64>), EngineError> {
    let value = raw.trim();
    if value.starts_with('[') {
        let (inner_expression, tail) = split_watch_bracketed_expression(value)?;
        let (base_expression, mut inner_offsets) = parse_watch_pointer_chain(inner_expression)?;
        let offset = parse_watch_optional_trailing_offset(tail)?.unwrap_or(0);

        let mut offsets = vec![offset];
        offsets.append(&mut inner_offsets);
        return Ok((base_expression, offsets));
    }

    if parse_watch_absolute_address(value).is_ok() || parse_watch_module_expression(value).is_ok() {
        return Ok((value.to_string(), Vec::new()));
    }

    Err(EngineError::InvalidValue(
        "invalid pointer base expression".to_string(),
    ))
}

fn split_watch_bracketed_expression(raw: &str) -> Result<(&str, &str), EngineError> {
    let expression = raw.trim();
    if !expression.starts_with('[') {
        return Err(EngineError::InvalidValue(
            "pointer expression must start with '['".to_string(),
        ));
    }

    let mut depth = 0_i64;
    let mut closing_index: Option<usize> = None;
    for (index, ch) in expression.char_indices() {
        match ch {
            '[' => depth += 1,
            ']' => {
                depth -= 1;
                if depth < 0 {
                    return Err(EngineError::InvalidValue(
                        "unbalanced pointer brackets".to_string(),
                    ));
                }
                if depth == 0 {
                    closing_index = Some(index);
                    break;
                }
            }
            _ => {}
        }
    }

    let close = closing_index.ok_or_else(|| {
        EngineError::InvalidValue("missing closing bracket in pointer expression".to_string())
    })?;
    let inner = expression[1..close].trim();
    if inner.is_empty() {
        return Err(EngineError::InvalidValue(
            "pointer expression has an empty inner expression".to_string(),
        ));
    }
    let tail = expression[close + 1..].trim();
    Ok((inner, tail))
}

fn parse_watch_optional_trailing_offset(raw: &str) -> Result<Option<i64>, EngineError> {
    let value = raw.trim();
    if value.is_empty() {
        return Ok(None);
    }
    if !(value.starts_with('+') || value.starts_with('-')) {
        return Err(EngineError::InvalidValue(
            "pointer expression tail must be +offset or -offset".to_string(),
        ));
    }

    let sign = if value.starts_with('-') { -1_i64 } else { 1_i64 };
    let unsigned = value.trim_start_matches(['+', '-']).trim();
    if unsigned.is_empty() {
        return Err(EngineError::InvalidValue(
            "pointer expression offset is empty".to_string(),
        ));
    }
    let parsed = parse_watch_number(unsigned)? as i64;
    Ok(Some(sign.saturating_mul(parsed)))
}

fn parse_watch_number(raw: &str) -> Result<u64, EngineError> {
    let value = raw.trim();
    if value.is_empty() {
        return Err(EngineError::InvalidValue("number is empty".to_string()));
    }

    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .or_else(|| value.strip_prefix('$'))
    {
        return u64::from_str_radix(hex, 16)
            .map_err(|_| EngineError::InvalidValue("invalid number".to_string()));
    }

    if value.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return u64::from_str_radix(value, 16)
            .or_else(|_| value.parse::<u64>())
            .map_err(|_| EngineError::InvalidValue("invalid number".to_string()));
    }

    value
        .parse::<u64>()
        .map_err(|_| EngineError::InvalidValue("invalid number".to_string()))
}

fn compute_watch_table_checksum(
    entries: &BTreeMap<u64, WatchEntry>,
) -> Result<String, EngineError> {
    let bytes = serde_json::to_vec(entries)?;
    let digest = Sha256::digest(bytes);
    Ok(digest.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn backup_path_for(path: &Path) -> Result<PathBuf, EngineError> {
    let mut backup = path
        .to_str()
        .map(ToOwned::to_owned)
        .ok_or_else(|| EngineError::InvalidValue("invalid path encoding".to_string()))?;
    backup.push_str(".bak");
    Ok(PathBuf::from(backup))
}

fn write_text_file_with_backup(path: &Path, data: &str) -> Result<(), EngineError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    if path.exists() {
        let backup = backup_path_for(path)?;
        fs::copy(path, &backup)?;
    }

    fs::write(path, data)?;
    Ok(())
}

fn parse_offsets(raw: &str) -> Result<Vec<i64>, EngineError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }

    let mut offsets = Vec::new();
    for part in trimmed.split(',') {
        let token = part.trim();
        if token.is_empty() {
            continue;
        }
        let unsigned = token.trim_start_matches(['+', '-']);
        let value = if unsigned.starts_with("0x") || unsigned.starts_with("0X") {
            let sign = if token.starts_with('-') { -1_i64 } else { 1_i64 };
            let normalized = unsigned
                .strip_prefix("0x")
                .or_else(|| unsigned.strip_prefix("0X"))
                .ok_or_else(|| EngineError::InvalidValue(format!("invalid offset: {token}")))?;
            let raw = u64::from_str_radix(normalized, 16)
                .map_err(|_| EngineError::InvalidValue(format!("invalid offset: {token}")))?;
            let converted = i64::try_from(raw)
                .map_err(|_| EngineError::InvalidValue(format!("invalid offset: {token}")))?;
            sign.saturating_mul(converted)
        } else {
            token
                .parse::<i64>()
                .map_err(|_| EngineError::InvalidValue(format!("invalid offset: {token}")))?
        };
        offsets.push(value);
    }
    Ok(offsets)
}

fn parse_byte_pattern(input: &str) -> Result<BytePattern, EngineError> {
    let mut bytes = Vec::new();
    let mut wildcard = Vec::new();

    let normalized = input.replace(',', " ");
    for token in normalized.split_whitespace() {
        if token == "?" || token == "??" {
            bytes.push(0);
            wildcard.push(true);
            continue;
        }

        if token.len() != 2 {
            return Err(EngineError::InvalidValue(format!(
                "invalid byte token in pattern: {token}"
            )));
        }
        let value = u8::from_str_radix(token, 16).map_err(|_| {
            EngineError::InvalidValue(format!("invalid byte token in pattern: {token}"))
        })?;
        bytes.push(value);
        wildcard.push(false);
    }

    if bytes.is_empty() {
        return Err(EngineError::MissingValue);
    }

    Ok(BytePattern { bytes, wildcard })
}

fn resolve_byte_array_size(
    value: &str,
    scan_state: Option<&ScanState>,
    address: u64,
) -> Result<usize, EngineError> {
    let trimmed = value.trim();
    if !trimmed.is_empty() {
        return Ok(parse_byte_pattern(trimmed)?.bytes.len().max(1));
    }
    if let Some(state) = scan_state {
        if state.value_type == ValueType::ByteArray {
            if let Some(bytes) = state.baseline.get(&address) {
                return Ok(bytes.len().max(1));
            }
            return Ok(state.read_size.max(1));
        }
    }
    Err(EngineError::MissingValue)
}

fn byte_pattern_matches(data: &[u8], pattern: &BytePattern) -> bool {
    if data.len() != pattern.bytes.len() {
        return false;
    }
    for (idx, value) in data.iter().enumerate() {
        if pattern.wildcard[idx] {
            continue;
        }
        if *value != pattern.bytes[idx] {
            return false;
        }
    }
    true
}

fn resolve_scan_range(request: &ScanRequest) -> Result<Option<ScanRange>, EngineError> {
    match (request.start_address, request.end_address) {
        (None, None) => Ok(None),
        (Some(start), Some(end)) if start < end => Ok(Some(ScanRange { start, end })),
        _ => Err(EngineError::InvalidScanRange),
    }
}

fn align_up(value: u64, alignment: u64) -> u64 {
    if alignment == 0 {
        return value;
    }
    let remainder = value % alignment;
    if remainder == 0 {
        value
    } else {
        value.saturating_add(alignment - remainder)
    }
}

fn parse_scan_targets(request: &ScanRequest) -> Result<ParsedTargets, EngineError> {
    if request.value_type == ValueType::ByteArray {
        return Ok(ParsedTargets {
            primary: None,
            secondary: None,
        });
    }

    let use_hex = request.input_is_hex.unwrap_or(false);
    match request.mode {
        ScanMode::Exact | ScanMode::BiggerThan | ScanMode::SmallerThan => {
            let value = request.value.as_deref().ok_or(EngineError::MissingValue)?;
            Ok(ParsedTargets {
                primary: Some(parse_numeric(value, &request.value_type, use_hex)?),
                secondary: None,
            })
        }
        ScanMode::Between => {
            let low = request.value.as_deref().ok_or(EngineError::MissingValue)?;
            let high = request
                .secondary_value
                .as_deref()
                .ok_or(EngineError::MissingSecondaryValue)?;
            let mut a = parse_numeric(low, &request.value_type, use_hex)?;
            let mut b = parse_numeric(high, &request.value_type, use_hex)?;
            if a > b {
                std::mem::swap(&mut a, &mut b);
            }
            Ok(ParsedTargets {
                primary: Some(a),
                secondary: Some(b),
            })
        }
        _ => {
            let primary = if let Some(value) = request.value.as_deref() {
                Some(parse_numeric(value, &request.value_type, use_hex)?)
            } else {
                None
            };
            Ok(ParsedTargets {
                primary,
                secondary: None,
            })
        }
    }
}

fn parse_numeric(input: &str, value_type: &ValueType, use_hex: bool) -> Result<f64, EngineError> {
    let trimmed = input.trim();
    if use_hex {
        let normalized = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
            .unwrap_or(trimmed);
        let parsed = u64::from_str_radix(normalized, 16)
            .map_err(|_| EngineError::InvalidValue(input.to_string()))?;
        return match value_type {
            ValueType::I8
            | ValueType::I16
            | ValueType::I32
            | ValueType::I64
            | ValueType::U8
            | ValueType::U16
            | ValueType::U32
            | ValueType::U64 => Ok(parsed as f64),
            ValueType::F32 | ValueType::F64 => Err(EngineError::InvalidValue(format!(
                "hex input is not supported for {value_type:?}"
            ))),
            ValueType::String | ValueType::ByteArray => Err(EngineError::UnsupportedValueType),
        };
    }

    match value_type {
        ValueType::I8
        | ValueType::I16
        | ValueType::I32
        | ValueType::I64
        | ValueType::U8
        | ValueType::U16
        | ValueType::U32
        | ValueType::U64
        | ValueType::F32
        | ValueType::F64 => trimmed
            .parse::<f64>()
            .map_err(|_| EngineError::InvalidValue(input.to_string())),
        ValueType::String | ValueType::ByteArray => Err(EngineError::UnsupportedValueType),
    }
}

fn eval_scan_mode(
    mode: ScanMode,
    current: f64,
    previous: f64,
    targets: ParsedTargets,
    value_type: &ValueType,
) -> Result<bool, EngineError> {
    Ok(match mode {
        ScanMode::Exact => {
            let target = targets.primary.ok_or(EngineError::MissingValue)?;
            is_equal(current, target, value_type)
        }
        ScanMode::BiggerThan => {
            let target = targets.primary.ok_or(EngineError::MissingValue)?;
            current > target
        }
        ScanMode::SmallerThan => {
            let target = targets.primary.ok_or(EngineError::MissingValue)?;
            current < target
        }
        ScanMode::Between => {
            let a = targets.primary.ok_or(EngineError::MissingValue)?;
            let b = targets.secondary.ok_or(EngineError::MissingSecondaryValue)?;
            current >= a && current <= b
        }
        ScanMode::UnknownInitial => true,
        ScanMode::Increased => current > previous,
        ScanMode::Decreased => current < previous,
        ScanMode::Changed => !is_equal(current, previous, value_type),
        ScanMode::Unchanged => is_equal(current, previous, value_type),
    })
}

fn apply_invert(keep: bool, invert: bool) -> bool {
    if invert {
        !keep
    } else {
        keep
    }
}

fn value_type_size(value_type: &ValueType) -> Result<usize, EngineError> {
    match value_type {
        ValueType::I8 | ValueType::U8 => Ok(1),
        ValueType::I16 | ValueType::U16 => Ok(2),
        ValueType::I32 | ValueType::U32 | ValueType::F32 => Ok(4),
        ValueType::I64 | ValueType::U64 | ValueType::F64 => Ok(8),
        ValueType::String | ValueType::ByteArray => Err(EngineError::UnsupportedValueType),
    }
}

fn value_bytes_from_input(input: &str, value_type: &ValueType) -> Result<Vec<u8>, EngineError> {
    let trimmed = input.trim();
    match value_type {
        ValueType::I8 => trimmed
            .parse::<i8>()
            .map(|value| value.to_le_bytes().to_vec())
            .map_err(|_| EngineError::InvalidValue(input.to_string())),
        ValueType::I16 => trimmed
            .parse::<i16>()
            .map(|value| value.to_le_bytes().to_vec())
            .map_err(|_| EngineError::InvalidValue(input.to_string())),
        ValueType::I32 => trimmed
            .parse::<i32>()
            .map(|value| value.to_le_bytes().to_vec())
            .map_err(|_| EngineError::InvalidValue(input.to_string())),
        ValueType::I64 => trimmed
            .parse::<i64>()
            .map(|value| value.to_le_bytes().to_vec())
            .map_err(|_| EngineError::InvalidValue(input.to_string())),
        ValueType::U8 => trimmed
            .parse::<u8>()
            .map(|value| value.to_le_bytes().to_vec())
            .map_err(|_| EngineError::InvalidValue(input.to_string())),
        ValueType::U16 => trimmed
            .parse::<u16>()
            .map(|value| value.to_le_bytes().to_vec())
            .map_err(|_| EngineError::InvalidValue(input.to_string())),
        ValueType::U32 => trimmed
            .parse::<u32>()
            .map(|value| value.to_le_bytes().to_vec())
            .map_err(|_| EngineError::InvalidValue(input.to_string())),
        ValueType::U64 => trimmed
            .parse::<u64>()
            .map(|value| value.to_le_bytes().to_vec())
            .map_err(|_| EngineError::InvalidValue(input.to_string())),
        ValueType::F32 => trimmed
            .parse::<f32>()
            .map(|value| value.to_le_bytes().to_vec())
            .map_err(|_| EngineError::InvalidValue(input.to_string())),
        ValueType::F64 => trimmed
            .parse::<f64>()
            .map(|value| value.to_le_bytes().to_vec())
            .map_err(|_| EngineError::InvalidValue(input.to_string())),
        ValueType::ByteArray => {
            let pattern = parse_byte_pattern(trimmed)?;
            if pattern.wildcard.iter().any(|flag| *flag) {
                return Err(EngineError::InvalidValue(
                    "wildcards are not allowed when writing byte arrays".to_string(),
                ));
            }
            Ok(pattern.bytes)
        }
        ValueType::String => Err(EngineError::UnsupportedValueType),
    }
}

fn numeric_from_bytes(bytes: &[u8], value_type: &ValueType) -> Result<f64, EngineError> {
    match value_type {
        ValueType::I8 => Ok(i8::from_le_bytes([bytes[0]]) as f64),
        ValueType::I16 => Ok(
            i16::from_le_bytes(bytes.try_into().map_err(|_| EngineError::InvalidAddress)?) as f64,
        ),
        ValueType::I32 => Ok(
            i32::from_le_bytes(bytes.try_into().map_err(|_| EngineError::InvalidAddress)?) as f64,
        ),
        ValueType::I64 => Ok(
            i64::from_le_bytes(bytes.try_into().map_err(|_| EngineError::InvalidAddress)?) as f64,
        ),
        ValueType::U8 => Ok(u8::from_le_bytes([bytes[0]]) as f64),
        ValueType::U16 => Ok(
            u16::from_le_bytes(bytes.try_into().map_err(|_| EngineError::InvalidAddress)?) as f64,
        ),
        ValueType::U32 => Ok(
            u32::from_le_bytes(bytes.try_into().map_err(|_| EngineError::InvalidAddress)?) as f64,
        ),
        ValueType::U64 => Ok(
            u64::from_le_bytes(bytes.try_into().map_err(|_| EngineError::InvalidAddress)?) as f64,
        ),
        ValueType::F32 => Ok(
            f32::from_le_bytes(bytes.try_into().map_err(|_| EngineError::InvalidAddress)?) as f64,
        ),
        ValueType::F64 => Ok(f64::from_le_bytes(
            bytes.try_into().map_err(|_| EngineError::InvalidAddress)?,
        )),
        ValueType::String | ValueType::ByteArray => Err(EngineError::UnsupportedValueType),
    }
}

fn value_string_from_bytes(bytes: &[u8], value_type: &ValueType) -> Result<String, EngineError> {
    match value_type {
        ValueType::ByteArray => Ok(bytes
            .iter()
            .map(|item| format!("{item:02X}"))
            .collect::<Vec<_>>()
            .join(" ")),
        ValueType::F32 | ValueType::F64 => {
            Ok(format!("{:.6}", numeric_from_bytes(bytes, value_type)?))
        }
        ValueType::String => Err(EngineError::UnsupportedValueType),
        _ => Ok(format!("{}", numeric_from_bytes(bytes, value_type)? as i128)),
    }
}

fn is_equal(left: f64, right: f64, value_type: &ValueType) -> bool {
    match value_type {
        ValueType::F32 | ValueType::F64 => (left - right).abs() < 0.0001,
        _ => (left - right).abs() < f64::EPSILON,
    }
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    fn bootstrap_engine() -> Engine {
        let mut engine = Engine::default();
        let _ = engine.attach(std::process::id());
        engine
    }

    fn address_window(address: u64, width: u64) -> (u64, u64) {
        let start = address.saturating_sub(width);
        let end = address.saturating_add(width);
        (start, end)
    }

    #[test]
    fn first_scan_exact_finds_fixture_value() {
        let fixture = Box::new(7_991_337_i64);
        let address = (&*fixture as *const i64) as u64;
        let (start, end) = address_window(address, 0x1000);

        let mut engine = bootstrap_engine();
        let scan = engine
            .first_scan(&ScanRequest {
                value_type: ValueType::I64,
                mode: ScanMode::Exact,
                value: Some("7991337".to_string()),
                secondary_value: None,
                invert_match: None,
                input_is_hex: None,
                fast_scan: None,
                alignment: None,
                scan_writable: None,
                scan_executable: None,
                scan_copy_on_write: None,
                aob_offsets: None,
                page: Some(0),
                page_size: Some(200),
                start_address: Some(start),
                end_address: Some(end),
            })
            .expect("exact scan should succeed");

        assert!(scan.rows.iter().any(|row| row.address == address));
    }

    #[test]
    fn first_scan_rejects_invalid_scan_range() {
        let mut engine = bootstrap_engine();
        let error = engine
            .first_scan(&ScanRequest {
                value_type: ValueType::I32,
                mode: ScanMode::UnknownInitial,
                value: None,
                secondary_value: None,
                invert_match: None,
                input_is_hex: None,
                fast_scan: None,
                alignment: None,
                scan_writable: None,
                scan_executable: None,
                scan_copy_on_write: None,
                aob_offsets: None,
                page: Some(0),
                page_size: Some(10),
                start_address: Some(0x2000),
                end_address: Some(0x1000),
            })
            .expect_err("scan should reject invalid range");

        assert!(matches!(error, EngineError::InvalidScanRange));
    }

    #[test]
    fn first_scan_respects_custom_scan_range() {
        let fixture = Box::new(0x0123_4567_89AB_CDEF_i64);
        let address = (&*fixture as *const i64) as u64;
        let include_start = address.saturating_sub(0x100);
        let include_end = address.saturating_add(0x100);
        let exclude_start = include_end.saturating_add(0x400);
        let exclude_end = exclude_start.saturating_add(0x800);

        let mut engine = bootstrap_engine();
        let out_of_range = engine
            .first_scan(&ScanRequest {
                value_type: ValueType::I64,
                mode: ScanMode::Exact,
                value: Some("81985529216486895".to_string()),
                secondary_value: None,
                invert_match: None,
                input_is_hex: None,
                fast_scan: None,
                alignment: None,
                scan_writable: None,
                scan_executable: None,
                scan_copy_on_write: None,
                aob_offsets: None,
                page: Some(0),
                page_size: Some(100),
                start_address: Some(exclude_start),
                end_address: Some(exclude_end),
            })
            .expect("scan out of range should succeed");
        assert_eq!(out_of_range.total, 0);

        let in_range = engine
            .first_scan(&ScanRequest {
                value_type: ValueType::I64,
                mode: ScanMode::Exact,
                value: Some("81985529216486895".to_string()),
                secondary_value: None,
                invert_match: None,
                input_is_hex: None,
                fast_scan: None,
                alignment: None,
                scan_writable: None,
                scan_executable: None,
                scan_copy_on_write: None,
                aob_offsets: None,
                page: Some(0),
                page_size: Some(100),
                start_address: Some(include_start),
                end_address: Some(include_end),
            })
            .expect("scan in range should succeed");

        assert!(in_range.rows.iter().any(|row| row.address == address));
    }

    #[test]
    fn first_scan_can_be_canceled() {
        let fixture = Box::new(123_i64);
        let address = (&*fixture as *const i64) as u64;
        let (start, end) = address_window(address, 0x1000);

        let mut engine = bootstrap_engine();
        engine.request_scan_cancel();
        let error = engine
            .first_scan(&ScanRequest {
                value_type: ValueType::I64,
                mode: ScanMode::UnknownInitial,
                value: None,
                secondary_value: None,
                invert_match: None,
                input_is_hex: None,
                fast_scan: None,
                alignment: None,
                scan_writable: None,
                scan_executable: None,
                scan_copy_on_write: None,
                aob_offsets: None,
                page: Some(0),
                page_size: Some(100),
                start_address: Some(start),
                end_address: Some(end),
            })
            .expect_err("scan should stop when cancellation is requested");

        assert!(matches!(error, EngineError::ScanCancelled));
    }

    #[test]
    fn first_scan_between_finds_value_in_range() {
        let fixture = Box::new(450_i64);
        let address = (&*fixture as *const i64) as u64;
        let (start, end) = address_window(address, 0x1000);

        let mut engine = bootstrap_engine();
        let scan = engine
            .first_scan(&ScanRequest {
                value_type: ValueType::I64,
                mode: ScanMode::Between,
                value: Some("400".to_string()),
                secondary_value: Some("500".to_string()),
                invert_match: Some(false),
                input_is_hex: Some(false),
                fast_scan: Some(true),
                alignment: Some(8),
                scan_writable: Some(false),
                scan_executable: Some(false),
                scan_copy_on_write: Some(false),
                aob_offsets: None,
                page: Some(0),
                page_size: Some(100),
                start_address: Some(start),
                end_address: Some(end),
            })
            .expect("between scan should succeed");

        assert!(scan.rows.iter().any(|row| row.address == address));
    }

    #[test]
    fn first_scan_hex_exact_matches_fixture() {
        let fixture = Box::new(0x7B_i32);
        let address = (&*fixture as *const i32) as u64;
        let (start, end) = address_window(address, 0x1000);

        let mut engine = bootstrap_engine();
        let scan = engine
            .first_scan(&ScanRequest {
                value_type: ValueType::I32,
                mode: ScanMode::Exact,
                value: Some("7B".to_string()),
                secondary_value: None,
                invert_match: Some(false),
                input_is_hex: Some(true),
                fast_scan: Some(true),
                alignment: Some(4),
                scan_writable: Some(false),
                scan_executable: Some(false),
                scan_copy_on_write: Some(false),
                aob_offsets: None,
                page: Some(0),
                page_size: Some(100),
                start_address: Some(start),
                end_address: Some(end),
            })
            .expect("hex exact scan should succeed");

        assert!(scan.rows.iter().any(|row| row.address == address));
    }

    #[test]
    fn byte_array_scan_and_changed_next_scan_work() {
        let mut fixture = Box::new([0xAA_u8, 0xBB_u8, 0xCC_u8, 0xDD_u8]);
        let address = fixture.as_mut_ptr() as u64;
        let (start, end) = address_window(address, 0x1000);

        let mut engine = bootstrap_engine();
        let first = engine
            .first_scan(&ScanRequest {
                value_type: ValueType::ByteArray,
                mode: ScanMode::Exact,
                value: Some("AA BB ?? DD".to_string()),
                secondary_value: None,
                invert_match: Some(false),
                input_is_hex: Some(false),
                fast_scan: Some(true),
                alignment: Some(1),
                scan_writable: Some(false),
                scan_executable: Some(false),
                scan_copy_on_write: Some(false),
                aob_offsets: None,
                page: Some(0),
                page_size: Some(100),
                start_address: Some(start),
                end_address: Some(end),
            })
            .expect("byte array first scan should succeed");
        assert!(first.rows.iter().any(|row| row.address == address));

        fixture[2] = 0x11;
        let changed = engine
            .next_scan(&ScanRequest {
                value_type: ValueType::ByteArray,
                mode: ScanMode::Changed,
                value: None,
                secondary_value: None,
                invert_match: Some(false),
                input_is_hex: Some(false),
                fast_scan: Some(true),
                alignment: Some(1),
                scan_writable: Some(false),
                scan_executable: Some(false),
                scan_copy_on_write: Some(false),
                aob_offsets: None,
                page: Some(0),
                page_size: Some(100),
                start_address: None,
                end_address: None,
            })
            .expect("byte array changed next scan should succeed");

        assert!(changed.rows.iter().any(|row| row.address == address));
    }

    #[test]
    fn write_memory_accepts_byte_array_input() {
        let mut fixture = Box::new([0x10_u8, 0x20_u8, 0x30_u8]);
        let address = fixture.as_mut_ptr() as u64;

        let mut engine = bootstrap_engine();
        let result = engine.write_memory(&WriteMemoryRequest {
            address,
            value_type: ValueType::ByteArray,
            value: "AA BB CC".to_string(),
        });

        assert_eq!(result.status, WriteStatus::Ok);
        assert_eq!(fixture[0], 0xAA);
        assert_eq!(fixture[1], 0xBB);
        assert_eq!(fixture[2], 0xCC);
    }

    #[test]
    fn parse_offsets_supports_decimal_and_hex() {
        let offsets = parse_offsets("4, -8, 0x10, -0x20").expect("offset parser should accept mix");
        assert_eq!(offsets, vec![4, -8, 16, -32]);
    }

    #[test]
    fn parse_watch_module_expression_accepts_module_without_offset() {
        let parsed =
            parse_watch_module_expression("Game.exe").expect("module-only expression should parse");
        assert_eq!(parsed.0, "Game.exe");
        assert_eq!(parsed.1, 0);
    }

    #[test]
    fn parse_watch_pointer_expression_supports_nested_offsets() {
        let parsed = parse_watch_pointer_expression("[[Game.exe+1234]+0x20]+8")
            .expect("nested pointer expression should parse");
        assert_eq!(parsed.base_expression, "Game.exe+1234");
        assert_eq!(parsed.pointer_offsets, vec![8, 32]);
    }

    #[test]
    fn write_watch_value_resolves_nested_pointer_expression_chain() {
        let mut target = Box::new(555_i32);
        let target_address = (&mut *target as *mut i32) as u64;
        let mut level1 = Box::new(target_address as usize);
        let level1_address = (&mut *level1 as *mut usize) as u64;
        let mut base = Box::new(level1_address as usize);
        let base_address = (&mut *base as *mut usize) as u64;

        let mut engine = bootstrap_engine();
        engine
            .add_watch(WatchEntry {
                address: base_address,
                address_expression: Some(format!("[[0x{base_address:X}]+0]+0")),
                pointer_offsets: None,
                value_type: ValueType::I32,
                value: "555".to_string(),
                alias: Some("nested".to_string()),
                group_path: None,
                frozen: false,
            })
            .expect("watch should be added");

        let write = engine.write_watch_value(&WriteWatchRequest {
            address: base_address,
            value_type: ValueType::I32,
            value: "999".to_string(),
        });
        assert_eq!(write.status, WriteStatus::Ok);
        assert_eq!(*target, 999);
    }

    #[test]
    fn pointer_scan_finds_chain_and_revalidate_marks_invalid() {
        let mut leaf = Box::new(123_u64);
        let leaf_address = (&mut *leaf as *mut u64) as u64;
        let mut level1 = Box::new(leaf_address);
        let level1_address = (&mut *level1 as *mut u64) as u64;
        let mut level2 = Box::new(level1_address);
        let level2_address = (&mut *level2 as *mut u64) as u64;

        let min_addr = leaf_address.min(level1_address).min(level2_address);
        let max_addr = leaf_address.max(level1_address).max(level2_address);
        let start = min_addr.saturating_sub(0x2000);
        let end = max_addr.saturating_add(0x2000);

        let mut engine = bootstrap_engine();
        let pointers = engine
            .pointer_scan(&PointerScanRequest {
                target_address: leaf_address,
                max_depth: Some(2),
                max_offset: Some(0),
                max_results: Some(200),
                start_address: Some(start),
                end_address: Some(end),
            })
            .expect("pointer scan should succeed");

        assert!(pointers.rows.iter().any(|item| {
            item.base_address == level1_address && item.depth == 1 && item.offsets == vec![0]
        }));
        assert!(pointers.rows.iter().any(|item| {
            item.base_address == level2_address && item.depth == 2 && item.offsets == vec![0, 0]
        }));

        *level1 = 0;
        let refreshed = engine
            .revalidate_pointer_scan()
            .expect("pointer revalidate should succeed");
        assert!(refreshed.rows.iter().any(|item| !item.valid));
    }

    #[test]
    fn pointer_revalidate_requires_scan() {
        let mut engine = bootstrap_engine();
        let error = engine
            .revalidate_pointer_scan()
            .expect_err("revalidate without pointer scan should fail");
        assert!(matches!(error, EngineError::NoPointerScan));
    }

    #[test]
    fn undo_scan_restores_previous_results() {
        let mut fixture = Box::new([10_i64, 20_i64]);
        let base = fixture.as_mut_ptr() as u64;
        let end = base + (size_of::<i64>() * 2) as u64;

        let mut engine = bootstrap_engine();
        let first = engine
            .first_scan(&ScanRequest {
                value_type: ValueType::I64,
                mode: ScanMode::UnknownInitial,
                value: None,
                secondary_value: None,
                invert_match: Some(false),
                input_is_hex: Some(false),
                fast_scan: Some(true),
                alignment: Some(8),
                scan_writable: Some(false),
                scan_executable: Some(false),
                scan_copy_on_write: Some(false),
                aob_offsets: None,
                page: Some(0),
                page_size: Some(100),
                start_address: Some(base),
                end_address: Some(end),
            })
            .expect("first scan should succeed");
        assert_eq!(first.total, 2);

        fixture[1] = 99;
        let changed = engine
            .next_scan(&ScanRequest {
                value_type: ValueType::I64,
                mode: ScanMode::Changed,
                value: None,
                secondary_value: None,
                invert_match: Some(false),
                input_is_hex: Some(false),
                fast_scan: Some(true),
                alignment: Some(8),
                scan_writable: Some(false),
                scan_executable: Some(false),
                scan_copy_on_write: Some(false),
                aob_offsets: None,
                page: Some(0),
                page_size: Some(100),
                start_address: None,
                end_address: None,
            })
            .expect("changed scan should succeed");
        assert_eq!(changed.total, 1);

        let restored = engine.undo_scan().expect("undo scan should succeed");
        assert_eq!(restored.total, 2);
    }

    #[test]
    fn next_scan_changed_filters_results() {
        let mut fixture = Box::new([111_i64, 222_i64]);
        let base = fixture.as_mut_ptr() as u64;
        let end = base + (size_of::<i64>() * 2) as u64;

        let mut engine = bootstrap_engine();
        let first = engine
            .first_scan(&ScanRequest {
                value_type: ValueType::I64,
                mode: ScanMode::UnknownInitial,
                value: None,
                secondary_value: None,
                invert_match: None,
                input_is_hex: None,
                fast_scan: None,
                alignment: None,
                scan_writable: None,
                scan_executable: None,
                scan_copy_on_write: None,
                aob_offsets: None,
                page: Some(0),
                page_size: Some(100),
                start_address: Some(base),
                end_address: Some(end),
            })
            .expect("first scan should succeed");

        assert_eq!(first.total, 2);
        fixture[1] = 999;

        let changed = engine
            .next_scan(&ScanRequest {
                value_type: ValueType::I64,
                mode: ScanMode::Changed,
                value: None,
                secondary_value: None,
                invert_match: None,
                input_is_hex: None,
                fast_scan: None,
                alignment: None,
                scan_writable: None,
                scan_executable: None,
                scan_copy_on_write: None,
                aob_offsets: None,
                page: Some(0),
                page_size: Some(100),
                start_address: None,
                end_address: None,
            })
            .expect("changed scan should succeed");

        assert_eq!(changed.total, 1);
        assert_eq!(changed.rows[0].address, base + size_of::<i64>() as u64);
    }

    #[test]
    fn freeze_keeps_value_after_tick() {
        let fixture = Box::new(41_i32);
        let address = (&*fixture as *const i32) as u64;

        let mut engine = bootstrap_engine();
        engine
            .add_watch(WatchEntry {
                address,
                address_expression: None,
                pointer_offsets: None,
                value_type: ValueType::I32,
                value: "777".to_string(),
                alias: Some("locked".to_string()),
                group_path: None,
                frozen: true,
            })
            .expect("watch should be added");

        engine.tick_process().expect("tick should succeed");
        let current = unsafe { *(address as *const i32) };
        assert_eq!(current, 777);
    }

    #[test]
    fn write_memory_returns_structured_error_for_invalid_value() {
        let fixture = Box::new(41_i32);
        let address = (&*fixture as *const i32) as u64;

        let mut engine = bootstrap_engine();
        let outcome = engine.write_memory(&WriteMemoryRequest {
            address,
            value_type: ValueType::I32,
            value: "invalid-number".to_string(),
        });

        assert_eq!(outcome.status, WriteStatus::Error);
        assert_eq!(outcome.error_kind.as_deref(), Some("INVALID_VALUE"));
        assert_eq!(outcome.message, "Invalid value format");
        assert!(!outcome.message.contains("invalid-number"));
    }

    #[test]
    fn engine_recovers_after_failed_write() {
        let fixture = Box::new(41_i32);
        let address = (&*fixture as *const i32) as u64;

        let mut engine = bootstrap_engine();
        let first = engine.write_memory(&WriteMemoryRequest {
            address,
            value_type: ValueType::I32,
            value: "not-a-number".to_string(),
        });
        assert_eq!(first.status, WriteStatus::Error);

        let second = engine.write_memory(&WriteMemoryRequest {
            address,
            value_type: ValueType::I32,
            value: "73".to_string(),
        });
        assert_eq!(second.status, WriteStatus::Ok);
        let current = unsafe { *(address as *const i32) };
        assert_eq!(current, 73);
    }

    #[test]
    fn scan_recovers_after_cancel() {
        let fixture = Box::new(809_i64);
        let address = (&*fixture as *const i64) as u64;
        let (start, end) = address_window(address, 0x1000);

        let mut engine = bootstrap_engine();
        engine.request_scan_cancel();
        let canceled = engine
            .first_scan(&ScanRequest {
                value_type: ValueType::I64,
                mode: ScanMode::UnknownInitial,
                value: None,
                secondary_value: None,
                invert_match: Some(false),
                input_is_hex: Some(false),
                fast_scan: Some(true),
                alignment: Some(8),
                scan_writable: Some(false),
                scan_executable: Some(false),
                scan_copy_on_write: Some(false),
                aob_offsets: None,
                page: Some(0),
                page_size: Some(100),
                start_address: Some(start),
                end_address: Some(end),
            })
            .expect_err("scan should be canceled");
        assert!(matches!(canceled, EngineError::ScanCancelled));

        engine.clear_scan_cancel();
        let recovered = engine
            .first_scan(&ScanRequest {
                value_type: ValueType::I64,
                mode: ScanMode::Exact,
                value: Some("809".to_string()),
                secondary_value: None,
                invert_match: Some(false),
                input_is_hex: Some(false),
                fast_scan: Some(true),
                alignment: Some(8),
                scan_writable: Some(false),
                scan_executable: Some(false),
                scan_copy_on_write: Some(false),
                aob_offsets: None,
                page: Some(0),
                page_size: Some(100),
                start_address: Some(start),
                end_address: Some(end),
            })
            .expect("scan should recover after cancellation");
        assert!(recovered.rows.iter().any(|row| row.address == address));
    }

    #[test]
    fn update_watch_edits_alias_and_type() {
        let fixture = Box::new(41_i32);
        let address = (&*fixture as *const i32) as u64;

        let mut engine = bootstrap_engine();
        engine
            .add_watch(WatchEntry {
                address,
                address_expression: None,
                pointer_offsets: None,
                value_type: ValueType::I32,
                value: "41".to_string(),
                alias: Some("before".to_string()),
                group_path: None,
                frozen: false,
            })
            .expect("watch should be added");

        let updated = engine
            .update_watch(&UpdateWatchRequest {
                address,
                value_type: ValueType::I16,
                value: "55".to_string(),
                alias: Some("after".to_string()),
            })
            .expect("watch should be updated");

        assert_eq!(updated.alias.as_deref(), Some("after"));
        assert_eq!(updated.value_type, ValueType::I16);
        assert_eq!(updated.value, "55");
    }

    #[test]
    fn save_and_load_watch_table_roundtrip() {
        let fixture = Box::new(12_i32);
        let address = (&*fixture as *const i32) as u64;

        let mut engine = bootstrap_engine();
        engine
            .add_watch(WatchEntry {
                address,
                address_expression: None,
                pointer_offsets: None,
                value_type: ValueType::I32,
                value: "12".to_string(),
                alias: Some("slot-a".to_string()),
                group_path: Some(vec!["Player".to_string(), "Stats".to_string()]),
                frozen: false,
            })
            .expect("watch should be added");

        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("watch.memtable.json");
        engine.save_watch_table(&path).expect("save should succeed");

        engine.remove_watch(address).expect("remove should succeed");
        let restored = engine.load_watch_table(&path).expect("load should succeed");
        assert_eq!(restored.len(), 1);
        assert_eq!(restored[0].alias.as_deref(), Some("slot-a"));
        assert_eq!(
            restored[0].group_path.as_deref(),
            Some(&["Player".to_string(), "Stats".to_string()][..])
        );
    }

    #[test]
    fn save_watch_table_overwrite_creates_backup_file() {
        let fixture = Box::new(41_i32);
        let address = (&*fixture as *const i32) as u64;

        let mut engine = bootstrap_engine();
        engine
            .add_watch(WatchEntry {
                address,
                address_expression: None,
                pointer_offsets: None,
                value_type: ValueType::I32,
                value: "41".to_string(),
                alias: Some("slot-backup".to_string()),
                group_path: None,
                frozen: false,
            })
            .expect("watch should be added");

        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("watch-overwrite.memtable.json");
        engine.save_watch_table(&path).expect("first save should succeed");
        let first_content = fs::read_to_string(&path).expect("first content should be readable");

        engine
            .update_watch(&UpdateWatchRequest {
                address,
                value_type: ValueType::I32,
                value: "99".to_string(),
                alias: Some("slot-backup".to_string()),
            })
            .expect("watch update should succeed");
        engine
            .save_watch_table(&path)
            .expect("second save should succeed");

        let backup_path = backup_path_for(&path).expect("backup path should resolve");
        assert!(backup_path.exists(), "backup file should exist");
        let backup_content = fs::read_to_string(&backup_path).expect("backup should be readable");
        assert_eq!(backup_content, first_content);
    }

    #[test]
    fn load_watch_table_rejects_checksum_mismatch() {
        let fixture = Box::new(27_i32);
        let address = (&*fixture as *const i32) as u64;

        let mut engine = bootstrap_engine();
        engine
            .add_watch(WatchEntry {
                address,
                address_expression: None,
                pointer_offsets: None,
                value_type: ValueType::I32,
                value: "27".to_string(),
                alias: Some("checksum".to_string()),
                group_path: None,
                frozen: false,
            })
            .expect("watch should be added");

        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("watch-checksum.memtable.json");
        engine.save_watch_table(&path).expect("save should succeed");

        let content = fs::read_to_string(&path).expect("should read saved table");
        let mut value: serde_json::Value =
            serde_json::from_str(&content).expect("saved table should be valid json");
        value["entries"][address.to_string()]["value"] = serde_json::Value::String("999".to_string());
        fs::write(
            &path,
            serde_json::to_string_pretty(&value).expect("serialize tampered table"),
        )
        .expect("write tampered table");

        let error = engine
            .load_watch_table(&path)
            .expect_err("tampered table should fail checksum");
        assert!(matches!(error, EngineError::WatchTableChecksumMismatch));
        assert_eq!(error.to_string(), "Watch table checksum mismatch");
    }

    #[test]
    fn load_watch_table_supports_legacy_format() {
        let fixture = Box::new(88_i32);
        let address = (&*fixture as *const i32) as u64;

        let mut engine = bootstrap_engine();
        let mut legacy = BTreeMap::<u64, WatchEntry>::new();
        legacy.insert(
            address,
            WatchEntry {
                address,
                address_expression: None,
                pointer_offsets: None,
                value_type: ValueType::I32,
                value: "88".to_string(),
                alias: Some("legacy".to_string()),
                group_path: None,
                frozen: false,
            },
        );

        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("legacy.memtable.json");
        fs::write(
            &path,
            serde_json::to_string_pretty(&legacy).expect("serialize legacy table"),
        )
        .expect("write legacy table");

        let restored = engine
            .load_watch_table(&path)
            .expect("legacy format should still be supported");
        assert_eq!(restored.len(), 1);
        assert_eq!(restored[0].alias.as_deref(), Some("legacy"));
    }

    #[test]
    fn load_watch_table_recovers_after_checksum_error() {
        let fixture = Box::new(39_i32);
        let address = (&*fixture as *const i32) as u64;

        let mut engine = bootstrap_engine();
        engine
            .add_watch(WatchEntry {
                address,
                address_expression: None,
                pointer_offsets: None,
                value_type: ValueType::I32,
                value: "39".to_string(),
                alias: Some("valid".to_string()),
                group_path: None,
                frozen: false,
            })
            .expect("watch should be added");

        let dir = tempdir().expect("tempdir");
        let valid = dir.path().join("valid.memtable.json");
        engine.save_watch_table(&valid).expect("save valid table");

        let broken = dir.path().join("broken.memtable.json");
        let mut broken_payload: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(&valid).expect("read saved valid table"),
        )
        .expect("parse saved valid table");
        broken_payload["checksum"] = serde_json::Value::String("deadbeef".to_string());
        fs::write(
            &broken,
            serde_json::to_string_pretty(&broken_payload).expect("serialize broken payload"),
        )
        .expect("write broken table");

        let broken_result = engine.load_watch_table(&broken);
        assert!(matches!(
            broken_result,
            Err(EngineError::WatchTableChecksumMismatch)
        ));

        let restored = engine
            .load_watch_table(&valid)
            .expect("loading valid table should still work after a failed load");
        assert_eq!(restored.len(), 1);
        assert_eq!(restored[0].alias.as_deref(), Some("valid"));
    }

    #[test]
    fn load_cheat_engine_table_imports_supported_entries() {
        let fixture = Box::new(777_i32);
        let address = (&*fixture as *const i32) as u64;

        let xml = format!(
            r#"
<CheatTable>
  <CheatEntries>
    <CheatEntry>
      <Description>"Money"</Description>
      <VariableType>4 Bytes</VariableType>
      <Address>{address:X}</Address>
      <LastState Value="777" />
    </CheatEntry>
    <CheatEntry>
      <Description>"Unsupported Script"</Description>
      <VariableType>Auto Assembler</VariableType>
      <AssemblerScript>[ENABLE]</AssemblerScript>
    </CheatEntry>
  </CheatEntries>
</CheatTable>
"#
        );

        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("sample.ct");
        fs::write(&path, xml).expect("write ct fixture");

        let mut engine = bootstrap_engine();
        let summary = engine
            .load_cheat_engine_table(&path)
            .expect("ct import should succeed");

        assert_eq!(summary.imported, 1);
        assert_eq!(summary.skipped, 1);
        assert!(!summary.warnings.is_empty());

        let watches = engine.list_watch().expect("watches should list");
        assert_eq!(watches.len(), 1);
        assert_eq!(watches[0].alias.as_deref(), Some("Money"));
    }

    #[test]
    fn load_cheat_engine_table_merges_duplicate_addresses() {
        let fixture = Box::new(100_i32);
        let address = (&*fixture as *const i32) as u64;

        let xml = format!(
            r#"
<CheatTable>
  <CheatEntries>
    <CheatEntry>
      <Description>"FirstAlias"</Description>
      <VariableType>4 Bytes</VariableType>
      <Address>{address:X}</Address>
    </CheatEntry>
    <CheatEntry>
      <Description>"FinalAlias"</Description>
      <VariableType>4 Bytes</VariableType>
      <Address>{address:X}</Address>
    </CheatEntry>
  </CheatEntries>
</CheatTable>
"#
        );

        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("duplicates.ct");
        fs::write(&path, xml).expect("write ct fixture");

        let mut engine = bootstrap_engine();
        let summary = engine
            .load_cheat_engine_table(&path)
            .expect("ct import should succeed");

        assert_eq!(summary.imported, 1);
        assert!(summary.warnings.iter().any(|line| line.contains("duplicated")));

        let watches = engine.list_watch().expect("watches should list");
        assert_eq!(watches.len(), 1);
        assert_eq!(watches[0].alias.as_deref(), Some("FinalAlias"));
    }

    #[test]
    fn load_cheat_engine_table_keeps_unresolved_module_entries() {
        let xml = r#"
<CheatTable>
  <CheatEntries>
    <CheatEntry>
      <Description>"ModuleA"</Description>
      <VariableType>4 Bytes</VariableType>
      <Address>DefinitelyMissingModuleA.exe+10</Address>
      <LastState Value="77" />
    </CheatEntry>
    <CheatEntry>
      <Description>"ModuleB"</Description>
      <VariableType>4 Bytes</VariableType>
      <Address>DefinitelyMissingModuleB.exe+20</Address>
      <LastState Value="88" />
    </CheatEntry>
  </CheatEntries>
</CheatTable>
"#;

        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("unresolved-modules.ct");
        fs::write(&path, xml).expect("write ct fixture");

        let mut engine = bootstrap_engine();
        let summary = engine
            .load_cheat_engine_table(&path)
            .expect("ct import should succeed");

        assert_eq!(summary.imported, 2);
        assert!(summary.warnings.iter().any(|line| line.contains("unresolved module")));

        let watches = engine.list_watch().expect("watches should list");
        assert_eq!(watches.len(), 2);
        assert_ne!(watches[0].address, watches[1].address);
        assert_eq!(watches[0].alias.as_deref(), Some("ModuleB"));
        assert_eq!(watches[1].alias.as_deref(), Some("ModuleA"));
    }

    #[test]
    fn save_cheat_engine_table_writes_xml_with_module_expression() {
        let fixture = Box::new(90_i32);
        let address = (&*fixture as *const i32) as u64;

        let mut engine = bootstrap_engine();
        engine
            .add_watch(WatchEntry {
                address,
                address_expression: Some("Game.exe+1234".to_string()),
                pointer_offsets: Some(vec![16, -8]),
                value_type: ValueType::I32,
                value: "90".to_string(),
                alias: Some("Money".to_string()),
                group_path: None,
                frozen: false,
            })
            .expect("watch should be added");

        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("table.ct");
        engine
            .save_cheat_engine_table(&path)
            .expect("ct save should succeed");

        let xml = fs::read_to_string(&path).expect("ct file should be readable");
        assert!(xml.contains("<CheatTable>"));
        assert!(xml.contains("<Address>Game.exe+1234</Address>"));
        assert!(xml.contains("<Offset>10</Offset>"));
        assert!(xml.contains("<Offset>-8</Offset>"));
    }

    #[test]
    fn save_cheat_engine_table_overwrite_creates_backup_file() {
        let fixture = Box::new(111_i32);
        let address = (&*fixture as *const i32) as u64;

        let mut engine = bootstrap_engine();
        engine
            .add_watch(WatchEntry {
                address,
                address_expression: None,
                pointer_offsets: None,
                value_type: ValueType::I32,
                value: "111".to_string(),
                alias: Some("Money".to_string()),
                group_path: None,
                frozen: false,
            })
            .expect("watch should be added");

        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("watch-overwrite.ct");
        engine
            .save_cheat_engine_table(&path)
            .expect("first ct save should succeed");
        let first_xml = fs::read_to_string(&path).expect("first xml should be readable");

        engine
            .update_watch(&UpdateWatchRequest {
                address,
                value_type: ValueType::I32,
                value: "222".to_string(),
                alias: Some("Money".to_string()),
            })
            .expect("watch update should succeed");
        engine
            .save_cheat_engine_table(&path)
            .expect("second ct save should succeed");

        let backup_path = backup_path_for(&path).expect("backup path should resolve");
        assert!(backup_path.exists(), "backup ct file should exist");
        let backup_xml = fs::read_to_string(&backup_path).expect("backup xml should be readable");
        assert_eq!(backup_xml, first_xml);
    }

    #[test]
    fn pointer_watch_write_updates_resolved_target() {
        let mut target = 111_i32;
        let target_address = (&mut target as *mut i32) as u64;

        let mut level1: usize = target_address as usize;
        let level1_address = (&mut level1 as *mut usize) as u64;

        let mut base: usize = level1_address as usize;
        let base_address = (&mut base as *mut usize) as u64;

        let mut engine = bootstrap_engine();
        engine
            .add_watch(WatchEntry {
                address: base_address,
                address_expression: Some(format!("0x{base_address:X}")),
                pointer_offsets: Some(vec![0, 0]),
                value_type: ValueType::I32,
                value: "111".to_string(),
                alias: Some("ptr".to_string()),
                group_path: None,
                frozen: false,
            })
            .expect("pointer watch should be added");

        let write = engine.write_watch_value(&WriteWatchRequest {
            address: base_address,
            value_type: ValueType::I32,
            value: "999".to_string(),
        });
        assert_eq!(write.status, WriteStatus::Ok);
        assert_eq!(target, 999);

        let listed = engine.list_watch().expect("watch listing should succeed");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].value, "999");
    }

    #[test]
    fn freeze_loop_stability_under_load() {
        let mut fixtures = vec![0_i32; 512];
        let base_address = fixtures.as_mut_ptr() as u64;

        let mut engine = bootstrap_engine();
        for idx in 0..256 {
            let address = base_address + (idx * size_of::<i32>()) as u64;
            engine
                .add_watch(WatchEntry {
                    address,
                    address_expression: None,
                    pointer_offsets: None,
                    value_type: ValueType::I32,
                    value: (10_000 + idx as i32).to_string(),
                    alias: Some(format!("slot-{idx}")),
                    group_path: None,
                    frozen: true,
                })
                .expect("frozen watch should be added");
        }

        let iterations = 120;
        let started_at = std::time::Instant::now();
        for tick in 0..iterations {
            for item in fixtures.iter_mut().take(256) {
                *item = tick;
            }
            engine.tick_process().expect("freeze tick should succeed");
            for (idx, item) in fixtures.iter().enumerate().take(256) {
                assert_eq!(*item, 10_000 + idx as i32);
            }
        }
        let elapsed_ms = started_at.elapsed().as_millis();
        let per_tick_ms = elapsed_ms as f64 / iterations as f64;
        println!(
            "FREEZE_STABILITY ticks={} elapsed_ms={} per_tick_ms={:.3}",
            iterations, elapsed_ms, per_tick_ms
        );
        assert!(
            per_tick_ms < 33.34,
            "freeze loop is slower than 30Hz target: {:.3}ms/tick",
            per_tick_ms
        );
    }

    #[test]
    #[ignore]
    fn benchmark_first_scan_report() {
        let target_bytes = 500_usize * 1024 * 1024;
        let element_count = target_bytes / size_of::<i64>();
        let mut fixture = vec![0_i64; element_count];
        fixture[element_count / 2] = 18_838_586_676_582_i64;
        let start_address = fixture.as_ptr() as u64;
        let end_address = start_address + (fixture.len() * size_of::<i64>()) as u64;

        let mut engine = bootstrap_engine();
        let started_at = std::time::Instant::now();
        let page = engine
            .first_scan(&ScanRequest {
                value_type: ValueType::I64,
                mode: ScanMode::Exact,
                value: Some("18838586676582".to_string()),
                secondary_value: None,
                invert_match: Some(false),
                input_is_hex: Some(false),
                fast_scan: Some(true),
                alignment: Some(8),
                scan_writable: Some(false),
                scan_executable: Some(false),
                scan_copy_on_write: Some(false),
                aob_offsets: None,
                page: Some(0),
                page_size: Some(100),
                start_address: Some(start_address),
                end_address: Some(end_address),
            })
            .expect("benchmark first scan should succeed");
        let elapsed_ms = started_at.elapsed().as_millis();
        println!(
            "BENCH_FIRST_SCAN bytes={} hits={} elapsed_ms={}",
            fixture.len() * size_of::<i64>(),
            page.total,
            elapsed_ms
        );
        assert!(page.total >= 1);
        assert!(
            elapsed_ms < 3_000,
            "first scan benchmark exceeded threshold: {elapsed_ms}ms >= 3000ms"
        );
    }

    #[test]
    #[ignore]
    fn benchmark_next_scan_report() {
        let mut fixture: Vec<i64> = (0..1_200_000).map(i64::from).collect();
        let start_address = fixture.as_ptr() as u64;
        let end_address = start_address + (fixture.len() * size_of::<i64>()) as u64;

        let mut engine = bootstrap_engine();
        let first = engine
            .first_scan(&ScanRequest {
                value_type: ValueType::I64,
                mode: ScanMode::UnknownInitial,
                value: None,
                secondary_value: None,
                invert_match: Some(false),
                input_is_hex: Some(false),
                fast_scan: Some(true),
                alignment: Some(8),
                scan_writable: Some(false),
                scan_executable: Some(false),
                scan_copy_on_write: Some(false),
                aob_offsets: None,
                page: Some(0),
                page_size: Some(100),
                start_address: Some(start_address),
                end_address: Some(end_address),
            })
            .expect("benchmark first stage should succeed");

        for index in (0..fixture.len()).step_by(3) {
            fixture[index] = fixture[index].saturating_add(77);
        }

        let started_at = std::time::Instant::now();
        let next = engine
            .next_scan(&ScanRequest {
                value_type: ValueType::I64,
                mode: ScanMode::Changed,
                value: None,
                secondary_value: None,
                invert_match: Some(false),
                input_is_hex: Some(false),
                fast_scan: Some(true),
                alignment: Some(8),
                scan_writable: Some(false),
                scan_executable: Some(false),
                scan_copy_on_write: Some(false),
                aob_offsets: None,
                page: Some(0),
                page_size: Some(100),
                start_address: None,
                end_address: None,
            })
            .expect("benchmark next scan should succeed");
        let elapsed_ms = started_at.elapsed().as_millis();
        println!(
            "BENCH_NEXT_SCAN initial_hits={} changed_hits={} elapsed_ms={}",
            first.total,
            next.total,
            elapsed_ms
        );
        assert!(next.total > 0);
        assert!(next.total <= first.total);
        assert!(
            elapsed_ms < 1_500,
            "next scan benchmark exceeded threshold: {elapsed_ms}ms >= 1500ms"
        );
    }
}


