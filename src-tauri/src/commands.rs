use std::path::{Component, Path, PathBuf};

use tauri::{AppHandle, Manager, State};

use crate::{
    engine::{Engine, SharedState},
    models::{
        CtImportSummary, PagedScanResults, PointerScanRequest, PointerScanResults, ProcessSummary,
        ScanRequest, SessionInfo, UpdateWatchRequest, WatchEntry, WriteMemoryRequest,
        WriteMemoryResult, WriteWatchRequest,
    },
};

fn to_message<T>(result: Result<T, impl std::fmt::Display>) -> Result<T, String> {
    result.map_err(|err| err.to_string())
}

fn app_data_dir(app: &AppHandle) -> Result<PathBuf, String> {
    let app_dir = app
        .path()
        .app_data_dir()
        .map_err(|err| format!("failed to resolve app data directory: {err}"))?;
    std::fs::create_dir_all(&app_dir)
        .map_err(|err| format!("failed to create app data directory: {err}"))?;
    Ok(app_dir)
}

fn default_table_path(app: &AppHandle) -> Result<PathBuf, String> {
    Ok(app_data_dir(app)?.join("default.memtable.json"))
}

fn default_cheat_table_path(app: &AppHandle) -> Result<PathBuf, String> {
    Ok(app_data_dir(app)?.join("default.ct"))
}

#[derive(Clone, Copy)]
enum TablePathMode {
    SaveJson,
    SaveCt,
    LoadAny,
}

fn validate_table_file_name(path: &Path, mode: TablePathMode) -> Result<(), String> {
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| "invalid table file name".to_string())?;
    let lower = file_name.to_ascii_lowercase();
    let valid = match mode {
        TablePathMode::SaveJson => lower.ends_with(".memtable.json") || lower.ends_with(".json"),
        TablePathMode::SaveCt => lower.ends_with(".ct"),
        TablePathMode::LoadAny => {
            lower.ends_with(".memtable.json") || lower.ends_with(".json") || lower.ends_with(".ct")
        }
    };

    if !valid {
        let requirement = match mode {
            TablePathMode::SaveJson => ".memtable.json or .json",
            TablePathMode::SaveCt => ".ct",
            TablePathMode::LoadAny => ".memtable.json, .json, or .ct",
        };
        return Err(format!("table file must end with {requirement}"));
    }
    Ok(())
}

fn resolve_table_path(
    app: &AppHandle,
    requested_path: Option<String>,
    create_parent: bool,
    mode: TablePathMode,
) -> Result<PathBuf, String> {
    let base_dir = app_data_dir(app)?;
    let Some(raw_path) = requested_path else {
        return match mode {
            TablePathMode::SaveCt => default_cheat_table_path(app),
            TablePathMode::SaveJson | TablePathMode::LoadAny => default_table_path(app),
        };
    };

    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return match mode {
            TablePathMode::SaveCt => default_cheat_table_path(app),
            TablePathMode::SaveJson | TablePathMode::LoadAny => default_table_path(app),
        };
    }

    let mut candidate = PathBuf::from(trimmed);

    if candidate.components().any(|segment| matches!(segment, Component::ParentDir)) {
        return Err("relative parent segments (..) are not allowed in table path".to_string());
    }

    if !candidate.is_absolute() {
        candidate = base_dir.join(candidate);
    }

    if candidate.extension().is_none() {
        match mode {
            TablePathMode::SaveCt => {
                candidate.set_extension("ct");
            }
            TablePathMode::SaveJson | TablePathMode::LoadAny => {
                candidate.set_extension("memtable.json");
            }
        }
    }

    validate_table_file_name(&candidate, mode)?;

    if candidate
        .components()
        .next_back()
        .is_some_and(|segment| matches!(segment, Component::RootDir))
    {
        return Err("table path must include a file name".to_string());
    }

    if create_parent {
        if let Some(parent) = candidate.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|err| format!("failed to create table directory: {err}"))?;
        }
    }

    Ok(candidate)
}

#[tauri::command]
pub fn pick_save_watch_table_path(app: AppHandle) -> Result<Option<String>, String> {
    let default_dir = app_data_dir(&app)?;
    let picked = rfd::FileDialog::new()
        .set_directory(&default_dir)
        .set_file_name("watch-table.memtable.json")
        .add_filter("MemEngine table", &["json"])
        .save_file();

    if let Some(path) = picked {
        validate_table_file_name(&path, TablePathMode::SaveJson)?;
        return Ok(Some(path.display().to_string()));
    }

    Ok(None)
}

#[tauri::command]
pub fn pick_load_watch_table_path(app: AppHandle) -> Result<Option<String>, String> {
    let default_dir = app_data_dir(&app)?;
    let picked = rfd::FileDialog::new()
        .set_directory(&default_dir)
        .add_filter("MemEngine table", &["json"])
        .add_filter("Cheat Engine table", &["ct"])
        .pick_file();

    if let Some(path) = picked {
        validate_table_file_name(&path, TablePathMode::LoadAny)?;
        return Ok(Some(path.display().to_string()));
    }

    Ok(None)
}

#[tauri::command]
pub fn pick_save_cheat_engine_table_path(app: AppHandle) -> Result<Option<String>, String> {
    let default_dir = app_data_dir(&app)?;
    let picked = rfd::FileDialog::new()
        .set_directory(&default_dir)
        .set_file_name("watch-table.ct")
        .add_filter("Cheat Engine table", &["ct"])
        .save_file();

    if let Some(path) = picked {
        validate_table_file_name(&path, TablePathMode::SaveCt)?;
        return Ok(Some(path.display().to_string()));
    }

    Ok(None)
}

#[tauri::command]
pub fn list_processes() -> Result<Vec<ProcessSummary>, String> {
    Ok(Engine::list_processes())
}

#[tauri::command]
pub fn attach_process(state: State<'_, SharedState>, pid: u32) -> Result<SessionInfo, String> {
    let mut engine = state.engine.lock();
    to_message(engine.attach(pid))
}

#[tauri::command]
pub fn detach_process(state: State<'_, SharedState>) -> Result<(), String> {
    let mut engine = state.engine.lock();
    engine.detach();
    Ok(())
}

#[tauri::command]
pub fn session_info(state: State<'_, SharedState>) -> Result<Option<SessionInfo>, String> {
    let engine = state.engine.lock();
    Ok(engine.session_info())
}

#[tauri::command]
pub async fn first_scan(
    state: State<'_, SharedState>,
    request: ScanRequest,
) -> Result<PagedScanResults, String> {
    state.scan_cancel_flag
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let engine = state.engine.clone();
    let result = tauri::async_runtime::spawn_blocking(move || {
        let mut engine = engine.lock();
        engine.clear_scan_cancel();
        engine.first_scan(&request)
    })
    .await
    .map_err(|err| format!("first_scan task failed: {err}"))?;
    to_message(result)
}

#[tauri::command]
pub async fn next_scan(
    state: State<'_, SharedState>,
    request: ScanRequest,
) -> Result<PagedScanResults, String> {
    state.scan_cancel_flag
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let engine = state.engine.clone();
    let result = tauri::async_runtime::spawn_blocking(move || {
        let mut engine = engine.lock();
        engine.clear_scan_cancel();
        engine.next_scan(&request)
    })
    .await
    .map_err(|err| format!("next_scan task failed: {err}"))?;
    to_message(result)
}

#[tauri::command]
pub fn undo_scan(state: State<'_, SharedState>) -> Result<PagedScanResults, String> {
    let mut engine = state.engine.lock();
    to_message(engine.undo_scan())
}

#[tauri::command]
pub async fn pointer_scan(
    state: State<'_, SharedState>,
    request: PointerScanRequest,
) -> Result<PointerScanResults, String> {
    state.scan_cancel_flag
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let engine = state.engine.clone();
    let result = tauri::async_runtime::spawn_blocking(move || {
        let mut engine = engine.lock();
        engine.clear_scan_cancel();
        engine.pointer_scan(&request)
    })
    .await
    .map_err(|err| format!("pointer_scan task failed: {err}"))?;
    to_message(result)
}

#[tauri::command]
pub async fn revalidate_pointer_scan(
    state: State<'_, SharedState>,
) -> Result<PointerScanResults, String> {
    state.scan_cancel_flag
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let engine = state.engine.clone();
    let result = tauri::async_runtime::spawn_blocking(move || {
        let mut engine = engine.lock();
        engine.clear_scan_cancel();
        engine.revalidate_pointer_scan()
    })
    .await
    .map_err(|err| format!("revalidate_pointer_scan task failed: {err}"))?;
    to_message(result)
}

#[tauri::command]
pub fn cancel_scan(state: State<'_, SharedState>) -> Result<(), String> {
    state.scan_cancel_flag
        .store(true, std::sync::atomic::Ordering::SeqCst);
    if let Some(engine) = state.engine.try_lock() {
        engine.request_scan_cancel();
    }
    Ok(())
}

#[tauri::command]
pub fn get_scan_results(
    state: State<'_, SharedState>,
    page: Option<u32>,
    page_size: Option<u32>,
) -> Result<PagedScanResults, String> {
    let engine = state.engine.lock();
    let page = page.unwrap_or(0);
    let page_size = page_size.unwrap_or(250);
    to_message(engine.get_scan_results(page, page_size))
}

#[tauri::command]
pub fn write_memory(
    state: State<'_, SharedState>,
    request: WriteMemoryRequest,
) -> Result<WriteMemoryResult, String> {
    let mut engine = state.engine.lock();
    Ok(engine.write_memory(&request))
}

#[tauri::command]
pub fn write_watch_value(
    state: State<'_, SharedState>,
    request: WriteWatchRequest,
) -> Result<WriteMemoryResult, String> {
    let mut engine = state.engine.lock();
    Ok(engine.write_watch_value(&request))
}

#[tauri::command]
pub fn add_watch(state: State<'_, SharedState>, entry: WatchEntry) -> Result<WatchEntry, String> {
    let mut engine = state.engine.lock();
    to_message(engine.add_watch(entry))
}

#[tauri::command]
pub fn remove_watch(state: State<'_, SharedState>, address: u64) -> Result<(), String> {
    let mut engine = state.engine.lock();
    to_message(engine.remove_watch(address))
}

#[tauri::command]
pub fn set_watch_frozen(
    state: State<'_, SharedState>,
    address: u64,
    frozen: bool,
) -> Result<(), String> {
    let mut engine = state.engine.lock();
    to_message(engine.set_watch_frozen(address, frozen))
}

#[tauri::command]
pub fn update_watch(
    state: State<'_, SharedState>,
    request: UpdateWatchRequest,
) -> Result<WatchEntry, String> {
    let mut engine = state.engine.lock();
    to_message(engine.update_watch(&request))
}

#[tauri::command]
pub fn list_watch(state: State<'_, SharedState>) -> Result<Vec<WatchEntry>, String> {
    let engine = state.engine.lock();
    to_message(engine.list_watch())
}

#[tauri::command]
pub fn tick_process(state: State<'_, SharedState>) -> Result<(), String> {
    let mut engine = state.engine.lock();
    to_message(engine.tick_process())
}

#[tauri::command]
pub fn save_watch_table(
    state: State<'_, SharedState>,
    app: AppHandle,
    path: Option<String>,
) -> Result<String, String> {
    let path = resolve_table_path(&app, path, true, TablePathMode::SaveJson)?;
    let engine = state.engine.lock();
    to_message(engine.save_watch_table(&path))?;
    Ok(path.display().to_string())
}

#[tauri::command]
pub fn load_watch_table(
    state: State<'_, SharedState>,
    app: AppHandle,
    path: Option<String>,
) -> Result<Vec<WatchEntry>, String> {
    let path = resolve_table_path(&app, path, false, TablePathMode::LoadAny)?;
    if !path.exists() {
        return Ok(Vec::new());
    }
    let mut engine = state.engine.lock();
    to_message(engine.load_watch_table(&path))
}

#[tauri::command]
pub fn save_cheat_engine_table(
    state: State<'_, SharedState>,
    app: AppHandle,
    path: Option<String>,
) -> Result<String, String> {
    let path = resolve_table_path(&app, path, true, TablePathMode::SaveCt)?;
    let engine = state.engine.lock();
    to_message(engine.save_cheat_engine_table(&path))?;
    Ok(path.display().to_string())
}

#[tauri::command]
pub fn load_cheat_engine_table(
    state: State<'_, SharedState>,
    app: AppHandle,
    path: String,
) -> Result<CtImportSummary, String> {
    let resolved = resolve_table_path(&app, Some(path), false, TablePathMode::LoadAny)?;
    let is_ct = resolved
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("ct"));
    if !is_ct {
        return Err("Cheat Engine import requires a .ct file".to_string());
    }
    if !resolved.exists() {
        return Err("Cheat Engine table file was not found".to_string());
    }

    let mut engine = state.engine.lock();
    to_message(engine.load_cheat_engine_table(&resolved))
}
