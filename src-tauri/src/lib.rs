mod commands;
mod ct_table;
mod engine;
mod models;

use engine::SharedState;
use tauri::Manager;

pub fn run() {
    tauri::Builder::default()
        .manage(SharedState::default())
        .setup(|app| {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.unminimize();
                let _ = window.show();
                let _ = window.set_focus();
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::list_processes,
            commands::attach_process,
            commands::detach_process,
            commands::session_info,
            commands::first_scan,
            commands::next_scan,
            commands::undo_scan,
            commands::pointer_scan,
            commands::revalidate_pointer_scan,
            commands::cancel_scan,
            commands::get_scan_results,
            commands::write_memory,
            commands::write_watch_value,
            commands::add_watch,
            commands::remove_watch,
            commands::set_watch_frozen,
            commands::update_watch,
            commands::list_watch,
            commands::tick_process,
            commands::pick_save_watch_table_path,
            commands::pick_load_watch_table_path,
            commands::pick_save_cheat_engine_table_path,
            commands::save_watch_table,
            commands::save_cheat_engine_table,
            commands::load_watch_table,
            commands::load_cheat_engine_table
        ])
        .run(tauri::generate_context!())
        .expect("error while running MemEngine");
}
