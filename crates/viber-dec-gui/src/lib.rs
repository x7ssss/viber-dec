pub mod commands;

use std::path::PathBuf;

use tauri_plugin_dialog::DialogExt;

use crate::commands::{
    DecryptRequest, DecryptResponse, DetectionResult, ExportRequest, ExportResponse,
    SourceInspectResult, compute_default_export_dir, detect_environment_impl,
    execute_decrypt_impl, execute_export_impl, inspect_source_file, open_output_folder_impl,
};

#[tauri::command]
async fn detect_viber_environment(
    config_override: Option<String>,
    machine_id_override: Option<String>,
) -> Result<DetectionResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        detect_environment_impl(config_override, machine_id_override)
    })
    .await
    .map_err(|e| format!("Background task failed: {e}"))
}

#[tauri::command]
async fn inspect_source_path(path: String) -> Result<SourceInspectResult, String> {
    tauri::async_runtime::spawn_blocking(move || inspect_source_file(PathBuf::from(path).as_path()))
        .await
        .map_err(|e| format!("Background task failed: {e}"))
}

#[tauri::command]
async fn run_decrypt(request: DecryptRequest) -> Result<DecryptResponse, String> {
    tauri::async_runtime::spawn_blocking(move || execute_decrypt_impl(request))
        .await
        .map_err(|e| format!("Decryption worker failed: {e}"))?
}

#[tauri::command]
async fn pick_input_file(
    app: tauri::AppHandle,
    default_dir: Option<String>,
) -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let mut builder = app
            .dialog()
            .file()
            .set_title("Select Viber Database")
            .add_filter("SQLite Database", &["db", "sqlite", "sqlite3"]);

        if let Some(dir) = default_dir.filter(|s| !s.trim().is_empty()) {
            let p = PathBuf::from(dir);
            let start = if p.is_dir() {
                Some(p)
            } else {
                p.parent().map(PathBuf::from).filter(|d| d.is_dir())
            };
            if let Some(d) = start {
                builder = builder.set_directory(d);
            }
        }

        let picked = builder.blocking_pick_file();
        Ok(picked.and_then(|fp| fp.into_path().ok()).map(|p| p.to_string_lossy().into_owned()))
    })
    .await
    .map_err(|e| format!("File picker failed: {e}"))?
}

#[tauri::command]
async fn pick_output_file(
    app: tauri::AppHandle,
    default_path: Option<String>,
) -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let mut builder = app
            .dialog()
            .file()
            .set_title("Save Decrypted SQLite Database")
            .add_filter("SQLite Database", &["db", "sqlite", "sqlite3"]);

        if let Some(path_str) = default_path.filter(|s| !s.trim().is_empty()) {
            let p = PathBuf::from(path_str);
            if let Some(parent) = p.parent().filter(|d| d.is_dir()) {
                builder = builder.set_directory(parent);
            }
            if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                builder = builder.set_file_name(name);
            }
        } else {
            builder = builder.set_file_name("viber_decrypted.db");
        }

        let picked = builder.blocking_save_file();
        Ok(picked.and_then(|fp| fp.into_path().ok()).map(|p| p.to_string_lossy().into_owned()))
    })
    .await
    .map_err(|e| format!("Save dialog failed: {e}"))?
}

#[tauri::command]
async fn pick_config_file(
    app: tauri::AppHandle,
    default_path: Option<String>,
) -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let mut builder = app
            .dialog()
            .file()
            .set_title("Select Viber config.db")
            .add_filter("SQLite Database", &["db"]);

        if let Some(path_str) = default_path.filter(|s| !s.trim().is_empty()) {
            let p = PathBuf::from(path_str);
            if let Some(parent) = p.parent().filter(|d| d.is_dir()) {
                builder = builder.set_directory(parent);
            }
        }

        let picked = builder.blocking_pick_file();
        Ok(picked.and_then(|fp| fp.into_path().ok()).map(|p| p.to_string_lossy().into_owned()))
    })
    .await
    .map_err(|e| format!("Config picker failed: {e}"))?
}

#[tauri::command]
fn open_output_folder(path: String) -> Result<(), String> {
    open_output_folder_impl(&path)
}

#[tauri::command]
fn default_export_dir() -> String {
    compute_default_export_dir()
}

#[tauri::command]
async fn run_export(request: ExportRequest) -> Result<ExportResponse, String> {
    tauri::async_runtime::spawn_blocking(move || execute_export_impl(request))
        .await
        .map_err(|e| format!("Export worker failed: {e}"))?
}

#[tauri::command]
async fn pick_export_dir(
    app: tauri::AppHandle,
    default_dir: Option<String>,
) -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let mut builder = app.dialog().file().set_title("Select Export Output Folder");
        if let Some(dir) = default_dir.filter(|s| !s.trim().is_empty()) {
            let p = PathBuf::from(dir);
            let start = if p.is_dir() {
                Some(p)
            } else {
                p.parent().map(PathBuf::from).filter(|d| d.is_dir())
            };
            if let Some(d) = start {
                builder = builder.set_directory(d);
            }
        }
        let picked = builder.blocking_pick_folder();
        Ok(picked
            .and_then(|fp| fp.into_path().ok())
            .map(|p| p.to_string_lossy().into_owned()))
    })
    .await
    .map_err(|e| format!("Folder picker failed: {e}"))?
}

pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
            detect_viber_environment,
            inspect_source_path,
            run_decrypt,
            run_export,
            default_export_dir,
            pick_input_file,
            pick_output_file,
            pick_config_file,
            pick_export_dir,
            open_output_folder,
        ])
        .run(tauri::generate_context!())
        .expect("error while running viber-dec-gui");
}
