use tauri_plugin_shell::ShellExt;

#[tauri::command]
fn backend_url() -> String {
    "http://127.0.0.1:8742".to_string()
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .setup(|app| {
            // Launch local FastAPI backend sidecar if packaged; ignore in dev mode when started separately.
            if let Ok(cmd) = app.shell().sidecar("pentest-memory-api") {
                let _ = cmd.spawn();
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![backend_url])
        .run(tauri::generate_context!())
        .expect("error while running Pentest Memory desktop application");
}
