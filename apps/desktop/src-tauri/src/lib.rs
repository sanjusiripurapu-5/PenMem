use std::sync::Mutex;
use tauri::Manager;
use tauri_plugin_shell::ShellExt;

struct LocalApiState {
    token: Mutex<String>,
}

#[tauri::command]
fn backend_url() -> String {
    "http://127.0.0.1:8742".to_string()
}

#[tauri::command]
fn get_local_api_token(state: tauri::State<'_, LocalApiState>) -> String {
    state.token.lock().map(|g| g.clone()).unwrap_or_default()
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let launch_token = format!(
        "{}-{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );

    tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .manage(LocalApiState {
            token: Mutex::new(launch_token.clone()),
        })
        .setup(move |app| {
            if let Ok(cmd) = app.shell().sidecar("pentest-memory-api") {
                let _ = cmd.env("PENTEST_MEMORY_API_TOKEN", &launch_token).spawn();
            }
            let _ = app.state::<LocalApiState>();
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![backend_url, get_local_api_token])
        .run(tauri::generate_context!())
        .expect("error while running Pentest Memory desktop application");
}
