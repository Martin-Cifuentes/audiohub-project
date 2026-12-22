mod api_client;
mod commands;
mod config;
mod error;
mod hardware_id;
mod license_verifier;
mod plugin_manager;
mod session_watcher;
mod storage;

use api_client::ApiClient;
use config::AppConfig;
use hardware_id::{compute_machine_id_hash, get_device_name};
use session_watcher::{spawn_session_watcher, AppCore, SessionRuntime};
use std::sync::Arc;
use storage::EncryptedStorage;
use tauri::Manager;
use tokio::sync::RwLock;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .setup(|app| {
            let config = AppConfig::from_compile_env()
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;

            let machine_id_hash = compute_machine_id_hash()
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
            let device_name = get_device_name();

            let app_data_dir = app.path().app_data_dir()?;
            let storage = EncryptedStorage::new(&app_data_dir);
            let api = ApiClient::new(&config)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;

            let core = Arc::new(AppCore {
                config,
                machine_id_hash,
                device_name,
                storage,
                api,
                runtime: Arc::new(RwLock::new(SessionRuntime::new())),
            });

            let _ = core.bootstrap_offline_state();
            spawn_session_watcher(app.handle().clone(), core.clone());
            app.manage(core);

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_initial_state,
            commands::signup,
            commands::login,
            commands::login_force_unlink,
            commands::unlink_and_logout,
            commands::retry_connection,
            commands::get_system_os,
            commands::fetch_plugins,
            commands::get_plugin_download_url,
            commands::scan_local_plugins,
            commands::install_plugin,
            commands::remove_plugin,
            commands::activate_plugin,
            commands::deactivate_plugin,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
