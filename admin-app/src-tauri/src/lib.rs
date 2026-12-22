mod api_client;
mod commands;
mod config;

use api_client::AdminApiClient;
use commands::AdminState;
use config::AdminConfig;
use std::sync::Arc;
use tokio::sync::RwLock;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .setup(|app| {
            let config = AdminConfig::from_compile_env()
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
            let api = AdminApiClient::new(&config)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;

            let state = Arc::new(AdminState {
                api,
                token: RwLock::new(None),
            });

            tauri::Manager::manage(app, state);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::is_authenticated,
            commands::admin_login,
            commands::admin_logout,
            commands::fetch_users,
            commands::update_user_subscription,
            commands::revoke_user_session,
            commands::fetch_admin_plugins,
            commands::create_plugin,
            commands::update_plugin,
            commands::delete_plugin,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri admin application");
}
