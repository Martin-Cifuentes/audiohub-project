use crate::api_client::{ApiError, PluginDownloadResponse, PluginsListResponse};
use crate::error::CommandError;
use crate::hardware_id::short_device_id;
use crate::plugin_manager::{self, PluginBundleInfo};
use crate::session_watcher::{AppCore, RuntimeMode, UiSessionState, SESSION_EVENT_NAME};
use std::sync::Arc;
use std::time::Duration;
use tauri::{AppHandle, Emitter, State};

#[tauri::command]
pub async fn get_initial_state(core: State<'_, Arc<AppCore>>) -> Result<UiSessionState, CommandError> {
    let rt = core.runtime.read().await;
    Ok(rt.to_ui_state(&core.machine_id_hash))
}

#[tauri::command]
pub async fn signup(
    email: String,
    password: String,
    core: State<'_, Arc<AppCore>>,
) -> Result<(), CommandError> {
    core.api
        .signup(&email, &password)
        .await
        .map_err(|e| match e {
            ApiError::Network(msg) => CommandError::new("NETWORK_ERROR", msg),
            ApiError::Api { code, message, .. } => CommandError::new(code, message),
        })
}

async fn perform_login(
    email: String,
    password: String,
    force_unlink: bool,
    app_handle: AppHandle,
    core: Arc<AppCore>,
) -> Result<UiSessionState, CommandError> {
    let resp = core
        .api
        .login(
            &email,
            &password,
            &core.machine_id_hash,
            &core.device_name,
            force_unlink,
        )
        .await
        .map_err(|e| match e {
            ApiError::Network(msg) => CommandError::new("NETWORK_ERROR", msg),
            ApiError::Api {
                code,
                message,
                active_device,
                ..
            } => {
                if let Some(dev) = active_device {
                    CommandError::with_active_device(code, message, dev)
                } else {
                    CommandError::new(code, message)
                }
            }
        })?;

    let state = core
        .apply_verified_token(
            resp.token,
            resp.server_time,
            resp.ttl_seconds,
            Some(resp.subscription_expires_at),
        )
        .await
        .map_err(|msg| CommandError::new("VERIFICATION_FAILED", msg))?;

    let _ = app_handle.emit(SESSION_EVENT_NAME, &state);
    Ok(state)
}

#[tauri::command]
pub async fn login(
    email: String,
    password: String,
    app_handle: AppHandle,
    core: State<'_, Arc<AppCore>>,
) -> Result<UiSessionState, CommandError> {
    perform_login(email, password, false, app_handle, core.inner().clone()).await
}

#[tauri::command]
pub async fn login_force_unlink(
    email: String,
    password: String,
    app_handle: AppHandle,
    core: State<'_, Arc<AppCore>>,
) -> Result<UiSessionState, CommandError> {
    perform_login(email, password, true, app_handle, core.inner().clone()).await
}

#[tauri::command]
pub async fn unlink_and_logout(
    app_handle: AppHandle,
    core: State<'_, Arc<AppCore>>,
) -> Result<UiSessionState, CommandError> {
    let jwt_opt = {
        let rt = core.runtime.read().await;
        rt.jwt.clone()
    };

    if let Some(jwt) = jwt_opt {
        let _ = core.api.unlink_device(&jwt).await;
    }

    core.storage.clear();
    plugin_manager::remove_shared_license();
    {
        let mut rt = core.runtime.write().await;
        rt.status = RuntimeMode::Unauthenticated;
        rt.jwt = None;
        rt.anchor = None;
        rt.remaining_at_anchor = Duration::ZERO;
        rt.subscription_expires_at = None;
        rt.offline_mode = false;
        rt.clock_tamper_flagged = false;
    }

    let state = UiSessionState::Unauthenticated {
        device_id_short: short_device_id(&core.machine_id_hash),
    };
    let _ = app_handle.emit(SESSION_EVENT_NAME, &state);
    Ok(state)
}

#[tauri::command]
pub async fn retry_connection(
    app_handle: AppHandle,
    core: State<'_, Arc<AppCore>>,
) -> Result<UiSessionState, CommandError> {
    let state = core.perform_heartbeat().await;
    let _ = app_handle.emit(SESSION_EVENT_NAME, &state);
    Ok(state)
}

async fn require_active_jwt(core: &AppCore) -> Result<String, CommandError> {
    let rt = core.runtime.read().await;
    rt.jwt
        .clone()
        .ok_or_else(|| CommandError::new("UNAUTHORIZED", "Debes iniciar sesión para continuar."))
}

#[tauri::command]
pub fn get_system_os() -> String {
    plugin_manager::get_system_os().to_string()
}

#[tauri::command]
pub async fn fetch_plugins(
    category: Option<String>,
    search: Option<String>,
    tag: Option<String>,
    core: State<'_, Arc<AppCore>>,
) -> Result<PluginsListResponse, CommandError> {
    let jwt = require_active_jwt(&core).await?;
    core.api
        .fetch_plugins(&jwt, category.as_deref(), search.as_deref(), tag.as_deref())
        .await
        .map_err(|e| match e {
            ApiError::Network(msg) => CommandError::new("NETWORK_ERROR", msg),
            ApiError::Api { code, message, .. } => CommandError::new(code, message),
        })
}

#[tauri::command]
pub async fn get_plugin_download_url(
    plugin_id: String,
    os: String,
    core: State<'_, Arc<AppCore>>,
) -> Result<PluginDownloadResponse, CommandError> {
    let jwt = require_active_jwt(&core).await?;
    core.api
        .get_plugin_download_url(&jwt, &plugin_id, &os)
        .await
        .map_err(|e| match e {
            ApiError::Network(msg) => CommandError::new("NETWORK_ERROR", msg),
            ApiError::Api { code, message, .. } => CommandError::new(code, message),
        })
}

#[tauri::command]
pub fn scan_local_plugins(plugins: Vec<PluginBundleInfo>) -> Result<Vec<String>, CommandError> {
    let paths = plugin_manager::resolve_platform_paths()
        .map_err(|e| CommandError::new("PATH_ERROR", e))?;
    Ok(plugin_manager::scan_local_plugins_in(&paths, &plugins))
}

#[tauri::command]
pub async fn install_plugin(
    app_handle: AppHandle,
    plugin_id: String,
    version: String,
    download_url: String,
    bundle_name_vst3: String,
    bundle_name_au: Option<String>,
    sha256_checksum: Option<String>,
) -> Result<(), CommandError> {
    plugin_manager::install_plugin(
        &app_handle,
        &plugin_id,
        &version,
        &download_url,
        &bundle_name_vst3,
        bundle_name_au.as_deref(),
        sha256_checksum.as_deref(),
    )
    .await
}

#[tauri::command]
pub fn remove_plugin(
    bundle_name_vst3: String,
    bundle_name_au: Option<String>,
) -> Result<(), CommandError> {
    plugin_manager::remove_plugin(&bundle_name_vst3, bundle_name_au.as_deref())
}

#[tauri::command]
pub async fn activate_plugin(
    plugin_id: String,
    installed_version: Option<String>,
    core: State<'_, Arc<AppCore>>,
) -> Result<(), CommandError> {
    let jwt = require_active_jwt(&core).await?;
    core.api
        .activate_plugin(&jwt, &plugin_id, installed_version.as_deref())
        .await
        .map_err(|e| match e {
            ApiError::Network(msg) => CommandError::new("NETWORK_ERROR", msg),
            ApiError::Api { code, message, .. } => CommandError::new(code, message),
        })
}

#[tauri::command]
pub async fn deactivate_plugin(
    plugin_id: String,
    core: State<'_, Arc<AppCore>>,
) -> Result<(), CommandError> {
    let jwt = require_active_jwt(&core).await?;
    core.api
        .deactivate_plugin(&jwt, &plugin_id)
        .await
        .map_err(|e| match e {
            ApiError::Network(msg) => CommandError::new("NETWORK_ERROR", msg),
            ApiError::Api { code, message, .. } => CommandError::new(code, message),
        })
}
