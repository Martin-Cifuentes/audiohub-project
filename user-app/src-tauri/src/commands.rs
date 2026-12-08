use crate::api_client::ApiError;
use crate::error::CommandError;
use crate::hardware_id::short_device_id;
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
