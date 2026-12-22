use crate::api_client::{
    AdminApiClient, AdminError, AdminPluginResponse, AdminPluginsListResponse,
    CreatePluginPayload, UpdatePluginPayload, UpdateSubscriptionPayload,
    UpdateSubscriptionResponse, UsersPageResponse,
};
use std::sync::Arc;
use tauri::State;
use tokio::sync::RwLock;

pub struct AdminState {
    pub api: AdminApiClient,
    pub token: RwLock<Option<String>>,
}

impl AdminState {
    async fn require_token(&self) -> Result<String, AdminError> {
        let guard = self.token.read().await;
        guard
            .clone()
            .ok_or_else(|| AdminError::new("UNAUTHORIZED", "Sesión administrativa no iniciada."))
    }
}

#[tauri::command]
pub async fn is_authenticated(state: State<'_, Arc<AdminState>>) -> Result<bool, AdminError> {
    Ok(state.token.read().await.is_some())
}

#[tauri::command]
pub async fn admin_login(
    email: String,
    password: String,
    totp_code: String,
    state: State<'_, Arc<AdminState>>,
) -> Result<(), AdminError> {
    let resp = state.api.login(&email, &password, &totp_code).await?;
    let mut guard = state.token.write().await;
    *guard = Some(resp.token);
    Ok(())
}

#[tauri::command]
pub async fn admin_logout(state: State<'_, Arc<AdminState>>) -> Result<(), AdminError> {
    let mut guard = state.token.write().await;
    *guard = None;
    Ok(())
}

#[tauri::command]
pub async fn fetch_users(
    search: Option<String>,
    status: Option<String>,
    page: usize,
    limit: usize,
    state: State<'_, Arc<AdminState>>,
) -> Result<UsersPageResponse, AdminError> {
    let token = state.require_token().await?;
    let res = state
        .api
        .fetch_users(&token, search.as_deref(), status.as_deref(), page, limit)
        .await;

    if let Err(ref err) = res {
        if err.code == "INVALID_TOKEN" || err.code == "UNAUTHORIZED" {
            let mut guard = state.token.write().await;
            *guard = None;
        }
    }
    res
}

#[tauri::command]
pub async fn update_user_subscription(
    user_id: String,
    subscription_status: Option<String>,
    subscription_expires_at: Option<Option<String>>,
    max_devices: Option<i32>,
    state: State<'_, Arc<AdminState>>,
) -> Result<UpdateSubscriptionResponse, AdminError> {
    let token = state.require_token().await?;
    let payload = UpdateSubscriptionPayload {
        subscription_status,
        subscription_expires_at,
        max_devices,
    };
    state
        .api
        .update_subscription(&token, &user_id, &payload)
        .await
}

#[tauri::command]
pub async fn revoke_user_session(
    user_id: String,
    state: State<'_, Arc<AdminState>>,
) -> Result<(), AdminError> {
    let token = state.require_token().await?;
    state.api.revoke_session(&token, &user_id).await
}

#[tauri::command]
pub async fn fetch_admin_plugins(
    state: State<'_, Arc<AdminState>>,
) -> Result<AdminPluginsListResponse, AdminError> {
    let token = state.require_token().await?;
    state.api.fetch_plugins(&token).await
}

#[tauri::command]
pub async fn create_plugin(
    payload: CreatePluginPayload,
    state: State<'_, Arc<AdminState>>,
) -> Result<AdminPluginResponse, AdminError> {
    let token = state.require_token().await?;
    state.api.create_plugin(&token, &payload).await
}

#[tauri::command]
pub async fn update_plugin(
    plugin_id: String,
    payload: UpdatePluginPayload,
    state: State<'_, Arc<AdminState>>,
) -> Result<AdminPluginResponse, AdminError> {
    let token = state.require_token().await?;
    state.api.update_plugin(&token, &plugin_id, &payload).await
}

#[tauri::command]
pub async fn delete_plugin(
    plugin_id: String,
    hard: bool,
    state: State<'_, Arc<AdminState>>,
) -> Result<(), AdminError> {
    let token = state.require_token().await?;
    state.api.delete_plugin(&token, &plugin_id, hard).await
}
