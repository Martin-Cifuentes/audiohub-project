use crate::api_client::{ApiClient, ApiError};
use crate::config::AppConfig;
use crate::hardware_id::short_device_id;
use crate::license_verifier::{
    current_os_unix_secs, verify_clock_watermark, verify_user_jwt, VerifyError,
};
use crate::plugin_manager::{remove_shared_license, write_shared_license};
use crate::storage::{EncryptedStorage, PersistedLicense};
use serde::Serialize;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter};
use tokio::sync::RwLock;

pub const SESSION_EVENT_NAME: &str = "session-state-changed";
const HEARTBEAT_INTERVAL_SECS: u64 = 60;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LockReason {
    SubscriptionExpired,
    SessionRevoked,
    ClockTampered,
    OfflineGraceExpired,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum UiSessionState {
    Unauthenticated {
        device_id_short: String,
    },
    Active {
        device_id_short: String,
        remaining_seconds: u64,
        subscription_expires_at: Option<String>,
        offline_mode: bool,
    },
    Locked {
        device_id_short: String,
        reason: LockReason,
        message: String,
    },
}

pub struct SessionRuntime {
    pub status: RuntimeMode,
    pub jwt: Option<String>,
    pub anchor: Option<Instant>,
    pub remaining_at_anchor: Duration,
    pub subscription_expires_at: Option<String>,
    pub offline_mode: bool,
    pub clock_tamper_flagged: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeMode {
    Unauthenticated,
    Active,
    Locked { reason: LockReason, message: String },
}

impl SessionRuntime {
    pub fn new() -> Self {
        Self {
            status: RuntimeMode::Unauthenticated,
            jwt: None,
            anchor: None,
            remaining_at_anchor: Duration::ZERO,
            subscription_expires_at: None,
            offline_mode: false,
            clock_tamper_flagged: false,
        }
    }

    pub fn monotonic_remaining_secs(&self) -> u64 {
        match self.anchor {
            Some(anchor) => self
                .remaining_at_anchor
                .saturating_sub(anchor.elapsed())
                .as_secs(),
            None => 0,
        }
    }

    pub fn to_ui_state(&self, machine_id_hash: &str) -> UiSessionState {
        let device_id_short = short_device_id(machine_id_hash);
        match &self.status {
            RuntimeMode::Unauthenticated => UiSessionState::Unauthenticated { device_id_short },
            RuntimeMode::Active => UiSessionState::Active {
                device_id_short,
                remaining_seconds: self.monotonic_remaining_secs(),
                subscription_expires_at: self.subscription_expires_at.clone(),
                offline_mode: self.offline_mode,
            },
            RuntimeMode::Locked { reason, message } => UiSessionState::Locked {
                device_id_short,
                reason: reason.clone(),
                message: message.clone(),
            },
        }
    }
}

pub struct AppCore {
    pub config: AppConfig,
    pub machine_id_hash: String,
    pub device_name: String,
    pub storage: EncryptedStorage,
    pub api: ApiClient,
    pub runtime: Arc<RwLock<SessionRuntime>>,
}

impl AppCore {
    pub fn bootstrap_offline_state(&self) -> UiSessionState {
        let loaded = match self.storage.load(&self.machine_id_hash) {
            Ok(Some(data)) => data,
            Ok(None) => return UiSessionState::Unauthenticated {
                device_id_short: short_device_id(&self.machine_id_hash),
            },
            Err(_) => {
                self.storage.clear();
                return UiSessionState::Unauthenticated {
                    device_id_short: short_device_id(&self.machine_id_hash),
                };
            }
        };

        let os_now = current_os_unix_secs();
        if let Err(VerifyError::ClockTampered) = verify_clock_watermark(
            os_now,
            loaded.last_verified_timestamp,
            self.config.clock_drift_tolerance_secs,
        ) {
            if let Ok(mut rt) = self.runtime.try_write() {
                rt.status = RuntimeMode::Locked {
                    reason: LockReason::ClockTampered,
                    message: "Se detectó manipulación del reloj del sistema. Conéctate a internet para verificar tu sesión.".to_string(),
                };
                rt.jwt = Some(loaded.jwt);
                rt.clock_tamper_flagged = true;
            }
            return UiSessionState::Locked {
                device_id_short: short_device_id(&self.machine_id_hash),
                reason: LockReason::ClockTampered,
                message: "Se detectó manipulación del reloj del sistema. Conéctate a internet para verificar tu sesión.".to_string(),
            };
        }

        match verify_user_jwt(&loaded.jwt, &self.machine_id_hash, os_now) {
            Ok(claims) => {
                let remaining = claims.exp.saturating_sub(os_now);
                if let Ok(mut rt) = self.runtime.try_write() {
                    rt.status = RuntimeMode::Active;
                    rt.jwt = Some(loaded.jwt);
                    rt.anchor = Some(Instant::now());
                    rt.remaining_at_anchor = Duration::from_secs(remaining);
                    rt.offline_mode = false;
                }
                UiSessionState::Active {
                    device_id_short: short_device_id(&self.machine_id_hash),
                    remaining_seconds: remaining,
                    subscription_expires_at: None,
                    offline_mode: false,
                }
            }
            Err(VerifyError::Expired) => {
                if let Ok(mut rt) = self.runtime.try_write() {
                    rt.status = RuntimeMode::Locked {
                        reason: LockReason::OfflineGraceExpired,
                        message: "Tu sesión offline o suscripción ha expirado. Reintenta la conexión.".to_string(),
                    };
                    rt.jwt = Some(loaded.jwt);
                }
                UiSessionState::Locked {
                    device_id_short: short_device_id(&self.machine_id_hash),
                    reason: LockReason::OfflineGraceExpired,
                    message: "Tu sesión offline o suscripción ha expirado. Reintenta la conexión.".to_string(),
                }
            }
            Err(_) => {
                self.storage.clear();
                UiSessionState::Unauthenticated {
                    device_id_short: short_device_id(&self.machine_id_hash),
                }
            }
        }
    }

    pub async fn apply_verified_token(
        &self,
        token: String,
        server_time: u64,
        ttl_seconds: u64,
        subscription_expires_at: Option<String>,
    ) -> Result<UiSessionState, String> {
        verify_user_jwt(&token, &self.machine_id_hash, server_time)
            .map_err(|_| "El token recibido del servidor no superó la verificación Ed25519.".to_string())?;

        let os_now = current_os_unix_secs();
        let watermark = os_now.max(server_time);

        self.storage.save(
            &self.machine_id_hash,
            &PersistedLicense {
                jwt: token.clone(),
                last_verified_timestamp: watermark,
            },
        )?;

        let _ = write_shared_license(&token, watermark);

        let mut rt = self.runtime.write().await;
        rt.status = RuntimeMode::Active;
        rt.jwt = Some(token);
        rt.anchor = Some(Instant::now());
        rt.remaining_at_anchor = Duration::from_secs(ttl_seconds);
        rt.subscription_expires_at = subscription_expires_at;
        rt.offline_mode = false;
        rt.clock_tamper_flagged = false;

        Ok(rt.to_ui_state(&self.machine_id_hash))
    }

    pub async fn perform_heartbeat(&self) -> UiSessionState {
        let (jwt_opt, tamper_flagged, remaining_secs, mode) = {
            let rt = self.runtime.read().await;
            (
                rt.jwt.clone(),
                rt.clock_tamper_flagged,
                rt.monotonic_remaining_secs(),
                rt.status.clone(),
            )
        };

        let Some(jwt) = jwt_opt else {
            let rt = self.runtime.read().await;
            return rt.to_ui_state(&self.machine_id_hash);
        };

        if matches!(mode, RuntimeMode::Unauthenticated) {
            let rt = self.runtime.read().await;
            return rt.to_ui_state(&self.machine_id_hash);
        }

        match self.api.heartbeat(&jwt, tamper_flagged).await {
            Ok(resp) => {
                match self
                    .apply_verified_token(
                        resp.token,
                        resp.server_time,
                        resp.ttl_seconds,
                        Some(resp.subscription_expires_at),
                    )
                    .await
                {
                    Ok(state) => state,
                    Err(msg) => {
                        let mut rt = self.runtime.write().await;
                        rt.status = RuntimeMode::Locked {
                            reason: LockReason::SessionRevoked,
                            message: msg,
                        };
                        rt.to_ui_state(&self.machine_id_hash)
                    }
                }
            }
            Err(ApiError::Api {
                status: 401 | 403,
                code,
                message,
                ..
            }) => {
                self.storage.clear();
                remove_shared_license();
                let reason = if code == "SUBSCRIPTION_EXPIRED" || code == "SUBSCRIPTION_SUSPENDED"
                {
                    LockReason::SubscriptionExpired
                } else {
                    LockReason::SessionRevoked
                };
                let mut rt = self.runtime.write().await;
                rt.status = RuntimeMode::Locked { reason, message };
                rt.jwt = None;
                rt.anchor = None;
                rt.remaining_at_anchor = Duration::ZERO;
                rt.to_ui_state(&self.machine_id_hash)
            }
            Err(_) => {
                // Sin conexión: respetar el reloj monotónico restante
                let mut rt = self.runtime.write().await;
                if matches!(rt.status, RuntimeMode::Active) {
                    if remaining_secs == 0 {
                        rt.status = RuntimeMode::Locked {
                            reason: LockReason::OfflineGraceExpired,
                            message: "Tiempo offline agotado. Conéctate a internet para continuar.".to_string(),
                        };
                    } else {
                        rt.offline_mode = true;
                    }
                }
                rt.to_ui_state(&self.machine_id_hash)
            }
        }
    }
}

pub fn spawn_session_watcher(app_handle: AppHandle, core: Arc<AppCore>) {
    tauri::async_runtime::spawn(async move {
        let mut tick_counter: u64 = 0;
        let mut interval = tokio::time::interval(Duration::from_secs(1));

        loop {
            interval.tick().await;
            tick_counter += 1;

            // Verificación monotónica cada segundo
            {
                let mut rt = core.runtime.write().await;
                if matches!(rt.status, RuntimeMode::Active) {
                    if rt.monotonic_remaining_secs() == 0 {
                        rt.status = RuntimeMode::Locked {
                            reason: LockReason::OfflineGraceExpired,
                            message: "Tu tiempo de sesión o suscripción ha expirado.".to_string(),
                        };
                    }
                }
            }

            if tick_counter % HEARTBEAT_INTERVAL_SECS == 0 {
                let state = core.perform_heartbeat().await;
                let _ = app_handle.emit(SESSION_EVENT_NAME, &state);
            } else {
                let rt = core.runtime.read().await;
                if matches!(rt.status, RuntimeMode::Active) {
                    let state = rt.to_ui_state(&core.machine_id_hash);
                    let _ = app_handle.emit(SESSION_EVENT_NAME, &state);
                }
            }
        }
    });
}
