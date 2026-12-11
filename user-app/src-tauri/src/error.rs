use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct ActiveDeviceInfo {
    pub device_name: String,
    pub last_seen_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CommandError {
    pub code: String,
    pub message: String,
    pub active_device: Option<ActiveDeviceInfo>,
}

impl CommandError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            active_device: None,
        }
    }

    pub fn with_active_device(
        code: impl Into<String>,
        message: impl Into<String>,
        active_device: ActiveDeviceInfo,
    ) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            active_device: Some(active_device),
        }
    }
}
