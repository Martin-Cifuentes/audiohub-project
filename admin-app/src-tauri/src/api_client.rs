use crate::config::AdminConfig;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use reqwest::Client;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::Duration;
use x509_parser::prelude::*;

#[derive(Debug, Clone, Serialize)]
pub struct AdminError {
    pub code: String,
    pub message: String,
}

impl AdminError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct ErrorEnvelope {
    error: ErrorBody,
}

#[derive(Debug, Deserialize)]
struct ErrorBody {
    code: String,
    message: String,
}

#[derive(Debug, Serialize)]
struct AdminLoginRequest<'a> {
    email: &'a str,
    password: &'a str,
    totp_code: &'a str,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct AdminLoginResponse {
    pub token: String,
    pub server_time: u64,
    pub expires_at: u64,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct ActiveDeviceSummary {
    pub machine_id_hash: String,
    pub device_name: Option<String>,
    pub last_seen_at: Option<String>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct AdminUserItem {
    pub id: String,
    pub email: String,
    pub role: String,
    pub subscription_status: String,
    pub subscription_expires_at: Option<String>,
    pub max_devices: i32,
    pub has_active_session: bool,
    pub created_at: String,
    pub active_device: Option<ActiveDeviceSummary>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct UsersPageResponse {
    pub items: Vec<AdminUserItem>,
    pub total: usize,
    pub page: usize,
    pub limit: usize,
}

#[derive(Debug, Serialize)]
pub struct UpdateSubscriptionPayload {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subscription_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subscription_expires_at: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_devices: Option<i32>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct UpdatedUserSummary {
    pub id: String,
    pub email: String,
    pub subscription_status: String,
    pub subscription_expires_at: Option<String>,
    pub max_devices: i32,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct UpdateSubscriptionResponse {
    pub user: UpdatedUserSummary,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct AdminPluginItem {
    pub id: String,
    pub slug: String,
    pub name: String,
    pub category: String,
    pub tags: Vec<String>,
    pub description: String,
    pub version: String,
    pub image_url: String,
    pub r2_key_windows: Option<String>,
    pub r2_key_macos: Option<String>,
    pub bundle_name_vst3: String,
    pub bundle_name_au: Option<String>,
    pub file_size_win_bytes: Option<u64>,
    pub file_size_mac_bytes: Option<u64>,
    pub sha256_win: Option<String>,
    pub sha256_mac: Option<String>,
    pub is_published: bool,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct AdminPluginsListResponse {
    pub items: Vec<AdminPluginItem>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct AdminPluginResponse {
    pub plugin: AdminPluginItem,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct CreatePluginPayload {
    pub slug: String,
    pub name: String,
    pub category: String,
    pub tags: Vec<String>,
    pub description: String,
    pub version: String,
    pub image_url: String,
    pub r2_key_windows: Option<String>,
    pub r2_key_macos: Option<String>,
    pub bundle_name_vst3: String,
    pub bundle_name_au: Option<String>,
    pub is_published: bool,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct UpdatePluginPayload {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slug: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub r2_key_windows: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub r2_key_macos: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle_name_vst3: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle_name_au: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_published: Option<bool>,
}

#[derive(Debug)]
struct SpkiPinningVerifier {
    inner: Arc<WebPkiServerVerifier>,
    expected_pin: String,
}

impl ServerCertVerifier for SpkiPinningVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;

        let (_, cert) = X509Certificate::from_der(end_entity.as_ref())
            .map_err(|_| rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding))?;

        let spki_der = cert.public_key().raw;
        let digest = Sha256::digest(spki_der);
        let pin_b64 = BASE64.encode(digest);
        let pin_hex = hex::encode(digest);

        if pin_b64 != self.expected_pin && !pin_hex.eq_ignore_ascii_case(&self.expected_pin) {
            return Err(rustls::Error::General(
                "Certificate Pinning mismatch (SPKI SHA-256)".to_string(),
            ));
        }

        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

pub struct AdminApiClient {
    base_url: String,
    client: Client,
}

impl AdminApiClient {
    pub fn new(config: &AdminConfig) -> Result<Self, String> {
        let mut builder = Client::builder().timeout(Duration::from_secs(15));

        if let Some(pin) = &config.cert_pin_sha256 {
            let mut root_store = RootCertStore::empty();
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let inner = WebPkiServerVerifier::builder(Arc::new(root_store))
                .build()
                .map_err(|e| format!("Error TLS: {e}"))?;

            let verifier = Arc::new(SpkiPinningVerifier {
                inner,
                expected_pin: pin.clone(),
            });

            let tls_config = ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_no_client_auth();

            builder = builder.use_preconfigured_tls(tls_config);
        }

        let client = builder
            .build()
            .map_err(|e| format!("Error creando cliente HTTP: {e}"))?;

        Ok(Self {
            base_url: config.api_url.clone(),
            client,
        })
    }

    pub async fn login(
        &self,
        email: &str,
        password: &str,
        totp_code: &str,
    ) -> Result<AdminLoginResponse, AdminError> {
        let url = format!("{}/api/v1/admin/login", self.base_url);
        let resp = self
            .client
            .post(&url)
            .json(&AdminLoginRequest {
                email,
                password,
                totp_code,
            })
            .send()
            .await
            .map_err(|e| AdminError::new("NETWORK_ERROR", format!("Error de red: {e}")))?;

        if resp.status().is_success() {
            return resp
                .json::<AdminLoginResponse>()
                .await
                .map_err(|e| AdminError::new("PARSE_ERROR", format!("Respuesta inválida: {e}")));
        }

        Err(Self::parse_error(resp).await)
    }

    pub async fn fetch_users(
        &self,
        token: &str,
        search: Option<&str>,
        status: Option<&str>,
        page: usize,
        limit: usize,
    ) -> Result<UsersPageResponse, AdminError> {
        let url = format!("{}/api/v1/admin/users", self.base_url);
        let mut req = self.client.get(&url).bearer_auth(token).query(&[
            ("page", page.to_string()),
            ("limit", limit.to_string()),
        ]);

        if let Some(s) = search.filter(|v| !v.trim().is_empty()) {
            req = req.query(&[("search", s.trim())]);
        }
        if let Some(st) = status.filter(|v| !v.trim().is_empty()) {
            req = req.query(&[("status", st.trim())]);
        }

        let resp = req
            .send()
            .await
            .map_err(|e| AdminError::new("NETWORK_ERROR", format!("Error de red: {e}")))?;

        if resp.status().is_success() {
            return resp
                .json::<UsersPageResponse>()
                .await
                .map_err(|e| AdminError::new("PARSE_ERROR", format!("Respuesta inválida: {e}")));
        }

        Err(Self::parse_error(resp).await)
    }

    pub async fn update_subscription(
        &self,
        token: &str,
        user_id: &str,
        payload: &UpdateSubscriptionPayload,
    ) -> Result<UpdateSubscriptionResponse, AdminError> {
        let url = format!("{}/api/v1/admin/users/{user_id}/subscription", self.base_url);
        let resp = self
            .client
            .patch(&url)
            .bearer_auth(token)
            .json(payload)
            .send()
            .await
            .map_err(|e| AdminError::new("NETWORK_ERROR", format!("Error de red: {e}")))?;

        if resp.status().is_success() {
            return resp
                .json::<UpdateSubscriptionResponse>()
                .await
                .map_err(|e| AdminError::new("PARSE_ERROR", format!("Respuesta inválida: {e}")));
        }

        Err(Self::parse_error(resp).await)
    }

    pub async fn revoke_session(&self, token: &str, user_id: &str) -> Result<(), AdminError> {
        let url = format!("{}/api/v1/admin/users/{user_id}/revoke-session", self.base_url);
        let resp = self
            .client
            .post(&url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| AdminError::new("NETWORK_ERROR", format!("Error de red: {e}")))?;

        if resp.status().is_success() {
            return Ok(());
        }

        Err(Self::parse_error(resp).await)
    }

    pub async fn fetch_plugins(&self, token: &str) -> Result<AdminPluginsListResponse, AdminError> {
        let url = format!("{}/api/v1/admin/plugins", self.base_url);
        let resp = self
            .client
            .get(&url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| AdminError::new("NETWORK_ERROR", format!("Error de red: {e}")))?;

        if resp.status().is_success() {
            return resp
                .json::<AdminPluginsListResponse>()
                .await
                .map_err(|e| AdminError::new("PARSE_ERROR", format!("Respuesta inválida: {e}")));
        }

        Err(Self::parse_error(resp).await)
    }

    pub async fn create_plugin(
        &self,
        token: &str,
        payload: &CreatePluginPayload,
    ) -> Result<AdminPluginResponse, AdminError> {
        let url = format!("{}/api/v1/admin/plugins", self.base_url);
        let resp = self
            .client
            .post(&url)
            .bearer_auth(token)
            .json(payload)
            .send()
            .await
            .map_err(|e| AdminError::new("NETWORK_ERROR", format!("Error de red: {e}")))?;

        if resp.status().is_success() {
            return resp
                .json::<AdminPluginResponse>()
                .await
                .map_err(|e| AdminError::new("PARSE_ERROR", format!("Respuesta inválida: {e}")));
        }

        Err(Self::parse_error(resp).await)
    }

    pub async fn update_plugin(
        &self,
        token: &str,
        plugin_id: &str,
        payload: &UpdatePluginPayload,
    ) -> Result<AdminPluginResponse, AdminError> {
        let url = format!("{}/api/v1/admin/plugins/{plugin_id}", self.base_url);
        let resp = self
            .client
            .patch(&url)
            .bearer_auth(token)
            .json(payload)
            .send()
            .await
            .map_err(|e| AdminError::new("NETWORK_ERROR", format!("Error de red: {e}")))?;

        if resp.status().is_success() {
            return resp
                .json::<AdminPluginResponse>()
                .await
                .map_err(|e| AdminError::new("PARSE_ERROR", format!("Respuesta inválida: {e}")));
        }

        Err(Self::parse_error(resp).await)
    }

    pub async fn delete_plugin(
        &self,
        token: &str,
        plugin_id: &str,
        hard: bool,
    ) -> Result<(), AdminError> {
        let url = format!("{}/api/v1/admin/plugins/{plugin_id}", self.base_url);
        let resp = self
            .client
            .delete(&url)
            .bearer_auth(token)
            .query(&[("hard", if hard { "true" } else { "false" })])
            .send()
            .await
            .map_err(|e| AdminError::new("NETWORK_ERROR", format!("Error de red: {e}")))?;

        if resp.status().is_success() {
            return Ok(());
        }

        Err(Self::parse_error(resp).await)
    }

    async fn parse_error(resp: reqwest::Response) -> AdminError {
        let status = resp.status().as_u16();
        if let Ok(env) = resp.json::<ErrorEnvelope>().await {
            return AdminError::new(env.error.code, env.error.message);
        }
        AdminError::new("HTTP_ERROR", format!("Error HTTP {status}"))
    }
}
