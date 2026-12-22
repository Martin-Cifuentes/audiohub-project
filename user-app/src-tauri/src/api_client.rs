use crate::config::AppConfig;
use crate::error::ActiveDeviceInfo;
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

#[derive(Debug, Clone)]
pub enum ApiError {
    Network(String),
    Api {
        status: u16,
        code: String,
        message: String,
        active_device: Option<ActiveDeviceInfo>,
    },
}

#[derive(Debug, Deserialize)]
struct ErrorEnvelope {
    error: ErrorBody,
}

#[derive(Debug, Deserialize)]
struct ErrorBody {
    code: String,
    message: String,
    details: Option<ErrorDetails>,
}

#[derive(Debug, Deserialize)]
struct ErrorDetails {
    active_device: Option<ActiveDeviceWire>,
}

#[derive(Debug, Deserialize)]
struct ActiveDeviceWire {
    device_name: String,
    last_seen_at: Option<String>,
}

#[derive(Debug, Serialize)]
struct SignupRequest<'a> {
    email: &'a str,
    password: &'a str,
}

#[derive(Debug, Serialize)]
struct LoginRequest<'a> {
    email: &'a str,
    password: &'a str,
    machine_id_hash: &'a str,
    device_name: &'a str,
    force_unlink: bool,
}

#[derive(Debug, Serialize)]
struct HeartbeatRequest {
    clock_tamper_detected: bool,
}

#[derive(Debug, Deserialize)]
pub struct LoginResponse {
    pub token: String,
    pub server_time: u64,
    pub ttl_seconds: u64,
    pub subscription_expires_at: String,
    #[allow(dead_code)]
    pub session_id: String,
}

#[derive(Debug, Deserialize)]
pub struct HeartbeatResponse {
    pub token: String,
    pub server_time: u64,
    pub ttl_seconds: u64,
    pub subscription_expires_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginCatalogItem {
    pub id: String,
    pub slug: String,
    pub name: String,
    pub category: String,
    pub tags: Vec<String>,
    pub description: String,
    pub version: String,
    pub image_url: String,
    pub bundle_name_vst3: String,
    pub bundle_name_au: Option<String>,
    pub has_windows: bool,
    pub has_macos: bool,
    pub file_size_win_bytes: Option<u64>,
    pub file_size_mac_bytes: Option<u64>,
    pub is_active: bool,
    pub installed_version: Option<String>,
    pub activated_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginsListResponse {
    pub items: Vec<PluginCatalogItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginDownloadResponse {
    pub download_url: String,
    pub version: String,
    pub bundle_name_vst3: String,
    pub bundle_name_au: Option<String>,
    pub sha256_checksum: Option<String>,
    pub expires_in_seconds: u64,
}

#[derive(Debug, Serialize)]
struct ActivatePluginRequest<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    installed_version: Option<&'a str>,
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

pub struct ApiClient {
    base_url: String,
    client: Client,
}

impl ApiClient {
    pub fn new(config: &AppConfig) -> Result<Self, String> {
        let mut builder = Client::builder().timeout(Duration::from_secs(15));

        if let Some(pin) = &config.cert_pin_sha256 {
            let mut root_store = RootCertStore::empty();
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let inner = WebPkiServerVerifier::builder(Arc::new(root_store))
                .build()
                .map_err(|e| format!("Error inicializando verificador TLS: {e}"))?;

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
            .map_err(|e| format!("Error construyendo cliente HTTP: {e}"))?;

        Ok(Self {
            base_url: config.api_url.clone(),
            client,
        })
    }

    pub async fn signup(&self, email: &str, password: &str) -> Result<(), ApiError> {
        let url = format!("{}/api/v1/auth/signup", self.base_url);
        let resp = self
            .client
            .post(&url)
            .json(&SignupRequest { email, password })
            .send()
            .await
            .map_err(|e| ApiError::Network(format!("Error de red: {e}")))?;

        if resp.status().is_success() {
            return Ok(());
        }
        Err(Self::parse_error(resp).await)
    }

    pub async fn login(
        &self,
        email: &str,
        password: &str,
        machine_id_hash: &str,
        device_name: &str,
        force_unlink: bool,
    ) -> Result<LoginResponse, ApiError> {
        let url = format!("{}/api/v1/auth/login", self.base_url);
        let resp = self
            .client
            .post(&url)
            .json(&LoginRequest {
                email,
                password,
                machine_id_hash,
                device_name,
                force_unlink,
            })
            .send()
            .await
            .map_err(|e| ApiError::Network(format!("Error de red: {e}")))?;

        if resp.status().is_success() {
            return resp
                .json::<LoginResponse>()
                .await
                .map_err(|e| ApiError::Network(format!("Respuesta inválida: {e}")));
        }
        Err(Self::parse_error(resp).await)
    }

    pub async fn heartbeat(
        &self,
        jwt: &str,
        clock_tamper_detected: bool,
    ) -> Result<HeartbeatResponse, ApiError> {
        let url = format!("{}/api/v1/auth/heartbeat", self.base_url);
        let resp = self
            .client
            .post(&url)
            .bearer_auth(jwt)
            .json(&HeartbeatRequest {
                clock_tamper_detected,
            })
            .send()
            .await
            .map_err(|e| ApiError::Network(format!("Error de red: {e}")))?;

        if resp.status().is_success() {
            return resp
                .json::<HeartbeatResponse>()
                .await
                .map_err(|e| ApiError::Network(format!("Respuesta inválida: {e}")));
        }
        Err(Self::parse_error(resp).await)
    }

    pub async fn unlink_device(&self, jwt: &str) -> Result<(), ApiError> {
        let url = format!("{}/api/v1/devices/unlink", self.base_url);
        let resp = self
            .client
            .post(&url)
            .bearer_auth(jwt)
            .send()
            .await
            .map_err(|e| ApiError::Network(format!("Error de red: {e}")))?;

        if resp.status().is_success() {
            return Ok(());
        }
        Err(Self::parse_error(resp).await)
    }

    pub async fn fetch_plugins(
        &self,
        jwt: &str,
        category: Option<&str>,
        search: Option<&str>,
        tag: Option<&str>,
    ) -> Result<PluginsListResponse, ApiError> {
        let url = format!("{}/api/v1/plugins", self.base_url);
        let mut req = self.client.get(&url).bearer_auth(jwt);

        if let Some(c) = category.filter(|v| !v.trim().is_empty()) {
            req = req.query(&[("category", c.trim())]);
        }
        if let Some(s) = search.filter(|v| !v.trim().is_empty()) {
            req = req.query(&[("search", s.trim())]);
        }
        if let Some(t) = tag.filter(|v| !v.trim().is_empty()) {
            req = req.query(&[("tag", t.trim())]);
        }

        let resp = req
            .send()
            .await
            .map_err(|e| ApiError::Network(format!("Error de red: {e}")))?;

        if resp.status().is_success() {
            return resp
                .json::<PluginsListResponse>()
                .await
                .map_err(|e| ApiError::Network(format!("Respuesta inválida: {e}")));
        }
        Err(Self::parse_error(resp).await)
    }

    pub async fn get_plugin_download_url(
        &self,
        jwt: &str,
        plugin_id: &str,
        os: &str,
    ) -> Result<PluginDownloadResponse, ApiError> {
        let url = format!("{}/api/v1/plugins/{plugin_id}/download", self.base_url);
        let resp = self
            .client
            .get(&url)
            .bearer_auth(jwt)
            .query(&[("os", os)])
            .send()
            .await
            .map_err(|e| ApiError::Network(format!("Error de red: {e}")))?;

        if resp.status().is_success() {
            return resp
                .json::<PluginDownloadResponse>()
                .await
                .map_err(|e| ApiError::Network(format!("Respuesta inválida: {e}")));
        }
        Err(Self::parse_error(resp).await)
    }

    pub async fn activate_plugin(
        &self,
        jwt: &str,
        plugin_id: &str,
        installed_version: Option<&str>,
    ) -> Result<(), ApiError> {
        let url = format!("{}/api/v1/plugins/{plugin_id}/activate", self.base_url);
        let resp = self
            .client
            .post(&url)
            .bearer_auth(jwt)
            .json(&ActivatePluginRequest { installed_version })
            .send()
            .await
            .map_err(|e| ApiError::Network(format!("Error de red: {e}")))?;

        if resp.status().is_success() {
            return Ok(());
        }
        Err(Self::parse_error(resp).await)
    }

    pub async fn deactivate_plugin(&self, jwt: &str, plugin_id: &str) -> Result<(), ApiError> {
        let url = format!("{}/api/v1/plugins/{plugin_id}/activate", self.base_url);
        let resp = self
            .client
            .delete(&url)
            .bearer_auth(jwt)
            .send()
            .await
            .map_err(|e| ApiError::Network(format!("Error de red: {e}")))?;

        if resp.status().is_success() {
            return Ok(());
        }
        Err(Self::parse_error(resp).await)
    }

    async fn parse_error(resp: reqwest::Response) -> ApiError {
        let status = resp.status().as_u16();
        if let Ok(env) = resp.json::<ErrorEnvelope>().await {
            let active_device = env.error.details.and_then(|d| {
                d.active_device.map(|ad| ActiveDeviceInfo {
                    device_name: ad.device_name,
                    last_seen_at: ad.last_seen_at,
                })
            });
            return ApiError::Api {
                status,
                code: env.error.code,
                message: env.error.message,
                active_device,
            };
        }

        ApiError::Api {
            status,
            code: "HTTP_ERROR".to_string(),
            message: format!("Error HTTP {status}"),
            active_device: None,
        }
    }
}
