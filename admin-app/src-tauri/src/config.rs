#[derive(Debug, Clone)]
pub struct AdminConfig {
    pub api_url: String,
    pub cert_pin_sha256: Option<String>,
}

impl AdminConfig {
    pub fn from_compile_env() -> Result<Self, String> {
        let default_url = if cfg!(debug_assertions) {
            "http://127.0.0.1:3000"
        } else {
            "https://api.audiohub.example.com"
        };

        let api_url = option_env!("AUDIOHUB_ADMIN_API_URL")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(default_url)
            .trim_end_matches('/')
            .to_string();

        let allow_insecure_http = option_env!("AUDIOHUB_ADMIN_ALLOW_INSECURE_HTTP")
            .map(|v| v.eq_ignore_ascii_case("true"))
            .unwrap_or(cfg!(debug_assertions));

        if !allow_insecure_http && !api_url.starts_with("https://") {
            return Err("HTTPS obligatorio en builds de producción del panel Admin.".to_string());
        }

        let cert_pin_sha256 = option_env!("AUDIOHUB_ADMIN_CERT_PIN_SHA256")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        Ok(Self {
            api_url,
            cert_pin_sha256,
        })
    }
}
