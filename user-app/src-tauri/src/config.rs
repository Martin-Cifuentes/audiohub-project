#[derive(Debug, Clone)]
pub struct AppConfig {
    pub api_url: String,
    pub cert_pin_sha256: Option<String>,
    #[allow(dead_code)]
    pub allow_insecure_http: bool,
    pub clock_drift_tolerance_secs: u64,
}

impl AppConfig {
    pub fn from_compile_env() -> Result<Self, String> {
        let default_url = if cfg!(debug_assertions) {
            "http://127.0.0.1:3000"
        } else {
            "https://api.audiohub.example.com"
        };

        let api_url = option_env!("AUDIOHUB_API_URL")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(default_url)
            .trim_end_matches('/')
            .to_string();

        let allow_insecure_http = option_env!("AUDIOHUB_ALLOW_INSECURE_HTTP")
            .map(|v| v.eq_ignore_ascii_case("true"))
            .unwrap_or(cfg!(debug_assertions));

        if !allow_insecure_http && !api_url.starts_with("https://") {
            return Err("HTTPS obligatorio en builds de producción.".to_string());
        }

        let cert_pin_sha256 = option_env!("AUDIOHUB_CERT_PIN_SHA256")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        let clock_drift_tolerance_secs = option_env!("AUDIOHUB_CLOCK_DRIFT_TOLERANCE_SECS")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(5);

        Ok(Self {
            api_url,
            cert_pin_sha256,
            allow_insecure_http,
            clock_drift_tolerance_secs,
        })
    }
}
