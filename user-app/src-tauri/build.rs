fn main() {
    println!("cargo:rerun-if-env-changed=AUDIOHUB_API_URL");
    println!("cargo:rerun-if-env-changed=AUDIOHUB_CERT_PIN_SHA256");
    println!("cargo:rerun-if-env-changed=AUDIOHUB_ALLOW_INSECURE_HTTP");
    println!("cargo:rerun-if-env-changed=AUDIOHUB_CLOCK_DRIFT_TOLERANCE_SECS");
    println!("cargo:rerun-if-changed=keys/ed25519_public.pem");
    tauri_build::build()
}
