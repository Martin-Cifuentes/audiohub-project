fn main() {
    println!("cargo:rerun-if-env-changed=AUDIOHUB_ADMIN_API_URL");
    println!("cargo:rerun-if-env-changed=AUDIOHUB_ADMIN_CERT_PIN_SHA256");
    println!("cargo:rerun-if-env-changed=AUDIOHUB_ADMIN_ALLOW_INSECURE_HTTP");
    tauri_build::build()
}
