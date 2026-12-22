use std::fs;
use std::path::Path;

fn load_dotenv_into_rustc() {
    let env_path = Path::new("../.env");
    println!("cargo:rerun-if-changed=../.env");

    let Ok(contents) = fs::read_to_string(env_path) else {
        return;
    };

    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim().trim_matches('"').trim_matches('\'');
            if !key.is_empty() && std::env::var_os(key).is_none() {
                println!("cargo:rustc-env={key}={val}");
            }
        }
    }
}

fn main() {
    load_dotenv_into_rustc();
    println!("cargo:rerun-if-env-changed=AUDIOHUB_ADMIN_API_URL");
    println!("cargo:rerun-if-env-changed=AUDIOHUB_ADMIN_CERT_PIN_SHA256");
    println!("cargo:rerun-if-env-changed=AUDIOHUB_ADMIN_ALLOW_INSECURE_HTTP");
    tauri_build::build()
}
