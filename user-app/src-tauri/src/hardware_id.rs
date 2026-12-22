use sha2::{Digest, Sha256};

pub fn normalize_machine_uid(raw_uid: &str) -> String {
    raw_uid.trim().to_lowercase()
}

pub fn hash_machine_uid(raw_uid: &str) -> String {
    let normalized = normalize_machine_uid(raw_uid);
    let mut hasher = Sha256::new();
    hasher.update(normalized.as_bytes());
    let digest = hasher.finalize();
    hex::encode(digest)
}

pub fn compute_machine_id_hash() -> Result<String, String> {
    let raw_uid = machine_uid::get()
        .map_err(|e| format!("No se pudo obtener el identificador de hardware: {e}"))?;

    Ok(hash_machine_uid(&raw_uid))
}

pub fn short_device_id(machine_id_hash: &str) -> String {
    if machine_id_hash.len() <= 14 {
        return machine_id_hash.to_string();
    }
    format!(
        "{}...{}",
        &machine_id_hash[..8],
        &machine_id_hash[machine_id_hash.len() - 4..]
    )
}

pub fn get_device_name() -> String {
    hostname::get()
        .ok()
        .and_then(|s| s.into_string().ok())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "AudioHub Desktop".to_string())
        .chars()
        .take(120)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_device_id_truncates_sha256() {
        let hash = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e9f0e";
        assert_eq!(short_device_id(hash), "a1b2c3d4...9f0e");
    }

    #[test]
    fn hash_machine_uid_normalizes_case_and_whitespace() {
        let a = hash_machine_uid("  1234ABCD-5678-EF90\r\n");
        let b = hash_machine_uid("1234abcd-5678-ef90");
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);
    }
}
