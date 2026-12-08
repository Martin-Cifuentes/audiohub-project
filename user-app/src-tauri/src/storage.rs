use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Key, Nonce,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

const STORAGE_SALT: &[u8] = b"AudioHub::LicenseStorage::v1";
const NONCE_LEN: usize = 12;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PersistedLicense {
    pub jwt: String,
    pub last_verified_timestamp: u64,
}

fn derive_key(machine_id_hash: &str) -> Key {
    let mut hasher = Sha256::new();
    hasher.update(machine_id_hash.as_bytes());
    hasher.update(STORAGE_SALT);
    let digest = hasher.finalize();
    *Key::from_slice(&digest)
}

pub struct EncryptedStorage {
    file_path: PathBuf,
}

impl EncryptedStorage {
    pub fn new(app_data_dir: &Path) -> Self {
        Self {
            file_path: app_data_dir.join("license_state.bin"),
        }
    }

    pub fn save(&self, machine_id_hash: &str, data: &PersistedLicense) -> Result<(), String> {
        if let Some(parent) = self.file_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("No se pudo crear el directorio de datos: {e}"))?;
        }

        let plaintext = serde_json::to_vec(data)
            .map_err(|e| format!("Error serializando estado de licencia: {e}"))?;

        let key = derive_key(machine_id_hash);
        let cipher = ChaCha20Poly1305::new(&key);

        let mut nonce_bytes = [0u8; NONCE_LEN];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(nonce, plaintext.as_ref())
            .map_err(|_| "Error cifrando estado de licencia.".to_string())?;

        let mut payload = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        payload.extend_from_slice(&nonce_bytes);
        payload.extend_from_slice(&ciphertext);

        fs::write(&self.file_path, payload)
            .map_err(|e| format!("Error guardando estado cifrado: {e}"))?;

        Ok(())
    }

    pub fn load(&self, machine_id_hash: &str) -> Result<Option<PersistedLicense>, String> {
        if !self.file_path.exists() {
            return Ok(None);
        }

        let raw = fs::read(&self.file_path)
            .map_err(|e| format!("Error leyendo estado cifrado: {e}"))?;

        if raw.len() <= NONCE_LEN {
            return Err("Archivo de licencia corrupto.".to_string());
        }

        let (nonce_bytes, ciphertext) = raw.split_at(NONCE_LEN);
        let key = derive_key(machine_id_hash);
        let cipher = ChaCha20Poly1305::new(&key);
        let nonce = Nonce::from_slice(nonce_bytes);

        let plaintext = cipher
            .decrypt(nonce, ciphertext)
            .map_err(|_| "Fallo de integridad en almacenamiento local de licencia.".to_string())?;

        let parsed: PersistedLicense = serde_json::from_slice(&plaintext)
            .map_err(|e| format!("Estado de licencia inválido: {e}"))?;

        Ok(Some(parsed))
    }

    pub fn clear(&self) {
        let _ = fs::remove_file(&self.file_path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("audiohub_test_{name}_{nanos}"))
    }

    #[test]
    fn roundtrip_and_tamper_detection() {
        let dir = temp_dir("storage");
        let storage = EncryptedStorage::new(&dir);
        let mid = "a".repeat(64);
        let other_mid = "b".repeat(64);

        let data = PersistedLicense {
            jwt: "header.payload.sig".to_string(),
            last_verified_timestamp: 1_750_000_000,
        };

        storage.save(&mid, &data).expect("save should succeed");
        let loaded = storage.load(&mid).expect("load should succeed");
        assert_eq!(loaded, Some(data));

        // Copiar a otra máquina (otro machine_id_hash) debe fallar AEAD
        let wrong_machine = storage.load(&other_mid);
        assert!(wrong_machine.is_err());

        storage.clear();
        let _ = fs::remove_dir_all(dir);
    }
}
