use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ed25519_dalek::{pkcs8::DecodePublicKey, Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

const EMBEDDED_PUBLIC_KEY_PEM: &str = include_str!("../keys/ed25519_public.pem");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwtHeader {
    pub alg: String,
    pub typ: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UserJwtClaims {
    pub sub: String,
    pub role: String,
    pub mid: String,
    pub sid: String,
    pub sub_exp: u64,
    pub exp: u64,
    pub iat: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    InvalidFormat,
    InvalidSignature,
    MachineMismatch,
    Expired,
    ClockTampered,
    Internal(String),
}

pub fn current_os_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn verify_clock_watermark(
    os_utc_secs: u64,
    last_verified_timestamp: u64,
    tolerance_secs: u64,
) -> Result<(), VerifyError> {
    if os_utc_secs.saturating_add(tolerance_secs) < last_verified_timestamp {
        return Err(VerifyError::ClockTampered);
    }
    Ok(())
}

pub fn verify_user_jwt(
    token: &str,
    expected_machine_id_hash: &str,
    reference_unix_secs: u64,
) -> Result<UserJwtClaims, VerifyError> {
    verify_user_jwt_with_pem(
        token,
        EMBEDDED_PUBLIC_KEY_PEM,
        expected_machine_id_hash,
        reference_unix_secs,
    )
}

pub fn verify_user_jwt_with_pem(
    token: &str,
    public_key_pem: &str,
    expected_machine_id_hash: &str,
    reference_unix_secs: u64,
) -> Result<UserJwtClaims, VerifyError> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(VerifyError::InvalidFormat);
    }

    let header_bytes = URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|_| VerifyError::InvalidFormat)?;
    let header: JwtHeader =
        serde_json::from_slice(&header_bytes).map_err(|_| VerifyError::InvalidFormat)?;
    if header.alg != "EdDSA" {
        return Err(VerifyError::InvalidSignature);
    }

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|_| VerifyError::InvalidFormat)?;
    let signature = Signature::from_slice(&sig_bytes).map_err(|_| VerifyError::InvalidSignature)?;

    let verifying_key = VerifyingKey::from_public_key_pem(public_key_pem)
        .map_err(|e| VerifyError::Internal(format!("Llave pública Ed25519 inválida: {e}")))?;

    let signing_input = format!("{}.{}", parts[0], parts[1]);
    verifying_key
        .verify(signing_input.as_bytes(), &signature)
        .map_err(|_| VerifyError::InvalidSignature)?;

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|_| VerifyError::InvalidFormat)?;
    let claims: UserJwtClaims =
        serde_json::from_slice(&payload_bytes).map_err(|_| VerifyError::InvalidFormat)?;

    if claims.mid != expected_machine_id_hash {
        return Err(VerifyError::MachineMismatch);
    }

    if claims.exp <= reference_unix_secs {
        return Err(VerifyError::Expired);
    }

    Ok(claims)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{pkcs8::EncodePublicKey, Signer, SigningKey};

    fn sign_test_jwt(signing_key: &SigningKey, claims: &UserJwtClaims) -> String {
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA","typ":"JWT"}"#);
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
        let signing_input = format!("{header}.{payload}");
        let sig = signing_key.sign(signing_input.as_bytes());
        let sig_b64 = URL_SAFE_NO_PAD.encode(sig.to_bytes());
        format!("{signing_input}.{sig_b64}")
    }

    #[test]
    fn verifies_valid_jwt_and_rejects_tampering_and_clock_rollback() {
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let pem = signing_key
            .verifying_key()
            .to_public_key_pem(Default::default())
            .unwrap();
        let mid = "c".repeat(64);
        let now = 1_750_000_000u64;

        let claims = UserJwtClaims {
            sub: "user-1".to_string(),
            role: "user".to_string(),
            mid: mid.clone(),
            sid: "session-1".to_string(),
            sub_exp: now + 30 * 86400,
            exp: now + 7 * 86400,
            iat: now,
        };

        let token = sign_test_jwt(&signing_key, &claims);
        assert!(verify_user_jwt_with_pem(&token, &pem, &mid, now + 10).is_ok());

        // Expirado
        assert_eq!(
            verify_user_jwt_with_pem(&token, &pem, &mid, claims.exp + 1),
            Err(VerifyError::Expired)
        );

        // Máquina incorrecta
        assert_eq!(
            verify_user_jwt_with_pem(&token, &pem, &"d".repeat(64), now + 10),
            Err(VerifyError::MachineMismatch)
        );

        // Firma alterada
        let tampered = format!("{token}x");
        assert!(verify_user_jwt_with_pem(&tampered, &pem, &mid, now + 10).is_err());

        // Retroceso de reloj offline
        assert_eq!(
            verify_clock_watermark(now - 3600, now, 5),
            Err(VerifyError::ClockTampered)
        );
        assert!(verify_clock_watermark(now - 3, now, 5).is_ok());
    }
}
