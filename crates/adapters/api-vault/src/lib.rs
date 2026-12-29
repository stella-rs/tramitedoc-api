//! Master-key encryption: `v1 | 12-byte nonce | AES-256-GCM(ciphertext + tag)`; the key is 32 bytes in base64.

mod keys;

pub use keys::Argon2Keys;

use aes_gcm::aead::{Aead, AeadCore, KeyInit, OsRng};
use aes_gcm::{Aes256Gcm, Nonce};
use api_domain::{DomainError, Result, SecretBox};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;

const VERSION: u8 = 1;
const NONCE_LEN: usize = 12;

pub struct Vault {
    cipher: Aes256Gcm,
}

impl Vault {
    /// `key_b64`: 32 random bytes in base64 (`openssl rand -base64 32`).
    pub fn from_base64(key_b64: &str) -> Result<Self> {
        let key = STANDARD
            .decode(key_b64.trim())
            .map_err(|_| DomainError::invalid("CERT_MASTER_KEY no es base64"))?;
        let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| {
            DomainError::invalid("CERT_MASTER_KEY debe tener 32 bytes (base64 de 32 bytes)")
        })?;
        Ok(Self { cipher })
    }
}

impl SecretBox for Vault {
    fn seal(&self, plain: &[u8]) -> Result<Vec<u8>> {
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let ct = self
            .cipher
            .encrypt(&nonce, plain)
            .map_err(|_| DomainError::internal("no se pudo cifrar"))?;
        let mut out = Vec::with_capacity(1 + NONCE_LEN + ct.len());
        out.push(VERSION);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    fn open(&self, sealed: &[u8]) -> Result<Vec<u8>> {
        if sealed.len() <= 1 + NONCE_LEN || sealed[0] != VERSION {
            return Err(DomainError::internal(
                "certificado cifrado con formato desconocido",
            ));
        }
        let nonce = Nonce::from_slice(&sealed[1..1 + NONCE_LEN]);
        self.cipher
            .decrypt(nonce, &sealed[1 + NONCE_LEN..])
            .map_err(|_| {
                DomainError::internal(
                    "no se pudo descifrar el certificado (¿cambió CERT_MASTER_KEY?)",
                )
            })
    }
}

/// Without a master key: server certificates are off.
pub struct NoVault;

impl SecretBox for NoVault {
    fn seal(&self, _: &[u8]) -> Result<Vec<u8>> {
        Err(off())
    }
    fn open(&self, _: &[u8]) -> Result<Vec<u8>> {
        Err(off())
    }
}

fn off() -> DomainError {
    DomainError::unavailable("Certificados en servidor deshabilitados: falta CERT_MASTER_KEY")
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

    #[test]
    fn seal_open_and_tamper() {
        let v = Vault::from_base64(KEY).unwrap();
        let sealed = v.seal(b"pfx").unwrap();
        assert_ne!(v.seal(b"pfx").unwrap(), sealed, "nonce aleatorio");
        assert_eq!(v.open(&sealed).unwrap(), b"pfx");
        let mut bad = sealed.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(v.open(&bad).is_err());
        let other = Vault::from_base64(&STANDARD.encode([9u8; 32])).unwrap();
        assert!(other.open(&sealed).is_err());
        assert!(Vault::from_base64("Zm9v").is_err());
    }
}
