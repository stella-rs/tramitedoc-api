//! Certificate keys hashed with Argon2id (OWASP parameters: 19 MiB, 2 passes, 1 lane) and a random salt.

use api_domain::{BoxFuture, CertificateKeyHasher, DomainError, Result};
use argon2::Argon2;
use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{Error, PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use tokio::sync::Semaphore;

/// Each takes 19 MiB and a CPU for some milliseconds.
const AT_ONCE: usize = 4;

pub struct Argon2Keys {
    slots: Semaphore,
}

impl Default for Argon2Keys {
    fn default() -> Self {
        Self {
            slots: Semaphore::new(AT_ONCE),
        }
    }
}

fn failed(what: impl std::fmt::Display) -> DomainError {
    DomainError::internal(format!("clave del certificado: {what}"))
}

impl Argon2Keys {
    /// Off the async threads, a few at a time.
    async fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let _slot = self.slots.acquire().await.map_err(failed)?;
        tokio::task::spawn_blocking(work).await.map_err(failed)?
    }
}

impl CertificateKeyHasher for Argon2Keys {
    fn hash<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<String>> {
        let key = key.to_string();
        Box::pin(self.run(move || {
            let salt = SaltString::generate(&mut OsRng);
            Argon2::default()
                .hash_password(key.as_bytes(), &salt)
                .map(|h| h.to_string())
                .map_err(failed)
        }))
    }

    fn verify<'a>(&'a self, key: &'a str, hash: &'a str) -> BoxFuture<'a, Result<bool>> {
        let (key, hash) = (key.to_string(), hash.to_string());
        Box::pin(self.run(move || {
            let parsed = PasswordHash::new(&hash).map_err(failed)?;
            match Argon2::default().verify_password(key.as_bytes(), &parsed) {
                Ok(()) => Ok(true),
                Err(Error::Password) => Ok(false),
                Err(e) => Err(failed(e)),
            }
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn argon2id_salted() {
        let keys = Argon2Keys::default();
        let hash = keys.hash("clave ñ 123").await.unwrap();
        assert!(
            hash.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"),
            "{hash}"
        );
        assert!(!hash.contains("clave"));
        assert_ne!(
            keys.hash("clave ñ 123").await.unwrap(),
            hash,
            "sal aleatoria"
        );
        assert!(keys.verify("clave ñ 123", &hash).await.unwrap());
        assert!(!keys.verify("clave ñ 124", &hash).await.unwrap());
        assert!(keys.verify("x", "no es un hash").await.is_err());
    }
}
