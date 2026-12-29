//! The key ("clave") that protects a server certificate: only its Argon2id hash is stored, and every signature asks for it.

use crate::{BoxFuture, DomainError, Micros, Result};

/// Characters.
pub const MIN_CERTIFICATE_KEY: usize = 8;
pub const MAX_CERTIFICATE_KEY: usize = 128;
/// Wrong keys in a row that lock the certificate.
pub const MAX_KEY_FAILURES: i32 = 5;
pub const KEY_LOCK_MINUTES: i64 = 15;

const MINUTE: Micros = 60 * 1_000_000;

/// Why a certificate didn't open with the key it was given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyRefusal {
    /// None was sent: the client must ask the user for it.
    Required,
    Wrong {
        attempts_left: i32,
    },
    Locked {
        minutes: i64,
    },
}

impl KeyRefusal {
    /// Machine-readable code of the REST error.
    pub fn code(self) -> &'static str {
        match self {
            Self::Required => "certificate_key_required",
            Self::Wrong { .. } => "certificate_key_invalid",
            Self::Locked { .. } => "certificate_key_locked",
        }
    }
}

impl std::fmt::Display for KeyRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Required => f.write_str("El certificado está protegido: ingrese su clave"),
            Self::Wrong { attempts_left: 1 } => {
                f.write_str("La clave del certificado no es correcta: queda 1 intento")
            }
            Self::Wrong { attempts_left } => write!(
                f,
                "La clave del certificado no es correcta: quedan {attempts_left} intentos"
            ),
            Self::Locked { minutes } => write!(
                f,
                "El certificado está bloqueado por varias claves incorrectas: vuelva a intentarlo en {minutes} min"
            ),
        }
    }
}

impl From<KeyRefusal> for DomainError {
    fn from(r: KeyRefusal) -> Self {
        DomainError::forbidden(r.to_string())
    }
}

/// Stored key of a certificate and its failed attempts. No `Debug`: it holds the hash.
#[derive(Clone, PartialEq, Eq)]
pub struct CertificateKeyState {
    /// PHC string (`$argon2id$…`).
    pub hash: String,
    pub failures: i32,
    pub locked_until: Option<Micros>,
}

impl CertificateKeyState {
    pub fn new(hash: String) -> Self {
        Self {
            hash,
            failures: 0,
            locked_until: None,
        }
    }

    pub fn locked(&self, now: Micros) -> Option<KeyRefusal> {
        self.locked_until
            .filter(|t| *t > now)
            .map(|t| KeyRefusal::Locked {
                minutes: (t - now + MINUTE - 1) / MINUTE,
            })
    }

    /// Counts a verified attempt. Runs with the row locked: one that ends once the certificate is locked
    /// is refused even with the right key, so attempts in parallel never get more guesses.
    pub fn settle(&mut self, matches: bool, now: Micros) -> std::result::Result<(), KeyRefusal> {
        if let Some(locked) = self.locked(now) {
            return Err(locked);
        }
        self.locked_until = None;
        if matches {
            self.failures = 0;
            return Ok(());
        }
        self.failures += 1;
        if self.failures < MAX_KEY_FAILURES {
            return Err(KeyRefusal::Wrong {
                attempts_left: MAX_KEY_FAILURES - self.failures,
            });
        }
        self.failures = 0;
        self.locked_until = Some(now + KEY_LOCK_MINUTES * MINUTE);
        Err(KeyRefusal::Locked {
            minutes: KEY_LOCK_MINUTES,
        })
    }
}

/// Slow, salted hash of the keys (implemented by `api-vault` with Argon2id).
pub trait CertificateKeyHasher: Send + Sync {
    fn hash<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<String>>;
    fn verify<'a>(&'a self, key: &'a str, hash: &'a str) -> BoxFuture<'a, Result<bool>>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locks_after_five_failures_and_opens_again() {
        let mut s = CertificateKeyState::new("h".into());
        for left in (1..MAX_KEY_FAILURES).rev() {
            let wrong = KeyRefusal::Wrong {
                attempts_left: left,
            };
            assert_eq!(s.settle(false, 0), Err(wrong));
        }
        let locked = |minutes| Err(KeyRefusal::Locked { minutes });
        assert_eq!(s.settle(false, 0), locked(15));
        // Locked: not even the right key, and it doesn't extend the lock.
        assert_eq!(s.settle(true, MINUTE), locked(14));
        assert_eq!(s.settle(false, 15 * MINUTE - 1), locked(1));
        assert_eq!(s.settle(true, 15 * MINUTE), Ok(()));
        assert!(s.locked_until.is_none());
        // A right one forgets the failures before it.
        s.settle(false, 0).unwrap_err();
        s.settle(true, 0).unwrap();
        assert_eq!(s.failures, 0);
    }
}
