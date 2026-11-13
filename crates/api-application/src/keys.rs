//! API key format, hashing and identifier helpers shared by the server use cases.

use sha2::{Digest, Sha256};
use td_domain::ports::SecureRandom;
use td_domain::{DomainError, Result};

pub const KEY_PREFIX: &str = "tda_";
pub const INVALID_KEY: &str = "API key inválida o inactiva";

/// Stored SHA-256 hex of the key; unsalted on purpose (256-bit random keys, 1.x keys keep working).
pub fn hash_key(raw: &str) -> String {
    hex(&Sha256::digest(raw.as_bytes()))
}

pub(super) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `tda_` + 64 hex chars (32 random bytes), like `secrets.token_hex(32)`.
pub fn generate_key(random: &dyn SecureRandom) -> Result<String> {
    let mut buf = [0u8; 32];
    random.fill(&mut buf)?;
    Ok(format!("{KEY_PREFIX}{}", hex(&buf)))
}

/// Length of a key's public slug.
pub const SLUG_LEN: usize = 18;
const SLUG_ALPHABET: &[u8; 36] = b"abcdefghijklmnopqrstuvwxyz0123456789";

/// 18 random `[a-z0-9]` chars (rejection sampling, so every char is equally likely).
pub fn generate_slug(random: &dyn SecureRandom) -> Result<String> {
    let mut out = String::with_capacity(SLUG_LEN);
    let mut buf = [0u8; 32];
    while out.len() < SLUG_LEN {
        random.fill(&mut buf)?;
        for b in buf.iter().filter(|&&b| b < 252) {
            if out.len() == SLUG_LEN {
                break;
            }
            out.push(SLUG_ALPHABET[(b % 36) as usize] as char);
        }
    }
    Ok(out)
}

/// 18 chars of `[a-z0-9]`.
pub fn is_slug(s: &str) -> bool {
    s.len() == SLUG_LEN
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// `urllib.parse.urlparse(url).hostname`: lowercase host without port, userinfo or IPv6 brackets.
pub fn url_host(url: &str) -> Option<String> {
    let rest = match url.find("://") {
        Some(i)
            if url[..i]
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c)) =>
        {
            &url[i + 3..]
        }
        _ => url.strip_prefix("//")?,
    };
    let netloc = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = netloc.rsplit_once('@').map_or(netloc, |(_, h)| h);
    let host = if let Some(v6) = host.strip_prefix('[') {
        v6.split(']').next().unwrap_or("")
    } else {
        host.split(':').next().unwrap_or("")
    };
    (!host.is_empty()).then(|| host.to_lowercase())
}

/// Textual UUID (`8-4-4-4-12` hex), as the `uuid` column requires.
pub fn check_key_id(id: &str) -> Result<()> {
    if is_uuid(id) {
        Ok(())
    } else {
        Err(DomainError::invalid(format!(
            "id de API key inválido: {id:?}"
        )))
    }
}

pub(super) fn is_uuid(id: &str) -> bool {
    id.len() == 36
        && id.char_indices().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == '-',
            _ => c.is_ascii_hexdigit(),
        })
}

#[cfg(test)]
mod slug_tests {
    use super::*;

    struct Seq(std::sync::atomic::AtomicU8);
    impl SecureRandom for Seq {
        fn fill(&self, buf: &mut [u8]) -> Result<()> {
            for b in buf {
                *b = self.0.fetch_add(7, std::sync::atomic::Ordering::Relaxed);
            }
            Ok(())
        }
    }

    #[test]
    fn slugs_are_18_lowercase_alphanumerics() {
        let rng = Seq(std::sync::atomic::AtomicU8::new(250));
        for _ in 0..50 {
            let s = generate_slug(&rng).unwrap();
            assert!(is_slug(&s), "{s}");
        }
        for bad in [
            "",
            "abc",
            "ABCDEFGHIJKLMNOPQR",
            "abcdefghijklmnopq-",
            "abcdefghijklmnopqrs",
        ] {
            assert!(!is_slug(bad), "{bad}");
        }
    }
}
