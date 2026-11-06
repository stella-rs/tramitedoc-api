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
