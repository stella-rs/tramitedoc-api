//! In-memory sign sessions and a fixed signer table (tests and development without Redis or Zitadel).

use std::collections::HashMap;
use std::sync::Mutex;

use api_domain::*;
use td_domain::Result;
use td_domain::ports::BoxFuture;

use super::ready;

#[derive(Default)]
struct Entry {
    session: Option<SignSession>,
    original: Vec<u8>,
    signed: Option<Vec<u8>>,
    claimed: bool,
}

/// Sessions without expiry: the use cases already reject sessions past `expires_at`.
#[derive(Default)]
pub struct MemorySessions {
    rows: Mutex<HashMap<String, Entry>>,
}

impl SignSessionStore for MemorySessions {
    fn create<'a>(
        &'a self,
        session: &'a SignSession,
        original: &'a [u8],
        _ttl_secs: u64,
    ) -> BoxFuture<'a, Result<()>> {
        let entry = Entry {
            session: Some(session.clone()),
            original: original.to_vec(),
            ..Default::default()
        };
        self.rows.lock().unwrap().insert(session.id.clone(), entry);
        ready(Ok(()))
    }
    fn get<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<SignSession>>> {
        let rows = self.rows.lock().unwrap();
        ready(Ok(rows.get(id).and_then(|e| e.session.clone())))
    }
    fn original<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>>> {
        let rows = self.rows.lock().unwrap();
        ready(Ok(rows.get(id).map(|e| e.original.clone())))
    }
    fn claim_completion<'a>(&'a self, id: &'a str, _ttl: u64) -> BoxFuture<'a, Result<bool>> {
        let mut rows = self.rows.lock().unwrap();
        ready(Ok(rows
            .get_mut(id)
            .is_some_and(|e| !std::mem::replace(&mut e.claimed, true))))
    }
    fn finish<'a>(
        &'a self,
        session: &'a SignSession,
        signed: Option<&'a [u8]>,
        _ttl_secs: u64,
    ) -> BoxFuture<'a, Result<()>> {
        let mut rows = self.rows.lock().unwrap();
        if let Some(e) = rows.get_mut(&session.id) {
            e.session = Some(session.clone());
            e.signed = signed.map(<[u8]>::to_vec);
        }
        ready(Ok(()))
    }
    fn signed<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>>> {
        let rows = self.rows.lock().unwrap();
        ready(Ok(rows.get(id).and_then(|e| e.signed.clone())))
    }
}

/// Token → user table; unknown tokens are rejected and an empty table means signer auth is off.
#[derive(Default)]
pub struct StaticSigners {
    pub users: HashMap<String, SignerIdentity>,
    /// Token → issuer that "signed" it; tokens not listed come from the global issuer.
    pub issuers: HashMap<String, String>,
}

impl SignerAuthenticator for StaticSigners {
    fn authenticate<'a>(
        &'a self,
        token: &'a str,
        issuer: Option<&'a SignerIssuer>,
    ) -> BoxFuture<'a, Result<SignerIdentity>> {
        let invalid = || td_domain::DomainError::unauthenticated("Token de firmante inválido");
        ready(if self.users.is_empty() {
            Err(td_domain::DomainError::internal(
                "Firmantes no configurados (ZITADEL_PROJECT_ID)",
            ))
        } else if self.issuers.get(token).map(String::as_str) != issuer.map(|i| i.issuer.as_str()) {
            // Like Zitadel: a token only validates against the issuer that minted it.
            Err(invalid())
        } else {
            self.users.get(token).cloned().ok_or_else(invalid)
        })
    }
}

/// Store used when Redis is not configured: every call answers that DNIe sessions are off.
pub struct DisabledSessions;

fn off<'a, T: Send + 'a>() -> BoxFuture<'a, Result<T>> {
    ready(Err(td_domain::DomainError::unavailable(
        "Firma con DNIe deshabilitada: falta configurar Redis (REDIS_URL)",
    )))
}

impl SignSessionStore for DisabledSessions {
    fn create<'a>(&'a self, _: &'a SignSession, _: &'a [u8], _: u64) -> BoxFuture<'a, Result<()>> {
        off()
    }
    fn get<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<Option<SignSession>>> {
        off()
    }
    fn original<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>>> {
        off()
    }
    fn claim_completion<'a>(&'a self, _: &'a str, _: u64) -> BoxFuture<'a, Result<bool>> {
        off()
    }
    fn finish<'a>(
        &'a self,
        _: &'a SignSession,
        _: Option<&'a [u8]>,
        _: u64,
    ) -> BoxFuture<'a, Result<()>> {
        off()
    }
    fn signed<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>>> {
        off()
    }
}
