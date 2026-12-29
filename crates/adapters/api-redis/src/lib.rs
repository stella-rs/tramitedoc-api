//! Redis sign sessions: `td:sign-session:{id}` JSON, `:original`/`:signed` PDFs, `:claim` (SET NX); all expire.

use api_domain::{
    BoxFuture, DomainError, Result, SessionOptions, SessionPlacement, SessionStatus, SignSession,
    SignSessionStore, SignerIdentity,
};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use redis::AsyncCommands;
use redis::aio::ConnectionManager;
use serde::{Deserialize, Serialize};

const PREFIX: &str = "td:sign-session:";

/// Reconnecting Redis connection (implements [`SignSessionStore`]).
#[derive(Clone)]
pub struct Redis {
    conn: ConnectionManager,
}

fn err(e: redis::RedisError) -> DomainError {
    DomainError::unavailable(format!("redis: {e}"))
}

fn key(id: &str, part: &str) -> String {
    if part.is_empty() {
        format!("{PREFIX}{id}")
    } else {
        format!("{PREFIX}{id}:{part}")
    }
}

impl Redis {
    /// `redis://[:password@]host:6379/0`; fails if Redis doesn't answer.
    pub async fn connect(url: &str) -> Result<Self> {
        let client = redis::Client::open(url).map_err(err)?;
        let conn = ConnectionManager::new(client).await.map_err(err)?;
        let mut me = Self { conn };
        me.ping().await?;
        Ok(me)
    }

    pub async fn ping(&mut self) -> Result<()> {
        redis::cmd("PING")
            .query_async::<String>(&mut self.conn)
            .await
            .map(|_| ())
            .map_err(err)
    }

    async fn set_bytes(&self, k: String, v: &[u8], ttl: u64) -> Result<()> {
        let mut c = self.conn.clone();
        c.set_ex::<_, _, ()>(k, v, ttl).await.map_err(err)
    }

    async fn get_bytes(&self, k: String) -> Result<Option<Vec<u8>>> {
        let mut c = self.conn.clone();
        c.get(k).await.map_err(err)
    }
}

#[derive(Serialize, Deserialize)]
struct Stored {
    id: String,
    api_key_id: String,
    ticket_hash: String,
    signer: StoredSigner,
    filename: String,
    options: StoredOptions,
    original_hash: String,
    expected_signatures: usize,
    status: String,
    error: Option<String>,
    created_at: i64,
    expires_at: i64,
}

#[derive(Serialize, Deserialize)]
struct StoredSigner {
    subject: String,
    name: String,
    email: String,
    dni: String,
    mfa: bool,
    auth_time: Option<i64>,
    /// Absent in sessions stored before entities.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tenant_id: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct StoredOptions {
    visto_bueno: bool,
    motivo: String,
    cargo: String,
    lugar: String,
    page_mode: String,
    pages: Vec<i64>,
    stamp_x: f64,
    stamp_y: f64,
    vb_orden: u32,
    tsa_url: String,
    logo_url: String,
    /// Absent in sessions stored before stamp styles.
    #[serde(default)]
    stamp_style: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    logo_png_base64: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    logo_label: bool,
    /// Absent in sessions stored before letterhead sessions.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    membrete: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    lugar_y_fecha: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    nombre_doc: String,
    /// Absent in sessions stored before several positions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    placements: Vec<StoredPlacement>,
}

#[derive(Serialize, Deserialize)]
struct StoredPlacement {
    page_mode: String,
    pages: Vec<i64>,
    stamp_x: f64,
    stamp_y: f64,
}

fn to_json(s: &SignSession) -> Result<String> {
    let (u, o) = (&s.signer, &s.options);
    let stored = Stored {
        id: s.id.clone(),
        api_key_id: s.api_key_id.clone(),
        ticket_hash: s.ticket_hash.clone(),
        signer: StoredSigner {
            subject: u.subject.clone(),
            name: u.name.clone(),
            email: u.email.clone(),
            dni: u.dni.clone(),
            mfa: u.mfa,
            auth_time: u.auth_time,
            tenant_id: u.tenant_id.clone(),
        },
        filename: s.filename.clone(),
        options: StoredOptions {
            visto_bueno: o.visto_bueno,
            motivo: o.motivo.clone(),
            cargo: o.cargo.clone(),
            lugar: o.lugar.clone(),
            page_mode: o.page_mode.clone(),
            pages: o.pages.clone(),
            stamp_x: o.stamp_x,
            stamp_y: o.stamp_y,
            vb_orden: o.vb_orden,
            tsa_url: o.tsa_url.clone(),
            logo_url: o.logo_url.clone(),
            stamp_style: o.stamp_style.clone(),
            logo_png_base64: o.logo_png.as_ref().map(|b| STANDARD.encode(b)),
            logo_label: o.logo_label,
            membrete: o.membrete,
            lugar_y_fecha: o.lugar_y_fecha.clone(),
            nombre_doc: o.nombre_doc.clone(),
            placements: o
                .placements
                .iter()
                .map(|p| StoredPlacement {
                    page_mode: p.page_mode.clone(),
                    pages: p.pages.clone(),
                    stamp_x: p.stamp_x,
                    stamp_y: p.stamp_y,
                })
                .collect(),
        },
        original_hash: s.original_hash.clone(),
        expected_signatures: s.expected_signatures,
        status: s.status.as_str().into(),
        error: s.error.clone(),
        created_at: s.created_at,
        expires_at: s.expires_at,
    };
    serde_json::to_string(&stored).map_err(|e| DomainError::internal(format!("sesión: {e}")))
}

fn from_json(raw: &str) -> Result<SignSession> {
    let s: Stored =
        serde_json::from_str(raw).map_err(|e| DomainError::internal(format!("sesión: {e}")))?;
    let (u, o) = (s.signer, s.options);
    Ok(SignSession {
        id: s.id,
        api_key_id: s.api_key_id,
        ticket_hash: s.ticket_hash,
        signer: SignerIdentity {
            subject: u.subject,
            name: u.name,
            email: u.email,
            dni: u.dni,
            mfa: u.mfa,
            auth_time: u.auth_time,
            tenant_id: u.tenant_id,
        },
        filename: s.filename,
        options: SessionOptions {
            visto_bueno: o.visto_bueno,
            motivo: o.motivo,
            cargo: o.cargo,
            lugar: o.lugar,
            page_mode: o.page_mode,
            pages: o.pages,
            stamp_x: o.stamp_x,
            stamp_y: o.stamp_y,
            vb_orden: o.vb_orden,
            tsa_url: o.tsa_url,
            logo_url: o.logo_url,
            stamp_style: o.stamp_style,
            logo_png: o
                .logo_png_base64
                .map(|b| STANDARD.decode(b))
                .transpose()
                .map_err(|e| DomainError::internal(format!("sesión: logo ilegible: {e}")))?,
            logo_label: o.logo_label,
            membrete: o.membrete,
            lugar_y_fecha: o.lugar_y_fecha,
            nombre_doc: o.nombre_doc,
            placements: o
                .placements
                .into_iter()
                .map(|p| SessionPlacement {
                    page_mode: p.page_mode,
                    pages: p.pages,
                    stamp_x: p.stamp_x,
                    stamp_y: p.stamp_y,
                })
                .collect(),
        },
        original_hash: s.original_hash,
        expected_signatures: s.expected_signatures,
        status: SessionStatus::parse(&s.status)
            .ok_or_else(|| DomainError::internal(format!("estado desconocido: {}", s.status)))?,
        error: s.error,
        created_at: s.created_at,
        expires_at: s.expires_at,
    })
}

impl SignSessionStore for Redis {
    fn create<'a>(
        &'a self,
        session: &'a SignSession,
        original: &'a [u8],
        ttl_secs: u64,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let json = to_json(session)?;
            self.set_bytes(key(&session.id, "original"), original, ttl_secs)
                .await?;
            self.set_bytes(key(&session.id, ""), json.as_bytes(), ttl_secs)
                .await
        })
    }

    fn get<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<SignSession>>> {
        Box::pin(async move {
            match self.get_bytes(key(id, "")).await? {
                Some(raw) => from_json(&String::from_utf8_lossy(&raw)).map(Some),
                None => Ok(None),
            }
        })
    }

    fn original<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>>> {
        Box::pin(self.get_bytes(key(id, "original")))
    }

    fn claim_completion<'a>(&'a self, id: &'a str, ttl_secs: u64) -> BoxFuture<'a, Result<bool>> {
        Box::pin(async move {
            let mut c = self.conn.clone();
            let set: Option<String> = redis::cmd("SET")
                .arg(key(id, "claim"))
                .arg(1)
                .arg("NX")
                .arg("EX")
                .arg(ttl_secs)
                .query_async(&mut c)
                .await
                .map_err(err)?;
            Ok(set.is_some())
        })
    }

    fn finish<'a>(
        &'a self,
        session: &'a SignSession,
        signed: Option<&'a [u8]>,
        ttl_secs: u64,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let json = to_json(session)?;
            if let Some(pdf) = signed {
                self.set_bytes(key(&session.id, "signed"), pdf, ttl_secs)
                    .await?;
            }
            self.set_bytes(key(&session.id, ""), json.as_bytes(), ttl_secs)
                .await?;
            let mut c = self.conn.clone();
            c.del::<_, ()>(key(&session.id, "original"))
                .await
                .map_err(err)
        })
    }

    fn signed<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>>> {
        Box::pin(self.get_bytes(key(id, "signed")))
    }
}

#[cfg(test)]
mod tests;
