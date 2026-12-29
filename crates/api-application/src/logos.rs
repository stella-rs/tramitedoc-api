//! Per-system logos: admin upload (validated PNG) and the fallback logo a signature uses.

use api_domain::{
    ApiKey, LOGO_KINDS, NewSystemLogo, SystemLogo, SystemLogoRepository, TenantLogo,
    TenantLogoRepository,
};
use sha2::{Digest, Sha256};
use td_application::{SignKind, SignOptions};
use td_domain::{DomainError, Result};
use tracing::{info, warn};

use super::ServerUseCases;
use super::keys::hex;

/// Largest PNG accepted (bytes).
pub const MAX_LOGO_BYTES: usize = 512 * 1024;
/// Largest side accepted (pixels).
pub const MAX_LOGO_SIDE: u32 = 2000;
const PNG_MAGIC: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

pub(crate) fn not_found() -> DomainError {
    DomainError::not_found("Logo no encontrado")
}

/// One of [`LOGO_KINDS`] (trimmed, lowercase).
pub fn check_logo_kind(raw: &str) -> Result<&'static str> {
    let kind = raw.trim().to_ascii_lowercase();
    LOGO_KINDS
        .iter()
        .find(|k| **k == kind)
        .copied()
        .ok_or_else(|| {
            DomainError::invalid(format!(
                "Tipo de logo inválido: {raw:?} (valores: firma, visto_bueno, solo_logo, recibido, membrete)"
            ))
        })
}

/// PNG within [`MAX_LOGO_BYTES`] and [`MAX_LOGO_SIDE`] that fully decodes; returns (width, height).
pub fn validate_logo_png(png: &[u8]) -> Result<(u32, u32)> {
    if !png.starts_with(PNG_MAGIC) {
        return Err(DomainError::invalid("El logo debe ser una imagen PNG"));
    }
    if png.len() > MAX_LOGO_BYTES {
        return Err(DomainError::invalid(format!(
            "El logo pesa {} KB; el máximo es {} KB",
            png.len().div_ceil(1024),
            MAX_LOGO_BYTES / 1024
        )));
    }
    let bad = |e: png::DecodingError| DomainError::invalid(format!("PNG ilegible: {e}"));
    let mut reader = png::Decoder::new(std::io::Cursor::new(png))
        .read_info()
        .map_err(bad)?;
    let (w, h) = (reader.info().width, reader.info().height);
    if w == 0 || h == 0 || w > MAX_LOGO_SIDE || h > MAX_LOGO_SIDE {
        return Err(DomainError::invalid(format!(
            "El logo mide {w}×{h} px; cada lado debe medir como máximo {MAX_LOGO_SIDE} px"
        )));
    }
    let size = reader
        .output_buffer_size()
        .ok_or_else(|| DomainError::invalid("PNG ilegible: imagen demasiado grande"))?;
    let mut buf = vec![0u8; size];
    reader.next_frame(&mut buf).map_err(bad)?;
    Ok((w, h))
}

/// Logo kind a signature uses: `membrete` or its stamp style (`""` follows `visto_bueno`); `None` if unknown.
pub fn logo_kind_for(kind: SignKind, stamp_style: &str, visto_bueno: bool) -> Option<&'static str> {
    if kind == SignKind::Membrete {
        return Some("membrete");
    }
    match stamp_style.trim().to_ascii_lowercase().as_str() {
        "" if visto_bueno => Some("visto_bueno"),
        "" | "firma" => Some("firma"),
        "visto_bueno" => Some("visto_bueno"),
        "solo_logo" => Some("solo_logo"),
        "recibido" => Some("recibido"),
        _ => None,
    }
}

impl ServerUseCases {
    /// Key by UUID or slug, for the logo routes.
    async fn logo_key(&self, key_ref: &str) -> Result<ApiKey> {
        Ok(self.get_key_by_ref(key_ref).await?.0)
    }

    /// The key's own logos and those it inherits from its entity (empty without one).
    pub async fn list_logos(&self, key_ref: &str) -> Result<(Vec<SystemLogo>, Vec<TenantLogo>)> {
        let key = self.logo_key(key_ref).await?;
        let inherited = match &key.tenant_id {
            Some(t) => self.tenant_logos.list(t).await?,
            None => Vec::new(),
        };
        Ok((self.logos.list(&key.id).await?, inherited))
    }

    /// Metadata and PNG; NotFound when the key has none of that kind.
    pub async fn get_logo(&self, key_ref: &str, kind: &str) -> Result<(SystemLogo, Vec<u8>)> {
        let kind = check_logo_kind(kind)?;
        let key = self.logo_key(key_ref).await?;
        self.logos.get(&key.id, kind).await?.ok_or_else(not_found)
    }

    /// Validates and stores (or replaces) the key's logo of `kind`.
    pub async fn put_logo(&self, key_ref: &str, kind: &str, png: Vec<u8>) -> Result<SystemLogo> {
        let kind = check_logo_kind(kind)?;
        let key = self.logo_key(key_ref).await?;
        if !key.is_active {
            return Err(DomainError::conflict(
                "No se pueden asignar logos a una key revocada",
            ));
        }
        let (width, height) = validate_logo_png(&png)?;
        let logo = self
            .logos
            .upsert(NewSystemLogo {
                api_key_id: key.id.clone(),
                kind: kind.into(),
                sha256: hex(&Sha256::digest(&png)),
                width: width as i32,
                height: height as i32,
                png,
            })
            .await?;
        info!("Logo {kind} guardado para la key {}", key.id);
        Ok(logo)
    }

    /// The calling system's logo of `kind`, else its entity's (API key auth, read-only): (sha256, PNG).
    pub async fn own_logo(&self, key: &ApiKey, kind: &str) -> Result<(String, Vec<u8>)> {
        let kind = check_logo_kind(kind)?;
        if let Some((logo, png)) = self.logos.get(&key.id, kind).await? {
            return Ok((logo.sha256, png));
        }
        let Some(tenant) = &key.tenant_id else {
            return Err(not_found());
        };
        let (logo, png) = self
            .tenant_logos
            .get(tenant, kind)
            .await?
            .ok_or_else(not_found)?;
        Ok((logo.sha256, png))
    }

    pub async fn delete_logo(&self, key_ref: &str, kind: &str) -> Result<()> {
        let kind = check_logo_kind(kind)?;
        let key = self.logo_key(key_ref).await?;
        if !self.logos.delete(&key.id, kind).await? {
            return Err(not_found());
        }
        info!("Logo {kind} eliminado de la key {}", key.id);
        Ok(())
    }

    /// Fills in the stored logo when the request has none; the entity's own comes with its label option.
    pub(crate) async fn apply_logo(&self, key: &ApiKey, kind: SignKind, opts: &mut SignOptions) {
        if opts.logo_content.is_some() || !opts.logo_url.trim().is_empty() {
            return;
        }
        let found = stored_logo(
            self.logos.as_ref(),
            self.tenant_logos.as_ref(),
            (Some(&key.id), key.tenant_id.as_deref()),
            kind,
            opts,
        )
        .await;
        if let Some((png, source)) = found {
            opts.logo_content = Some(png);
            opts.logo_label = source == "tenant" && self.label_of(key.tenant_id.as_deref()).await;
        }
    }

    /// Whether the entity's `firma` stamps show «| Firma Digital»; unreadable = no.
    pub(crate) async fn label_of(&self, tenant_id: Option<&str>) -> bool {
        let Some(id) = tenant_id else { return false };
        match self.tenants.get(id).await {
            Ok(t) => t.is_some_and(|t| t.logo_label),
            Err(e) => {
                warn!("No se pudo leer la entidad {id} ({e}); se firma sin el rótulo");
                false
            }
        }
    }
}

/// Logo precedence: request/profile logo (merged in `opts`) > the system's of the kind > its entity's > server default.
pub async fn resolve_logo(
    logos: &dyn SystemLogoRepository,
    tenant_logos: &dyn TenantLogoRepository,
    key: &ApiKey,
    kind: SignKind,
    opts: &SignOptions,
) -> Option<Vec<u8>> {
    if opts.logo_content.is_some() || !opts.logo_url.trim().is_empty() {
        return None;
    }
    let owner = (Some(key.id.as_str()), key.tenant_id.as_deref());
    stored_logo(logos, tenant_logos, owner, kind, opts)
        .await
        .map(|(png, _)| png)
}

/// The stored logo of the effective kind: the system's (if any) > the entity's; with its source ("system"/"tenant").
pub(crate) async fn stored_logo(
    logos: &dyn SystemLogoRepository,
    tenant_logos: &dyn TenantLogoRepository,
    (key_id, tenant): (Option<&str>, Option<&str>),
    kind: SignKind,
    opts: &SignOptions,
) -> Option<(Vec<u8>, &'static str)> {
    let logo_kind = logo_kind_for(kind, &opts.stamp_style, opts.visto_bueno)?;
    let fallback = |e: DomainError, owner: &str| {
        warn!("No se pudo leer el logo {logo_kind} {owner} ({e}); se usa el siguiente");
        None
    };
    if let Some(key_id) = key_id {
        let own = match logos.get(key_id, logo_kind).await {
            Ok(found) => found.map(|(_, png)| png),
            Err(e) => fallback(e, "del sistema"),
        };
        if let Some(png) = own {
            return Some((png, "system"));
        }
    }
    let found = match tenant_logos.get(tenant?, logo_kind).await {
        Ok(found) => found.map(|(_, png)| png),
        Err(e) => fallback(e, "de la entidad"),
    };
    found.map(|png| (png, "tenant"))
}

#[cfg(test)]
mod tests;
