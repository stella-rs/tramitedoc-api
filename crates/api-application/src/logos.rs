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

    /// [`resolve_logo`] with this server's logo repositories.
    pub async fn resolve_logo(
        &self,
        key: &ApiKey,
        kind: SignKind,
        opts: &SignOptions,
    ) -> Option<Vec<u8>> {
        resolve_logo(
            self.logos.as_ref(),
            self.tenant_logos.as_ref(),
            key,
            kind,
            opts,
        )
        .await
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
mod tests {
    use super::*;
    use crate::memory::{MemoryLogos, MemoryTenantLogos};
    use api_domain::NewTenantLogo;

    /// Minimal valid RGBA PNG of `w`×`h`.
    pub(crate) fn png_of(w: u32, h: u32) -> Vec<u8> {
        let mut out = Vec::new();
        let mut enc = png::Encoder::new(&mut out, w, h);
        enc.set_color(png::ColorType::Rgba);
        let mut wr = enc.write_header().unwrap();
        wr.write_image_data(&vec![0u8; (w * h * 4) as usize])
            .unwrap();
        wr.finish().unwrap();
        out
    }

    fn msg(r: Result<(u32, u32)>) -> String {
        match r {
            Err(DomainError::InvalidParams(m)) => m,
            other => panic!("se esperaba InvalidParams: {other:?}"),
        }
    }

    #[test]
    fn png_validation() {
        assert_eq!(validate_logo_png(&png_of(3, 2)).unwrap(), (3, 2));
        assert!(msg(validate_logo_png(b"GIF89a")).contains("PNG"));
        assert!(msg(validate_logo_png(&png_of(2001, 1))).contains("2000"));
        let mut truncated = png_of(10, 10);
        truncated.truncate(40);
        assert!(msg(validate_logo_png(&truncated)).contains("ilegible"));
        let mut big = PNG_MAGIC.to_vec();
        big.resize(MAX_LOGO_BYTES + 1, 0);
        assert!(msg(validate_logo_png(&big)).contains("512 KB"));
    }

    #[test]
    fn kinds() {
        assert_eq!(check_logo_kind(" Recibido ").unwrap(), "recibido");
        assert!(check_logo_kind("sello").is_err());
        let d = SignKind::Document;
        assert_eq!(
            logo_kind_for(SignKind::Membrete, "recibido", true),
            Some("membrete")
        );
        assert_eq!(logo_kind_for(d, "", false), Some("firma"));
        assert_eq!(logo_kind_for(d, "", true), Some("visto_bueno"));
        assert_eq!(logo_kind_for(d, "firma", true), Some("firma"));
        assert_eq!(logo_kind_for(d, "SOLO_LOGO", false), Some("solo_logo"));
        assert_eq!(logo_kind_for(d, "otro", false), None);
    }

    fn now<F: std::future::IntoFuture>(f: F) -> F::Output {
        let mut f = std::pin::pin!(f.into_future());
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        match f.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(v) => v,
            std::task::Poll::Pending => panic!("futuro pendiente"),
        }
    }

    fn store(repo: &MemoryLogos, kind: &str, png: Vec<u8>) {
        now(repo.upsert(NewSystemLogo {
            api_key_id: "k".into(),
            kind: kind.into(),
            sha256: String::new(),
            width: 1,
            height: 1,
            png,
        }))
        .unwrap();
    }

    #[test]
    fn memory_logos_order_replace_delete() {
        let repo = MemoryLogos::default();
        store(&repo, "membrete", vec![1]);
        store(&repo, "firma", vec![2]);
        store(&repo, "firma", vec![3]);
        let kinds: Vec<String> = now(repo.list("k"))
            .unwrap()
            .into_iter()
            .map(|l| l.kind)
            .collect();
        assert_eq!(kinds, ["firma", "membrete"]);
        assert_eq!(now(repo.get("k", "firma")).unwrap().unwrap().1, vec![3]);
        assert!(now(repo.list("otra")).unwrap().is_empty());
        assert!(now(repo.delete("k", "firma")).unwrap());
        assert!(!now(repo.delete("k", "firma")).unwrap());
    }

    pub(crate) fn key(id: &str, tenant: Option<&str>) -> ApiKey {
        ApiKey {
            id: id.into(),
            slug: String::new(),
            name: "SGD".into(),
            is_active: true,
            check_domains: false,
            require_signer: false,
            tenant_id: tenant.map(Into::into),
            created_at: 0,
            last_used_at: None,
            expires_at: None,
        }
    }

    #[tokio::test]
    async fn resolution_order() {
        let repo = MemoryLogos::default();
        for k in ["firma", "visto_bueno", "recibido", "membrete"] {
            store(&repo, k, k.as_bytes().to_vec());
        }
        let repo = &repo;
        let none = &MemoryTenantLogos::default();
        let k = &key("k", None);
        let pick = |opts: SignOptions, kind: SignKind| async move {
            resolve_logo(repo, none, k, kind, &opts)
                .await
                .map(|b| String::from_utf8(b).unwrap())
        };
        let d = SignKind::Document;
        // Request or profile logo_url (already merged into opts) wins.
        let url = SignOptions {
            logo_url: "https://logo.test/a.png".into(),
            ..Default::default()
        };
        assert_eq!(pick(url, d).await, None);
        let inline = SignOptions {
            logo_content: Some(vec![9]),
            ..Default::default()
        };
        assert_eq!(pick(inline, d).await, None);
        // Otherwise the stored logo of the effective kind.
        assert_eq!(
            pick(SignOptions::default(), d).await.as_deref(),
            Some("firma")
        );
        let vb = SignOptions {
            visto_bueno: true,
            ..Default::default()
        };
        assert_eq!(pick(vb, d).await.as_deref(), Some("visto_bueno"));
        let rec = SignOptions {
            stamp_style: "recibido".into(),
            visto_bueno: true,
            ..Default::default()
        };
        assert_eq!(pick(rec, d).await.as_deref(), Some("recibido"));
        let mem = SignOptions {
            stamp_style: "recibido".into(),
            ..Default::default()
        };
        assert_eq!(
            pick(mem, SignKind::Membrete).await.as_deref(),
            Some("membrete")
        );
        // No stored logo of that kind: server default.
        let solo = SignOptions {
            stamp_style: "solo_logo".into(),
            ..Default::default()
        };
        assert_eq!(pick(solo, d).await, None);
    }

    #[tokio::test]
    async fn system_then_tenant_then_default() {
        let system = MemoryLogos::default();
        store(&system, "firma", b"sistema".to_vec());
        let tenant = MemoryTenantLogos::default();
        for kind in ["firma", "recibido"] {
            tenant
                .upsert(NewTenantLogo {
                    tenant_id: "t".into(),
                    kind: kind.into(),
                    png: format!("entidad-{kind}").into_bytes(),
                    sha256: String::new(),
                    width: 1,
                    height: 1,
                })
                .await
                .unwrap();
        }
        let pick = |key: ApiKey, style: &str| {
            let opts = SignOptions {
                stamp_style: style.into(),
                ..Default::default()
            };
            let (system, tenant) = (&system, &tenant);
            async move {
                resolve_logo(system, tenant, &key, SignKind::Document, &opts)
                    .await
                    .map(|b| String::from_utf8(b).unwrap())
            }
        };
        // The system's own logo beats the entity's of the same kind.
        assert_eq!(
            pick(key("k", Some("t")), "firma").await.as_deref(),
            Some("sistema")
        );
        // Without one of that kind, the entity's applies.
        assert_eq!(
            pick(key("k", Some("t")), "recibido").await.as_deref(),
            Some("entidad-recibido")
        );
        // Neither: server default; and a key without entity never inherits.
        assert_eq!(pick(key("k", Some("t")), "solo_logo").await, None);
        assert_eq!(pick(key("k", None), "recibido").await, None);
        assert_eq!(
            pick(key("otra", Some("t")), "firma").await.as_deref(),
            Some("entidad-firma")
        );
        // An explicit logo still wins over both.
        let explicit = SignOptions {
            logo_url: "https://logo.test/a.png".into(),
            ..Default::default()
        };
        assert_eq!(
            resolve_logo(
                &system,
                &tenant,
                &key("k", Some("t")),
                SignKind::Document,
                &explicit
            )
            .await,
            None
        );
    }
}
