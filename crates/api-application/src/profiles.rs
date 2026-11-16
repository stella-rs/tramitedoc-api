//! Signing profiles (Firma Perú "agente automatizado" parameters): admin CRUD, validation and request defaults.

use api_domain::{ApiKey, NewSigningProfile, SigningProfile, SigningProfileUpdate};
use td_application::{SignKind, SignOptions, SigningUseCases};
use td_domain::{DomainError, Result};
use tracing::info;

use super::ServerUseCases;
use super::keys::{check_key_id, is_uuid};

pub const SIGNATURE_LEVELS: [&str; 3] = ["B", "T", "LT"];
pub const PAGE_MODES: [&str; 4] = ["first", "last", "all", "list"];
pub const STAMP_STYLES: [&str; 4] = ["firma", "visto_bueno", "solo_logo", "recibido"];
const NOT_FOUND: &str = "Perfil de firma no encontrado";

/// Textual UUID of a profile.
pub fn check_profile_id(id: &str) -> Result<()> {
    if is_uuid(id) {
        Ok(())
    } else {
        Err(DomainError::invalid(format!(
            "id de perfil de firma inválido: {id:?}"
        )))
    }
}

/// Trimmed lowercase style, one of [`STAMP_STYLES`].
pub fn check_stamp_style(raw: &str) -> Result<String> {
    let style = raw.trim().to_ascii_lowercase();
    if STAMP_STYLES.contains(&style.as_str()) {
        Ok(style)
    } else {
        Err(DomainError::invalid(format!(
            "stamp_style debe ser firma, visto_bueno, solo_logo o recibido (valor recibido: {raw:?})"
        )))
    }
}

/// Normalizes (trims, upper/lowercases) and checks a profile; `default_tsa` is the server's TSA.
pub fn validate_profile(p: &mut NewSigningProfile, default_tsa: &str) -> Result<()> {
    p.name = p.name.trim().to_string();
    if p.name.is_empty() {
        return Err(DomainError::invalid("name es requerido"));
    }
    p.signature_level = p.signature_level.trim().to_ascii_uppercase();
    if p.signature_level == "LTA" {
        return Err(DomainError::invalid(
            "signature_level 'LTA' no está soportado por el motor de firma; \
             el nivel de largo plazo disponible es 'LT' (PAdES-B-LT)",
        ));
    }
    if !SIGNATURE_LEVELS.contains(&p.signature_level.as_str()) {
        return Err(DomainError::invalid(format!(
            "signature_level debe ser B, T o LT (recibido: {:?})",
            p.signature_level
        )));
    }
    p.tsa_url = p.tsa_url.trim().to_string();
    if p.signature_level != "B" && p.tsa_url.is_empty() && default_tsa.trim().is_empty() {
        return Err(DomainError::invalid(format!(
            "signature_level {} requiere tsa_url (el servidor no tiene TSA por defecto)",
            p.signature_level
        )));
    }
    p.page_mode = p.page_mode.trim().to_ascii_lowercase();
    if !PAGE_MODES.contains(&p.page_mode.as_str()) {
        return Err(DomainError::invalid(format!(
            "page_mode debe ser first, last, all o list (recibido: {:?})",
            p.page_mode
        )));
    }
    if p.page_mode == "list" && p.pages.is_empty() {
        return Err(DomainError::invalid(
            "page_mode list requiere al menos una página en pages",
        ));
    }
    if p.pages.iter().any(|&n| n < 1) {
        return Err(DomainError::invalid("pages debe contener páginas >= 1"));
    }
    // No style: derived from the legacy visto_bueno flag; the flag always mirrors the style.
    p.stamp_style = if p.stamp_style.trim().is_empty() {
        if p.visto_bueno {
            "visto_bueno"
        } else {
            "firma"
        }
        .into()
    } else {
        check_stamp_style(&p.stamp_style)?
    };
    p.visto_bueno = p.stamp_style == "visto_bueno";
    for (name, v) in [("stamp_x", p.stamp_x), ("stamp_y", p.stamp_y)] {
        if !(0.0..=1.0).contains(&v) {
            return Err(DomainError::invalid(format!(
                "{name} debe estar entre 0 y 1 (fracción de la página)"
            )));
        }
    }
    Ok(())
}

/// Fills the fields the request left empty/zero with the profile's (the request always wins).
pub fn apply_profile(opts: &mut SignOptions, kind: SignKind, p: &SigningProfile) {
    fn fill(dst: &mut String, src: &str) {
        if dst.is_empty() {
            *dst = src.to_string();
        }
    }
    fill(&mut opts.motivo, &p.reason);
    if opts.motivo.is_empty() {
        opts.motivo = "Firma Digital".into();
    }
    fill(&mut opts.cargo, &p.cargo);
    fill(&mut opts.lugar, &p.lugar);
    fill(&mut opts.logo_url, &p.logo_url);
    fill(&mut opts.tsa_url, &p.tsa_url);
    if p.signature_level == "B" {
        opts.tsa_url.clear();
    }
    // The letterhead has no position, pages or visto bueno.
    if kind == SignKind::Document {
        if opts.stamp_x == 0.0 && opts.stamp_y == 0.0 {
            opts.stamp_x = p.stamp_x;
            opts.stamp_y = p.stamp_y;
        }
        if opts.page_mode.is_empty() {
            opts.page_mode = p.page_mode.clone();
            if opts.pages.is_empty() {
                opts.pages = p.pages.clone();
            }
        }
        // An explicit style or visto bueno in the request wins over the profile's style.
        if opts.stamp_style.trim().is_empty() && !opts.visto_bueno {
            opts.stamp_style = p.stamp_style.clone();
        }
        opts.visto_bueno |= p.visto_bueno;
    }
    if opts.page_mode.is_empty() {
        opts.page_mode = "all".into();
    }
}

/// Engine configured for the level: B without TSA, T without LTV, LT as configured (LTV only if `signing.ltv`).
pub fn signing_for_level(base: &SigningUseCases, level: &str) -> SigningUseCases {
    let mut s = base.clone();
    match level {
        "B" => s.config.default_tsa_url.clear(),
        "T" => s.ltv = None,
        _ => {}
    }
    s
}

impl ServerUseCases {
    async fn check_owner(&self, api_key_id: &Option<String>) -> Result<()> {
        let Some(id) = api_key_id else {
            return Ok(());
        };
        check_key_id(id)?;
        let key = self
            .keys
            .get(id)
            .await?
            .ok_or_else(|| DomainError::not_found("Key no encontrada"))?;
        if !key.is_active {
            return Err(DomainError::conflict(
                "No se pueden asignar perfiles a una key revocada",
            ));
        }
        Ok(())
    }

    async fn check_unique(&self, p: &NewSigningProfile, except: Option<&str>) -> Result<()> {
        let same = self.profiles.list(Some(p.api_key_id.as_deref())).await?;
        if same
            .iter()
            .any(|o| o.name == p.name && Some(o.id.as_str()) != except)
        {
            return Err(DomainError::conflict(format!(
                "Ya existe un perfil de firma llamado {:?} para esa key",
                p.name
            )));
        }
        Ok(())
    }

    pub async fn create_profile(&self, mut new: NewSigningProfile) -> Result<SigningProfile> {
        validate_profile(&mut new, &self.signing.config.default_tsa_url)?;
        self.check_owner(&new.api_key_id).await?;
        self.check_unique(&new, None).await?;
        let p = self.profiles.insert(new).await?;
        info!("Perfil de firma creado: {:?} ({})", p.name, p.id);
        Ok(p)
    }

    /// `None` = all; `Some(None)` = global only; `Some(Some(id))` = that key's.
    pub async fn list_profiles(&self, key: Option<Option<&str>>) -> Result<Vec<SigningProfile>> {
        if let Some(Some(id)) = key {
            check_key_id(id)?;
        }
        self.profiles.list(key).await
    }

    pub async fn get_profile(&self, id: &str) -> Result<SigningProfile> {
        check_profile_id(id)?;
        self.profiles
            .get(id)
            .await?
            .ok_or_else(|| DomainError::not_found(NOT_FOUND))
    }

    pub async fn update_profile(
        &self,
        id: &str,
        update: &SigningProfileUpdate,
    ) -> Result<SigningProfile> {
        let mut current = self.get_profile(id).await?;
        if update.is_empty() {
            return Err(DomainError::invalid("No hay campos para actualizar"));
        }
        let owner_changed = update
            .api_key_id
            .as_ref()
            .is_some_and(|k| *k != current.api_key_id);
        update.apply_to(&mut current);
        let mut merged = NewSigningProfile::from(current);
        validate_profile(&mut merged, &self.signing.config.default_tsa_url)?;
        if owner_changed {
            self.check_owner(&merged.api_key_id).await?;
        }
        self.check_unique(&merged, Some(id)).await?;
        let p = self
            .profiles
            .update(id, &merged)
            .await?
            .ok_or_else(|| DomainError::not_found(NOT_FOUND))?;
        info!("Perfil de firma actualizado: {id}");
        Ok(p)
    }

    pub async fn delete_profile(&self, id: &str) -> Result<()> {
        check_profile_id(id)?;
        if !self.profiles.delete(id).await? {
            return Err(DomainError::not_found(NOT_FOUND));
        }
        info!("Perfil de firma eliminado: {id}");
        Ok(())
    }

    /// Profile usable by `key`: global or its own (else Forbidden).
    pub async fn profile_for(&self, key: &ApiKey, id: &str) -> Result<SigningProfile> {
        let p = self.get_profile(id).await?;
        match &p.api_key_id {
            Some(owner) if *owner != key.id => Err(DomainError::forbidden(
                "El perfil de firma no pertenece a esta API key",
            )),
            _ => Ok(p),
        }
    }
}
