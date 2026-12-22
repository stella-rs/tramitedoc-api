//! Fixed stamp position per SGD document type: edited from the console or by the entity's SGD (both
//! through this API, with the version they read), and applied when a signature names `doc_type_code`.

use api_domain::{ApiKey, DocTypeStamp, NewDocTypeStamp};
use td_application::{SignKind, SignOptions};
use td_domain::{DomainError, Result};
use tracing::info;

use super::ServerUseCases;
use super::profiles::{PAGE_MODES, check_stamp_style};
use super::sgd_templates::{TYPE_NOT_IN_CATALOG, check_doc_type_code};

/// Someone else changed the stamp after it was read.
pub const STAMP_VERSION_CONFLICT: &str =
    "La posición del sello cambió desde que se leyó: vuelve a cargarla";
/// `doc_type_code` with a key that belongs to no entity.
pub const STAMP_NO_TENANT: &str =
    "doc_type_code requiere una API key de una entidad (sistema sin entidad)";
const NOT_FOUND: &str = "Ese tipo no tiene posición para ese sello";
const MAX_PAGES: usize = 50;

/// A stamp as the console or the SGD sends it.
#[derive(Debug, Clone, PartialEq)]
pub struct StampInput {
    pub page_mode: String,
    pub pages: Vec<i64>,
    pub stamp_x: f64,
    pub stamp_y: f64,
    pub locked: bool,
    /// The version that was read; `None` = overwrite whatever is there (or create).
    pub version: Option<i32>,
}

fn validated(
    tenant_id: &str,
    code: &str,
    style: &str,
    i: StampInput,
    by: String,
) -> Result<NewDocTypeStamp> {
    let code = check_doc_type_code(code)?;
    let style = check_stamp_style(style)?;
    let page_mode = i.page_mode.trim().to_ascii_lowercase();
    if !PAGE_MODES.contains(&page_mode.as_str()) {
        return Err(DomainError::invalid(format!(
            "page_mode debe ser first, last, all o list (valor recibido: {:?})",
            i.page_mode
        )));
    }
    let mut pages = if page_mode == "list" {
        i.pages
    } else {
        Vec::new()
    };
    pages.sort_unstable();
    pages.dedup();
    if page_mode == "list" && pages.is_empty() {
        return Err(DomainError::invalid(
            "page_mode \"list\" necesita al menos una página",
        ));
    }
    if pages.len() > MAX_PAGES || pages.iter().any(|&p| p < 1) {
        return Err(DomainError::invalid(format!(
            "pages: hasta {MAX_PAGES} páginas, desde la 1"
        )));
    }
    for (name, v) in [("stamp_x", i.stamp_x), ("stamp_y", i.stamp_y)] {
        if !(0.0..=1.0).contains(&v) {
            return Err(DomainError::invalid(format!(
                "{name} es una fracción de la página entre 0 y 1 (valor recibido: {v})"
            )));
        }
    }
    if let Some(v) = i.version
        && v < 1
    {
        return Err(DomainError::invalid("version empieza en 1"));
    }
    Ok(NewDocTypeStamp {
        tenant_id: tenant_id.to_string(),
        doc_type_code: code,
        stamp_style: style,
        page_mode,
        pages,
        stamp_x: i.stamp_x,
        stamp_y: i.stamp_y,
        locked: i.locked,
        updated_by: by,
    })
}

/// The style a request stamps: its explicit style, else visto bueno or firma.
pub fn effective_style(opts: &SignOptions) -> String {
    match opts.stamp_style.trim() {
        "" if opts.visto_bueno => "visto_bueno".into(),
        "" => "firma".into(),
        s => s.to_ascii_lowercase(),
    }
}

/// Puts the type's position into the request: always when locked, else only where the request left
/// it unset (no position, no page mode). The letterhead has no position.
pub fn apply_doc_type_stamp(opts: &mut SignOptions, kind: SignKind, s: &DocTypeStamp) {
    if kind != SignKind::Document {
        return;
    }
    let unset = opts.stamp_x == 0.0 && opts.stamp_y == 0.0;
    if s.locked || unset {
        opts.stamp_x = s.stamp_x;
        opts.stamp_y = s.stamp_y;
    }
    if s.locked || opts.page_mode.is_empty() {
        opts.page_mode = s.page_mode.clone();
        opts.pages = s.pages.clone();
    }
}

/// Defaults of a request without a profile (what [`apply_profile`](super::apply_profile) fills otherwise).
pub fn fill_sign_defaults(opts: &mut SignOptions) {
    if opts.motivo.is_empty() {
        opts.motivo = "Firma Digital".into();
    }
    if opts.page_mode.is_empty() {
        opts.page_mode = "all".into();
    }
}

impl ServerUseCases {
    async fn checked_type(&self, tenant_id: &str, code: &str) -> Result<String> {
        let code = check_doc_type_code(code)?;
        match self.sgd_templates.get_type(tenant_id, &code).await? {
            Some(_) => Ok(code),
            None => Err(DomainError::not_found(TYPE_NOT_IN_CATALOG)),
        }
    }

    async fn save_stamp(
        &self,
        stamp: NewDocTypeStamp,
        version: Option<i32>,
    ) -> Result<DocTypeStamp> {
        let (code, style, by) = (
            stamp.doc_type_code.clone(),
            stamp.stamp_style.clone(),
            stamp.updated_by.clone(),
        );
        let saved = self
            .stamps
            .save(stamp, version)
            .await?
            .ok_or_else(|| DomainError::conflict(STAMP_VERSION_CONFLICT))?;
        info!(
            "Sello {style} del tipo {code} guardado por {by} (versión {})",
            saved.version
        );
        Ok(saved)
    }

    /// The type's stamp for this request, if the request names a type and one is configured.
    pub async fn stamp_for(
        &self,
        key: &ApiKey,
        code: &str,
        opts: &SignOptions,
    ) -> Result<Option<DocTypeStamp>> {
        let code = check_doc_type_code(code)?;
        let tenant = key
            .tenant_id
            .as_deref()
            .ok_or_else(|| DomainError::invalid(STAMP_NO_TENANT))?;
        self.stamps.get(tenant, &code, &effective_style(opts)).await
    }

    /// Console: the entity's stamps.
    pub async fn tenant_stamps(&self, tenant_ref: &str) -> Result<Vec<DocTypeStamp>> {
        let tenant = self.get_tenant(tenant_ref).await?;
        self.stamps.list(&tenant.id).await
    }

    /// Console: create or change a type's stamp.
    pub async fn put_tenant_stamp(
        &self,
        tenant_ref: &str,
        code: &str,
        style: &str,
        input: StampInput,
        admin_subject: &str,
    ) -> Result<DocTypeStamp> {
        let tenant = self.get_tenant(tenant_ref).await?;
        let code = self.checked_type(&tenant.id, code).await?;
        let version = input.version;
        let stamp = validated(
            &tenant.id,
            &code,
            style,
            input,
            format!("console:{admin_subject}"),
        )?;
        self.save_stamp(stamp, version).await
    }

    /// Console: remove a type's stamp (signatures go back to the request's or default position).
    pub async fn delete_tenant_stamp(
        &self,
        tenant_ref: &str,
        code: &str,
        style: &str,
    ) -> Result<()> {
        let tenant = self.get_tenant(tenant_ref).await?;
        self.delete_stamp(&tenant.id, code, style).await
    }

    async fn delete_stamp(&self, tenant_id: &str, code: &str, style: &str) -> Result<()> {
        let code = check_doc_type_code(code)?;
        let style = check_stamp_style(style)?;
        if self.stamps.delete(tenant_id, &code, &style).await? {
            Ok(())
        } else {
            Err(DomainError::not_found(NOT_FOUND))
        }
    }

    /// SGD: its entity's stamps.
    pub async fn sgd_stamps(&self, key: &ApiKey) -> Result<Vec<DocTypeStamp>> {
        let tenant = self.sgd_tenant(key).await?;
        self.stamps.list(&tenant.id).await
    }

    /// SGD: create or change a stamp of one of its catalog types.
    pub async fn sgd_put_stamp(
        &self,
        key: &ApiKey,
        code: &str,
        style: &str,
        input: StampInput,
    ) -> Result<DocTypeStamp> {
        let tenant = self.sgd_tenant(key).await?;
        let code = self.checked_type(&tenant.id, code).await?;
        let version = input.version;
        let stamp = validated(&tenant.id, &code, style, input, format!("sgd:{}", key.id))?;
        self.save_stamp(stamp, version).await
    }

    /// SGD: remove a stamp of its entity.
    pub async fn sgd_delete_stamp(&self, key: &ApiKey, code: &str, style: &str) -> Result<()> {
        let tenant = self.sgd_tenant(key).await?;
        self.delete_stamp(&tenant.id, code, style).await
    }
}
