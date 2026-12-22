//! Signing profiles: Firma Perú-style parameters an admin stores and systems reference by `profile_id`.

use crate::{BoxFuture, Micros, Result};

/// Firma Perú-style signing parameters an admin stores and a system references when signing (`profile_id`).
#[derive(Debug, Clone, PartialEq)]
pub struct SigningProfile {
    pub id: String,
    /// `None` = global (usable by every key).
    pub api_key_id: Option<String>,
    pub name: String,
    /// "B" | "T" | "LT" (PAdES baseline level).
    pub signature_level: String,
    /// RFC 3161 TSA; empty = the server default.
    pub tsa_url: String,
    pub reason: String,
    pub cargo: String,
    pub lugar: String,
    /// "first" | "last" | "all" | "list".
    pub page_mode: String,
    /// 1-based pages for `page_mode = "list"`.
    pub pages: Vec<i64>,
    /// Stamp position as page fractions (0..1); 0,0 = engine default position.
    pub stamp_x: f64,
    pub stamp_y: f64,
    /// Always `stamp_style == "visto_bueno"` (kept for 1.x clients).
    pub visto_bueno: bool,
    /// "firma" | "visto_bueno" | "solo_logo" | "recibido".
    pub stamp_style: String,
    pub logo_url: String,
    pub created_at: Micros,
    pub updated_at: Micros,
}

#[derive(Debug, Clone, PartialEq)]
pub struct NewSigningProfile {
    pub api_key_id: Option<String>,
    pub name: String,
    pub signature_level: String,
    pub tsa_url: String,
    pub reason: String,
    pub cargo: String,
    pub lugar: String,
    pub page_mode: String,
    pub pages: Vec<i64>,
    pub stamp_x: f64,
    pub stamp_y: f64,
    pub visto_bueno: bool,
    /// Empty: derived from `visto_bueno` on validation.
    pub stamp_style: String,
    pub logo_url: String,
}

/// Partial changes (PATCH): `None` leaves the field untouched.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SigningProfileUpdate {
    /// `Some(None)` makes the profile global.
    pub api_key_id: Option<Option<String>>,
    pub name: Option<String>,
    pub signature_level: Option<String>,
    pub tsa_url: Option<String>,
    pub reason: Option<String>,
    pub cargo: Option<String>,
    pub lugar: Option<String>,
    pub page_mode: Option<String>,
    pub pages: Option<Vec<i64>>,
    pub stamp_x: Option<f64>,
    pub stamp_y: Option<f64>,
    pub visto_bueno: Option<bool>,
    /// Wins over `visto_bueno` when both are sent.
    pub stamp_style: Option<String>,
    pub logo_url: Option<String>,
}

impl SigningProfileUpdate {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Applies the present fields to `p` (timestamps untouched).
    pub fn apply_to(&self, p: &mut SigningProfile) {
        fn set<T: Clone>(dst: &mut T, src: &Option<T>) {
            if let Some(v) = src {
                *dst = v.clone();
            }
        }
        set(&mut p.api_key_id, &self.api_key_id);
        set(&mut p.name, &self.name);
        set(&mut p.signature_level, &self.signature_level);
        set(&mut p.tsa_url, &self.tsa_url);
        set(&mut p.reason, &self.reason);
        set(&mut p.cargo, &self.cargo);
        set(&mut p.lugar, &self.lugar);
        set(&mut p.page_mode, &self.page_mode);
        set(&mut p.pages, &self.pages);
        set(&mut p.stamp_x, &self.stamp_x);
        set(&mut p.stamp_y, &self.stamp_y);
        set(&mut p.logo_url, &self.logo_url);
        // An explicit style wins; a lone visto_bueno switches it (validation re-syncs `visto_bueno`).
        match (&self.stamp_style, self.visto_bueno) {
            (Some(style), _) => p.stamp_style = style.clone(),
            (None, Some(true)) => p.stamp_style = "visto_bueno".into(),
            (None, Some(false)) if p.stamp_style == "visto_bueno" => p.stamp_style = "firma".into(),
            _ => {}
        }
    }
}

impl From<SigningProfile> for NewSigningProfile {
    fn from(p: SigningProfile) -> Self {
        Self {
            api_key_id: p.api_key_id,
            name: p.name,
            signature_level: p.signature_level,
            tsa_url: p.tsa_url,
            reason: p.reason,
            cargo: p.cargo,
            lugar: p.lugar,
            page_mode: p.page_mode,
            pages: p.pages,
            stamp_x: p.stamp_x,
            stamp_y: p.stamp_y,
            visto_bueno: p.visto_bueno,
            stamp_style: p.stamp_style,
            logo_url: p.logo_url,
        }
    }
}

/// Signing profiles (implemented by `api-postgres`); unique `(api_key_id, name)` reported as Conflict.
pub trait SigningProfileRepository: Send + Sync {
    fn insert(&self, profile: NewSigningProfile) -> BoxFuture<'_, Result<SigningProfile>>;
    /// `None` = every profile; `Some(None)` = global only; `Some(Some(id))` = that key's. Most recent first.
    fn list<'a>(
        &'a self,
        api_key_id: Option<Option<&'a str>>,
    ) -> BoxFuture<'a, Result<Vec<SigningProfile>>>;
    fn get<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<SigningProfile>>>;
    /// Replaces every editable field of `id` (and sets `updated_at`); `None` if it doesn't exist.
    fn update<'a>(
        &'a self,
        id: &'a str,
        profile: &'a NewSigningProfile,
    ) -> BoxFuture<'a, Result<Option<SigningProfile>>>;
    /// False if it didn't exist.
    fn delete<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<bool>>;
}
