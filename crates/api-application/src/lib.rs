//! Server use cases (1.x REST rules): API keys, domains, signing profiles, audited signing, key admin.

use std::sync::Arc;

use api_domain::{
    AdminAuthenticator, ApiKeyRepository, AuditLog, CertificateKeyHasher, DocTypeStampRepository,
    Micros, PdfConverter, SecretBox, ServerCertificateRepository, SgdStatusRepository,
    SgdTemplateRepository, SignSessionStore, SignerAuthenticator, SigningProfileRepository,
    SystemLogoRepository, TenantLogoRepository, TenantRepository, TenantSampleRepository,
    TenantUserRepository, TestCertificateIssuer, TypeTestRepository,
};
use td_domain::ports::{Clock, Downloader, Pkcs12Opener, SecureRandom};

use td_application::{SigningUseCases, ValidationUseCases};

mod admin;
mod certificate_keys;
mod client;
mod console_sign;
mod doc_type_stamps;
mod keys;
mod logo_trim;
mod logos;
pub mod memory;
mod profiles;
mod receipts;
mod samples;
mod server_certs;
mod session_layout;
mod sessions;
mod sgd;
mod sgd_templates;
mod sgd_test_certificates;
mod tenant_logos;
mod tenant_users;
mod tenants;
mod test_certificates;
mod test_sign;

pub use client::{SignContext, SignError};
pub use console_sign::{ConsoleRun, ConsoleSign, MAX_CONSOLE_PDF_BYTES, validate_console_pdf};
pub use doc_type_stamps::{
    STAMP_NO_TENANT, STAMP_VERSION_CONFLICT, StampInput, apply_doc_type_stamp, effective_style,
    fill_sign_defaults,
};
pub use keys::{
    INVALID_KEY, KEY_PREFIX, SLUG_LEN, check_key_id, generate_key, generate_slug, hash_key,
    is_slug, url_host,
};
pub use logos::{
    MAX_LOGO_BYTES, MAX_LOGO_SIDE, check_logo_kind, logo_kind_for, resolve_logo, validate_logo_png,
};
pub use profiles::{
    PAGE_MODES, SIGNATURE_LEVELS, STAMP_STYLES, apply_profile, check_profile_id, check_stamp_style,
    signing_for_level, validate_profile,
};
pub use receipts::{DeclaredUser, ReceiptCheck};
pub use samples::{MAX_SAMPLE_BYTES, NewSample, validate_sample_pdf};
pub use server_certs::UploadCertificate;
pub use session_layout::MAX_PLACEMENTS;
pub use sessions::{NewSession, SESSION_TICKET_PREFIX, SessionTicket};
pub use sgd::{
    CertificateCounts, LogoSource, MAX_SGD_CHECKS_BYTES, SGD_NO_TENANT, SgdCertificate, SgdReport,
    SgdSync, SgdSystem,
};
pub use sgd_templates::{
    CatalogSync, DocumentTypeView, DocumentTypes, MAX_SGD_TYPES, MAX_TEMPLATE_BYTES,
    SgdTemplateInfo, SgdTypeInput, StampLogo, StampLooks, TEMPLATE_CHANGED, TEMPLATE_EXISTS,
    TYPE_NOT_IN_CATALOG, TypeGuide, TypePdf, check_doc_type_code, in_sync, validate_docx,
};
pub use tenant_users::{CertificateHolders, MAX_SGD_USERS, SgdUserInput};
pub use tenants::normalize_issuer;
pub use test_sign::{
    LinkedGuide, LogoOwner, TEST_REASON, TestCertificate, TestGuide, TestInput, TestLayout, TestRun,
};

/// Source of a document on the server.
#[derive(Debug, Clone)]
pub enum Document {
    Url(String),
    Content(Vec<u8>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertificateStatus {
    NotYetValid,
    Valid,
    Expired,
}

impl CertificateStatus {
    /// `status` value in the REST API.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotYetValid => "no_iniciado",
            Self::Valid => "vigente",
            Self::Expired => "vencido",
        }
    }
}

/// `certificate-details` of a `.pfx`: validity by date only, no chain or revocation.
#[derive(Debug, Clone)]
pub struct PfxDetails {
    pub subject: String,
    pub issuer: String,
    pub serial_number: String,
    pub not_before: i64,
    pub not_after: i64,
    pub is_ca: bool,
    pub status: CertificateStatus,
    /// Seconds since the epoch.
    pub checked_at: i64,
}

#[derive(Clone)]
pub struct ServerUseCases {
    pub keys: Arc<dyn ApiKeyRepository>,
    /// Entities, each with its own Zitadel for its users.
    pub tenants: Arc<dyn TenantRepository>,
    pub audit: Arc<dyn AuditLog>,
    /// Signing profiles that admins manage and keys reference when signing.
    pub profiles: Arc<dyn SigningProfileRepository>,
    /// Per-system stamp logos (one PNG per kind).
    pub logos: Arc<dyn SystemLogoRepository>,
    /// Per-entity logos, inherited by its systems that lack one of that kind.
    pub tenant_logos: Arc<dyn TenantLogoRepository>,
    /// Per-entity sample PDFs for console test runs.
    pub samples: Arc<dyn TenantSampleRepository>,
    /// Last status each entity's SGD reported (one per system key).
    pub sgd: Arc<dyn SgdStatusRepository>,
    /// Each entity's SGD document-type catalog and the DOCX templates tramitedoc keeps for it.
    pub sgd_templates: Arc<dyn SgdTemplateRepository>,
    /// Fixed stamp position per document type and style.
    pub stamps: Arc<dyn DocTypeStampRepository>,
    /// Each entity's SGD users (DNI and name).
    pub tenant_users: Arc<dyn TenantUserRepository>,
    /// Each type's test guide and the PDF generated from its template.
    pub type_tests: Arc<dyn TypeTestRepository>,
    /// Turns the DOCX templates into PDF for the test signatures.
    pub converter: Arc<dyn PdfConverter>,
    pub admins: Arc<dyn AdminAuthenticator>,
    /// End users behind a system (`X-Signer-Token`).
    pub signers: Arc<dyn SignerAuthenticator>,
    /// DNIe sign sessions (Redis).
    pub sessions: Arc<dyn SignSessionStore>,
    /// Lifetime of a pending sign session.
    pub session_ttl_secs: u64,
    /// Certificates kept on the server, sealed with [`vault`](Self::vault).
    pub certificates: Arc<dyn ServerCertificateRepository>,
    pub vault: Arc<dyn SecretBox>,
    /// Hashes the keys that protect them.
    pub key_hasher: Arc<dyn CertificateKeyHasher>,
    /// A server certificate needs a second-factor login at most this old.
    pub max_auth_age_secs: u64,
    /// Configured with [`Storage::Memory`](td_application::Storage::Memory).
    pub signing: SigningUseCases,
    pub validation: ValidationUseCases,
    pub downloader: Arc<dyn Downloader>,
    pub pkcs12: Arc<dyn Pkcs12Opener>,
    pub clock: Arc<dyn Clock>,
    /// API key generator.
    pub random: Arc<dyn SecureRandom>,
    /// Issuer of the generated test certificates.
    pub test_ca: Arc<dyn TestCertificateIssuer>,
}

impl ServerUseCases {
    fn now_micros(&self) -> Micros {
        self.clock.now_unix() * 1_000_000
    }
}

#[cfg(test)]
mod asset_tests;
#[cfg(test)]
mod console_tests;
#[cfg(test)]
mod doc_type_stamp_tests;
#[cfg(test)]
mod profile_tests;
#[cfg(test)]
mod sgd_template_tests;
#[cfg(test)]
mod sgd_tests;
#[cfg(test)]
mod test_fixtures;
#[cfg(test)]
mod tests;
