//! Console test runs: a system's profile applied to a bundled template, signed with a test certificate and validated; no audit entry.

use api_domain::SigningProfile;
use td_application::{SignKind, SignOptions, SignedDocument, ValidatedSignature};
use td_domain::Result;

use super::ServerUseCases;
use super::profiles::{apply_profile, signing_for_level};

/// Reason used when the run has no profile.
pub const TEST_REASON: &str = "Prueba de firma";

/// Outcome of one test run: the signing result and, when it signed, the validation of the output.
pub struct TestRun {
    pub signed: Result<SignedDocument>,
    pub validation: Option<Result<Vec<ValidatedSignature>>>,
}

/// Template and certificate to sign with, both in memory.
pub struct TestInput<'a> {
    pub pdf: &'a [u8],
    pub filename: &'a str,
    pub pfx: &'a [u8],
    pub pfx_password: &'a str,
}

impl ServerUseCases {
    /// Signs like `/api/sign` with `profile` (fields and level), but from memory and without touching the key or the audit log.
    pub async fn test_sign(
        &self,
        profile: Option<&SigningProfile>,
        input: TestInput<'_>,
    ) -> TestRun {
        let mut opts = SignOptions {
            filename: input.filename.to_string(),
            content: Some(input.pdf.to_vec()),
            pfx_content: Some(input.pfx.to_vec()),
            pfx_password: input.pfx_password.to_string(),
            // Same defaults as `/api/sign`: empty when a profile fills them.
            motivo: if profile.is_some() {
                String::new()
            } else {
                TEST_REASON.into()
            },
            page_mode: if profile.is_some() {
                String::new()
            } else {
                "all".into()
            },
            ..Default::default()
        };
        let signing = profile.map(|p| {
            apply_profile(&mut opts, SignKind::Document, p);
            signing_for_level(&self.signing, &p.signature_level)
        });
        let signed = signing
            .as_ref()
            .unwrap_or(&self.signing)
            .sign(SignKind::Document, &opts)
            .await;
        let validation = match &signed {
            Ok(doc) => Some(self.validation.validate_bytes(&doc.bytes).await),
            Err(_) => None,
        };
        TestRun { signed, validation }
    }
}
