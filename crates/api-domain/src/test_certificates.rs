//! Test certificates generated for an entity's users: console tests only, never trusted.

use crate::Result;

/// Name of the CA of every generated certificate: how to tell them from the uploaded ones.
pub const TEST_CA_NAME: &str = "Tramitedoc TEST CA - NO CONFIAR";

/// Who the certificate names and how its `.pfx` is protected.
#[derive(Clone)]
pub struct TestCertificateRequest {
    pub full_name: String,
    /// 8 digits.
    pub dni: String,
    /// Seconds since the epoch.
    pub not_before: i64,
    pub not_after: i64,
    pub password: String,
}

/// Issues a `.pfx` (new key, certificate and its CA) that no trust list accepts (implemented by `api-testca`).
pub trait TestCertificateIssuer: Send + Sync {
    fn issue(&self, request: &TestCertificateRequest) -> Result<Vec<u8>>;
}
