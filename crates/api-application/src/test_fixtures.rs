//! Shared fixtures for the unit tests: a `ServerUseCases` on the memory repos with fake ports, and entity/key/asset builders.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use api_domain::*;
use td_application::{
    CertificateUseCases, SigningConfig, SigningUseCases, Storage, ValidationUseCases,
};
use td_domain::model::{CleanupReport, MachineInfo, TrustedIssuers};
use td_domain::ports::{
    Clock, Downloader, FileStore, MachineInfoProvider, Pkcs12Opener, SecureRandom, Signer,
    TimestamperFactory, TrustList,
};

use super::memory::*;
use super::server_certs::pack;
use super::*;

pub(crate) const NOW: i64 = 1_800_000_000;
pub(crate) const A4: &[u8] = include_bytes!("../../../test/pdf/a4-3p.pdf");

/// Ports these tests never reach (no signing, network or files); the vault seals as identity.
struct Fake;

impl FileStore for Fake {
    fn create_dir_all<'a>(&'a self, _: &'a Path) -> BoxFuture<'a, Result<()>> {
        unreachable!()
    }
    fn write<'a>(&'a self, _: &'a Path, _: &'a [u8]) -> BoxFuture<'a, Result<()>> {
        unreachable!()
    }
    fn read<'a>(&'a self, _: &'a Path) -> BoxFuture<'a, Result<Vec<u8>>> {
        unreachable!()
    }
    fn exists<'a>(&'a self, _: &'a Path) -> BoxFuture<'a, bool> {
        unreachable!()
    }
    fn is_dir<'a>(&'a self, _: &'a Path) -> BoxFuture<'a, bool> {
        unreachable!()
    }
    fn delete_older_than<'a>(
        &'a self,
        _: &'a Path,
        _: Duration,
    ) -> BoxFuture<'a, Result<CleanupReport>> {
        unreachable!()
    }
}

impl Downloader for Fake {
    fn download<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<Vec<u8>>> {
        unreachable!()
    }
}

impl TrustList for Fake {
    fn trusted_issuers(&self) -> BoxFuture<'_, Arc<TrustedIssuers>> {
        Box::pin(async { Arc::new(TrustedIssuers::default()) })
    }
}

impl TimestamperFactory for Fake {
    fn for_url(&self, _: &str) -> Result<Box<dyn td_domain::ports::Timestamper>> {
        unreachable!()
    }
}

impl MachineInfoProvider for Fake {
    fn machine_info(&self) -> MachineInfo {
        MachineInfo::default()
    }
}

impl Pkcs12Opener for Fake {
    fn open(&self, _: &[u8], _: &str) -> Result<Box<dyn Signer>> {
        unreachable!()
    }
}

impl Clock for Fake {
    fn now_unix(&self) -> i64 {
        NOW
    }
    fn current_year(&self) -> i32 {
        2027
    }
}

impl TestCertificateIssuer for Fake {
    fn issue(&self, _: &TestCertificateRequest) -> Result<Vec<u8>> {
        unreachable!()
    }
}

impl SecureRandom for Fake {
    fn fill(&self, buf: &mut [u8]) -> Result<()> {
        buf.fill(7);
        Ok(())
    }
}

impl AdminAuthenticator for Fake {
    fn authenticate<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<Admin>> {
        unreachable!()
    }
}

impl CertificateKeyHasher for Fake {
    fn hash<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<String>> {
        Box::pin(async move { Ok(format!("hash:{key}")) })
    }
    fn verify<'a>(&'a self, key: &'a str, hash: &'a str) -> BoxFuture<'a, Result<bool>> {
        Box::pin(async move { Ok(hash == format!("hash:{key}")) })
    }
}

impl SecretBox for Fake {
    fn seal(&self, plain: &[u8]) -> Result<Vec<u8>> {
        Ok(plain.to_vec())
    }
    fn open(&self, sealed: &[u8]) -> Result<Vec<u8>> {
        Ok(sealed.to_vec())
    }
}

pub(crate) fn server() -> ServerUseCases {
    let fake = Arc::new(Fake);
    let validation = ValidationUseCases {
        files: fake.clone(),
        downloader: fake.clone(),
        trust: fake.clone(),
        extra_anchors: vec![],
        network: None,
        clock: fake.clone(),
        documents_path: Default::default(),
    };
    let signing = SigningUseCases {
        files: fake.clone(),
        downloader: fake.clone(),
        certificates: CertificateUseCases::new(vec![], fake.clone()),
        pkcs12: fake.clone(),
        timestampers: fake.clone(),
        machine: fake.clone(),
        clock: fake.clone(),
        config: SigningConfig {
            documents_path: Default::default(),
            assets_dir: Default::default(),
            agent_version: String::new(),
            os_name: String::new(),
            contact_info: String::new(),
            default_logo_url: String::new(),
            default_tsa_url: String::new(),
            storage: Storage::Memory,
        },
        ltv: None,
    };
    let keys = Arc::new(MemoryKeys::default());
    ServerUseCases {
        audit: Arc::new(MemoryAudit::new(keys.clone())),
        keys,
        tenants: Arc::new(MemoryTenants::default()),
        profiles: Arc::new(MemoryProfiles::default()),
        logos: Arc::new(MemoryLogos::default()),
        tenant_logos: Arc::new(MemoryTenantLogos::default()),
        samples: Arc::new(MemorySamples::default()),
        sgd: Arc::new(MemorySgdStatus::default()),
        sgd_templates: Arc::new(MemorySgdTemplates::default()),
        stamps: Arc::new(MemoryDocTypeStamps::default()),
        tenant_users: Arc::new(MemoryTenantUsers::default()),
        type_tests: Arc::new(MemoryTypeTests::default()),
        converter: Arc::new(DisabledConverter),
        admins: fake.clone(),
        signers: Arc::new(StaticSigners::default()),
        sessions: Arc::new(DisabledSessions),
        session_ttl_secs: 60,
        certificates: Arc::new(MemoryCertificates::default()),
        vault: fake.clone(),
        key_hasher: fake.clone(),
        max_auth_age_secs: 3600,
        signing,
        validation,
        downloader: fake.clone(),
        pkcs12: fake.clone(),
        clock: fake.clone(),
        random: fake.clone(),
        test_ca: fake,
    }
}

pub(crate) async fn tenant(s: &ServerUseCases, name: &str) -> Tenant {
    s.tenants
        .insert(NewTenant {
            slug: format!("{:0<18}", name.to_ascii_lowercase()),
            name: name.into(),
            issuer: "https://auth.test".into(),
            audiences: vec!["sgd".into()],
            dni_claim: "dni".into(),
        })
        .await
        .unwrap()
}

pub(crate) async fn key(s: &ServerUseCases, tenant: Option<&Tenant>) -> ApiKey {
    s.keys
        .insert(NewApiKey {
            name: "SGD".into(),
            slug: String::new(),
            key_hash: format!("{:?}", tenant.map(|t| &t.id)),
            check_domains: false,
            require_signer: false,
            tenant_id: tenant.map(|t| t.id.clone()),
            expires_at: None,
        })
        .await
        .unwrap()
}

pub(crate) async fn profile(
    s: &ServerUseCases,
    owner: Option<&ApiKey>,
    name: &str,
) -> SigningProfile {
    s.profiles
        .insert(NewSigningProfile {
            api_key_id: owner.map(|k| k.id.clone()),
            name: name.into(),
            signature_level: "B".into(),
            tsa_url: String::new(),
            reason: String::new(),
            cargo: String::new(),
            lugar: String::new(),
            page_mode: "first".into(),
            pages: vec![],
            stamp_x: 0.0,
            stamp_y: 0.0,
            visto_bueno: false,
            stamp_style: "visto_bueno".into(),
            logo_url: String::new(),
        })
        .await
        .unwrap()
}

pub(crate) async fn cert(
    s: &ServerUseCases,
    tenant: &Tenant,
    serial: &str,
    is_test: bool,
) -> ServerCertificate {
    s.certificates
        .insert(NewServerCertificate {
            name: format!("Cert {serial}"),
            subject: format!("CN=PRUEBA {serial}"),
            issuer: "CN=TEST CA".into(),
            serial: serial.into(),
            dni: "12345678".into(),
            not_before: 0,
            not_after: (NOW + 3600) * 1_000_000,
            allowed_subjects: vec![],
            tenant_id: Some(tenant.id.clone()),
            is_test,
            key_hash: None,
            sealed: pack(&format!("clave-{serial}"), serial.as_bytes()),
        })
        .await
        .unwrap()
}

pub(crate) fn sample(
    name: &str,
    profile: Option<&SigningProfile>,
    style: Option<&str>,
) -> NewSample {
    NewSample {
        name: name.into(),
        description: "Oficio del SGD".into(),
        pdf: A4.to_vec(),
        filename: None,
        profile_id: profile.map(|p| p.id.clone()),
        stamp_style: style.map(Into::into),
        doc_type_code: None,
    }
}

pub(crate) fn invalid<T: std::fmt::Debug>(r: Result<T>) -> String {
    match r {
        Err(DomainError::InvalidParams(m)) => m,
        other => panic!("se esperaba InvalidParams: {other:?}"),
    }
}

pub(crate) fn forbidden<T: std::fmt::Debug>(r: Result<T>) -> String {
    match r {
        Err(DomainError::Forbidden(m)) => m,
        other => panic!("se esperaba Forbidden: {other:?}"),
    }
}
