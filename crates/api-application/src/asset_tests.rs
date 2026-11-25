//! Entity assets with the memory repos: test certificates, sample profiles and how a test run picks its guide and cert.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use api_domain::*;
use td_application::{
    CertificateUseCases, SignKind, SignOptions, SigningConfig, SigningUseCases, Storage,
    ValidationUseCases,
};
use td_domain::model::{CleanupReport, MachineInfo, TrustedIssuers};
use td_domain::ports::{
    Clock, Downloader, FileStore, MachineInfoProvider, Pkcs12Opener, SecureRandom, Signer,
    TimestamperFactory, TrustList,
};

use super::memory::*;
use super::server_certs::{TEST_CERT_FORBIDDEN, pack};
use super::*;

const NOW: i64 = 1_800_000_000;
pub(crate) const A4: &[u8] = include_bytes!("../../../testdata/pdf/a4-3p.pdf");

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
        admins: fake.clone(),
        signers: Arc::new(StaticSigners::default()),
        sessions: Arc::new(DisabledSessions),
        session_ttl_secs: 60,
        certificates: Arc::new(MemoryCertificates::default()),
        vault: fake.clone(),
        max_auth_age_secs: 3600,
        signing,
        validation,
        downloader: fake.clone(),
        pkcs12: fake.clone(),
        clock: fake.clone(),
        random: fake,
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

#[tokio::test]
async fn test_certificate_never_signs_for_real() {
    let s = server();
    let t = tenant(&s, "GORE").await;
    let k = key(&s, Some(&t)).await;
    let test = cert(&s, &t, "1", true).await;
    let real = cert(&s, &t, "2", false).await;
    let signer = SignerIdentity {
        subject: "u-juan".into(),
        dni: "12345678".into(),
        mfa: true,
        auth_time: Some(NOW * 1_000_000),
        tenant_id: Some(t.id.clone()),
        ..Default::default()
    };
    // Same entity and DNI, recent second factor: still refused before opening the .pfx.
    let opts = SignOptions {
        certificate_id: test.id.clone(),
        filename: "a.pdf".into(),
        ..Default::default()
    };
    let ctx = SignContext {
        signer: Some(signer.clone()),
        client_ip: None,
    };
    match s
        .sign_with_profile(&k, SignKind::Document, &opts, None, &ctx)
        .await
    {
        Err(SignError::Domain(DomainError::Forbidden(m))) => assert_eq!(m, TEST_CERT_FORBIDDEN),
        other => panic!("se esperaba Forbidden: {other:?}"),
    }
    // Never listed for the user, nor `usable_by`.
    let mine: Vec<String> = s
        .certificates_for(&signer)
        .await
        .unwrap()
        .into_iter()
        .map(|c| c.id)
        .collect();
    assert_eq!(mine, std::slice::from_ref(&real.id));
    assert!(!test.usable_by(&signer) && real.usable_by(&signer));
    // Admin filter.
    let only_test = s.list_certificates(None, Some(true)).await.unwrap();
    assert_eq!(only_test.len(), 1);
    assert!(only_test[0].is_test);
    // A test certificate needs an entity, on upload and on PATCH.
    let upload = UploadCertificate {
        name: "Prueba".into(),
        pfx: vec![],
        password: String::new(),
        allowed_subjects: vec![],
        tenant: None,
        is_test: true,
    };
    assert!(invalid(s.upload_certificate(upload).await).contains("entidad"));
    let detach = ServerCertificateUpdate {
        tenant_id: Some(None),
        ..Default::default()
    };
    assert!(invalid(s.update_certificate(&test.id, detach).await).contains("entidad"));
}

#[tokio::test]
async fn sample_profile_must_belong_to_the_entity() {
    let s = server();
    let (a, b) = (tenant(&s, "GOREA").await, tenant(&s, "GOREB").await);
    let (ka, kb, legacy) = (
        key(&s, Some(&a)).await,
        key(&s, Some(&b)).await,
        key(&s, None).await,
    );
    let global = profile(&s, None, "Global").await;
    let own = profile(&s, Some(&ka), "De A").await;
    let foreign = profile(&s, Some(&kb), "De B").await;
    let orphan = profile(&s, Some(&legacy), "Legacy").await;

    let g = s
        .create_sample(&a.slug, sample("Global", Some(&global), None))
        .await
        .unwrap();
    assert_eq!(
        (g.pages, g.filename.as_str(), g.profile_id.as_deref()),
        (3, "Global.pdf", Some(global.id.as_str()))
    );
    s.create_sample(&a.id, sample("Propio", Some(&own), Some("RECIBIDO")))
        .await
        .unwrap();
    for p in [&foreign, &orphan] {
        let m = invalid(s.create_sample(&a.id, sample("Ajeno", Some(p), None)).await);
        assert!(m.contains("entidad"), "{m}");
    }
    let missing = SigningProfile {
        id: "00000000-0000-4000-8000-000000000000".into(),
        ..own.clone()
    };
    assert!(
        invalid(
            s.create_sample(&a.id, sample("X", Some(&missing), None))
                .await
        )
        .contains("no existe")
    );
    assert!(
        invalid(
            s.create_sample(&a.id, sample("X", None, Some("sello")))
                .await
        )
        .contains("stamp_style")
    );
    let not_pdf = NewSample {
        pdf: b"hola".to_vec(),
        ..sample("X", None, None)
    };
    assert!(invalid(s.create_sample(&a.id, not_pdf).await).contains("PDF"));
    assert!(matches!(
        s.create_sample(&a.id, sample("Global", None, None)).await,
        Err(DomainError::Conflict(_))
    ));
    // Listing by name; the same name is fine in another entity.
    let names: Vec<String> = s
        .list_samples(&a.id)
        .await
        .unwrap()
        .into_iter()
        .map(|x| x.name)
        .collect();
    assert_eq!(names, ["Global", "Propio"]);
    s.create_sample(&b.id, sample("Global", Some(&foreign), None))
        .await
        .unwrap();
    // PATCH: a foreign profile is refused, null clears.
    let to_foreign = TenantSampleUpdate {
        profile_id: Some(Some(foreign.id.clone())),
        ..Default::default()
    };
    invalid(s.update_sample(&a.id, &g.id, to_foreign).await);
    let clear = TenantSampleUpdate {
        profile_id: Some(None),
        stamp_style: Some(Some("solo_logo".into())),
        ..Default::default()
    };
    let cleared = s.update_sample(&a.id, &g.id, clear).await.unwrap();
    assert_eq!(
        (cleared.profile_id, cleared.stamp_style.as_deref()),
        (None, Some("solo_logo"))
    );
    // Another entity's sample is not found through this one.
    assert!(matches!(
        s.get_sample(&b.id, &g.id).await,
        Err(DomainError::NotFound(_))
    ));
}

#[tokio::test]
async fn test_run_picks_sample_guide_and_entity_cert() {
    let s = server();
    let (a, b) = (tenant(&s, "GOREA").await, tenant(&s, "GOREB").await);
    let (ka, kb, legacy) = (
        key(&s, Some(&a)).await,
        key(&s, Some(&b)).await,
        key(&s, None).await,
    );
    let global = profile(&s, None, "Global").await;
    let own = profile(&s, Some(&ka), "De A").await;
    let foreign = profile(&s, Some(&kb), "De B").await;
    let with_profile = s
        .create_sample(&a.id, sample("Oficio", Some(&own), Some("recibido")))
        .await
        .unwrap();
    let styled = s
        .create_sample(&a.id, sample("Carta", None, Some("recibido")))
        .await
        .unwrap();

    // Samples only through a key of their entity.
    s.sample_for_key(&ka, &with_profile.id).await.unwrap();
    for other in [&kb, &legacy] {
        assert!(matches!(
            s.sample_for_key(other, &with_profile.id).await,
            Err(DomainError::NotFound(_))
        ));
    }

    // Guide: the request's profile > the sample's; without either, the request's style > the sample's.
    let g = s
        .test_guide(&ka, None, None, Some(&with_profile))
        .await
        .unwrap();
    assert_eq!(g.profile.map(|p| p.id), Some(own.id.clone()));
    let g = s
        .test_guide(
            &ka,
            Some(&global.id),
            Some("solo_logo"),
            Some(&with_profile),
        )
        .await
        .unwrap();
    assert_eq!(
        (g.profile.map(|p| p.id), g.stamp_style.as_str()),
        (Some(global.id.clone()), "")
    );
    let g = s.test_guide(&ka, None, None, Some(&styled)).await.unwrap();
    assert_eq!(
        (g.profile.is_none(), g.stamp_style.as_str()),
        (true, "recibido")
    );
    let g = s
        .test_guide(&ka, None, Some("solo_logo"), Some(&styled))
        .await
        .unwrap();
    assert_eq!(g.stamp_style, "solo_logo");
    forbidden(s.test_guide(&ka, Some(&foreign.id), None, None).await);

    // Certificate: the entity's newest active test cert, unsealed; never a real or foreign one.
    let older = cert(&s, &a, "10", true).await;
    let newest = cert(&s, &a, "11", true).await;
    let real = cert(&s, &a, "12", false).await;
    let other = cert(&s, &b, "13", true).await;
    let builtin: (&[u8], &str) = (b"builtin", "x");
    let c = s.test_certificate(&ka, None, builtin).await.unwrap();
    assert_eq!(
        (c.id.as_deref(), c.pfx.as_slice(), c.password.as_str()),
        (Some(newest.id.as_str()), &b"11"[..], "clave-11")
    );
    let c = s
        .test_certificate(&ka, Some(&older.id), builtin)
        .await
        .unwrap();
    assert_eq!(c.id, Some(older.id.clone()));
    forbidden(s.test_certificate(&ka, Some(&real.id), builtin).await);
    forbidden(s.test_certificate(&ka, Some(&other.id), builtin).await);
    forbidden(s.test_certificate(&legacy, Some(&older.id), builtin).await);
    invalid(s.test_certificate(&ka, Some("nope"), builtin).await);
    let off = ServerCertificateUpdate {
        is_active: Some(false),
        ..Default::default()
    };
    s.update_certificate(&newest.id, off).await.unwrap();
    let c = s.test_certificate(&ka, None, builtin).await.unwrap();
    assert_eq!(c.id, Some(older.id.clone()));
    forbidden(s.test_certificate(&ka, Some(&newest.id), builtin).await);
    let listed: Vec<String> = s
        .test_certificates_of(&a.slug)
        .await
        .unwrap()
        .into_iter()
        .map(|c| c.id)
        .collect();
    assert_eq!(listed, [older.id]);
}
