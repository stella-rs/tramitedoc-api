//! PNG checks, logo kinds, the memory repo and resolution order (system > entity > default).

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
