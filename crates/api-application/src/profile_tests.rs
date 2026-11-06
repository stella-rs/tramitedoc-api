use api_domain::{NewSigningProfile, SigningProfile, SigningProfileRepository};
use td_application::{SignKind, SignOptions};
use td_domain::DomainError;

use super::memory::MemoryProfiles;
use super::*;

fn new_profile() -> NewSigningProfile {
    NewSigningProfile {
        api_key_id: None,
        name: " Resoluciones ".into(),
        signature_level: "b".into(),
        tsa_url: String::new(),
        reason: "Soy el autor".into(),
        cargo: "Gerente".into(),
        lugar: "Ayacucho".into(),
        page_mode: "LAST".into(),
        pages: vec![],
        stamp_x: 0.5,
        stamp_y: 0.25,
        visto_bueno: false,
        logo_url: "https://logo.test/l.png".into(),
    }
}

fn invalid(p: NewSigningProfile, tsa: &str) -> String {
    let mut p = p;
    match validate_profile(&mut p, tsa) {
        Err(DomainError::InvalidParams(m)) => m,
        other => panic!("se esperaba InvalidParams: {other:?}"),
    }
}

#[test]
fn validation_normalizes() {
    let mut p = new_profile();
    validate_profile(&mut p, "").unwrap();
    assert_eq!(
        (
            p.name.as_str(),
            p.signature_level.as_str(),
            p.page_mode.as_str()
        ),
        ("Resoluciones", "B", "last")
    );
}

#[test]
fn validation_rules() {
    let with = |f: fn(&mut NewSigningProfile)| {
        let mut p = new_profile();
        f(&mut p);
        p
    };
    assert!(invalid(with(|p| p.name = "  ".into()), "").contains("name"));
    let lta = invalid(with(|p| p.signature_level = "LTA".into()), "http://tsa");
    assert!(lta.contains("LTA") && lta.contains("'LT'"), "{lta}");
    assert!(invalid(with(|p| p.signature_level = "X".into()), "").contains("B, T o LT"));
    // T/LT need a TSA: the profile's or the server default.
    assert!(invalid(with(|p| p.signature_level = "T".into()), "").contains("tsa_url"));
    let mut t = with(|p| p.signature_level = "lt".into());
    validate_profile(&mut t, "http://tsa.default").unwrap();
    let mut t = with(|p| {
        p.signature_level = "T".into();
        p.tsa_url = "http://tsa.propia".into();
    });
    validate_profile(&mut t, "").unwrap();
    assert!(invalid(with(|p| p.stamp_x = 1.5), "").contains("stamp_x"));
    assert!(invalid(with(|p| p.stamp_y = -0.1), "").contains("stamp_y"));
    assert!(invalid(with(|p| p.page_mode = "odd".into()), "").contains("page_mode"));
    assert!(invalid(with(|p| p.page_mode = "list".into()), "").contains("pages"));
    assert!(
        invalid(
            with(|p| {
                p.page_mode = "list".into();
                p.pages = vec![1, 0];
            }),
            ""
        )
        .contains(">= 1")
    );
}

fn stored(level: &str) -> SigningProfile {
    let mut n = new_profile();
    n.signature_level = level.into();
    n.tsa_url = "http://tsa.perfil".into();
    validate_profile(&mut n, "").unwrap();
    SigningProfile {
        id: "p".into(),
        api_key_id: n.api_key_id,
        name: n.name,
        signature_level: n.signature_level,
        tsa_url: n.tsa_url,
        reason: n.reason,
        cargo: n.cargo,
        lugar: n.lugar,
        page_mode: "list".into(),
        pages: vec![2],
        stamp_x: n.stamp_x,
        stamp_y: n.stamp_y,
        visto_bueno: true,
        logo_url: n.logo_url,
        created_at: 0,
        updated_at: 0,
    }
}

#[test]
fn profile_fills_only_empty_fields() {
    let mut o = SignOptions {
        cargo: "Director".into(),
        ..Default::default()
    };
    apply_profile(&mut o, SignKind::Document, &stored("T"));
    assert_eq!(o.cargo, "Director", "la petición manda");
    assert_eq!(o.motivo, "Soy el autor");
    assert_eq!(
        (o.lugar.as_str(), o.page_mode.as_str()),
        ("Ayacucho", "list")
    );
    assert_eq!(o.pages, vec![2]);
    assert_eq!((o.stamp_x, o.stamp_y), (0.5, 0.25));
    assert!(o.visto_bueno);
    assert_eq!(o.tsa_url, "http://tsa.perfil");

    // Explicit request values; level B drops the TSA.
    let mut o = SignOptions {
        motivo: "Propio".into(),
        page_mode: "first".into(),
        stamp_x: 0.1,
        ..Default::default()
    };
    apply_profile(&mut o, SignKind::Document, &stored("B"));
    assert_eq!(
        (o.motivo.as_str(), o.page_mode.as_str()),
        ("Propio", "first")
    );
    assert!(o.pages.is_empty());
    assert_eq!((o.stamp_x, o.stamp_y), (0.1, 0.0));
    assert!(o.tsa_url.is_empty());

    // Letterhead: no position, pages or visto bueno from the profile.
    let mut o = SignOptions {
        page_mode: "all".into(),
        ..Default::default()
    };
    apply_profile(&mut o, SignKind::Membrete, &stored("T"));
    assert_eq!(
        (o.stamp_x, o.visto_bueno, o.page_mode.as_str()),
        (0.0, false, "all")
    );
}

/// The in-memory repository's futures are already ready: one poll resolves them.
fn now<F: std::future::IntoFuture>(f: F) -> F::Output {
    let mut f = std::pin::pin!(f.into_future());
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match f.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(v) => v,
        std::task::Poll::Pending => panic!("futuro pendiente"),
    }
}

#[test]
fn memory_profiles_round_trip() {
    let repo = MemoryProfiles::default();
    let mut n = new_profile();
    validate_profile(&mut n, "").unwrap();
    let a = now(repo.insert(n.clone())).unwrap();
    assert!(matches!(
        now(repo.insert(n.clone())),
        Err(DomainError::Conflict(_))
    ));
    let mut other = n.clone();
    other.api_key_id = Some("k".into());
    now(repo.insert(other)).unwrap();
    assert_eq!(now(repo.list(None)).unwrap().len(), 2);
    assert_eq!(now(repo.list(Some(None))).unwrap(), vec![a.clone()]);
    assert_eq!(now(repo.list(Some(Some("k")))).unwrap().len(), 1);
    n.cargo = "Otro".into();
    let u = now(repo.update(&a.id, &n)).unwrap().unwrap();
    assert_eq!((u.cargo.as_str(), u.created_at), ("Otro", a.created_at));
    assert!(now(repo.delete(&a.id)).unwrap());
    assert!(!now(repo.delete(&a.id)).unwrap());
    assert!(now(repo.get(&a.id)).unwrap().is_none());
}
