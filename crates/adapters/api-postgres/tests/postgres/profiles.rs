//! Signing profiles and system logos of a key, run from `postgres_repository` on the same database.

use api_domain::*;
use api_postgres::Postgres;

fn profile(key: Option<&str>, name: &str) -> NewSigningProfile {
    NewSigningProfile {
        api_key_id: key.map(Into::into),
        name: name.into(),
        signature_level: "LT".into(),
        tsa_url: "http://tsa.test".into(),
        reason: "Soy el autor".into(),
        cargo: "Gerente".into(),
        lugar: "Ayacucho".into(),
        page_mode: "list".into(),
        pages: vec![1, 3],
        stamp_x: 0.25,
        stamp_y: 0.75,
        visto_bueno: true,
        stamp_style: "visto_bueno".into(),
        logo_url: String::new(),
    }
}

/// Signing profiles: round trip, unique names per key (and among globals), filters and cascade.
pub async fn profiles(pg: &Postgres, key: &str) {
    let own = SigningProfileRepository::insert(pg, profile(Some(key), "Resoluciones"))
        .await
        .unwrap();
    assert_eq!(own.api_key_id.as_deref(), Some(key));
    assert_eq!(
        (own.pages.clone(), own.stamp_x, own.stamp_y),
        (vec![1, 3], 0.25, 0.75)
    );
    assert!(own.visto_bueno && own.created_at == own.updated_at);
    assert_eq!(own.stamp_style, "visto_bueno");
    let mut styled = profile(Some(key), "Recibidos");
    (styled.stamp_style, styled.visto_bueno) = ("recibido".into(), false);
    let styled = SigningProfileRepository::insert(pg, styled).await.unwrap();
    assert_eq!(styled.stamp_style, "recibido");
    let mut bad = profile(Some(key), "Malo");
    bad.stamp_style = "sello".into();
    assert!(
        SigningProfileRepository::insert(pg, bad).await.is_err(),
        "CHECK de stamp_style"
    );
    assert!(
        SigningProfileRepository::delete(pg, &styled.id)
            .await
            .unwrap()
    );
    let dup = SigningProfileRepository::insert(pg, profile(Some(key), "Resoluciones")).await;
    assert!(matches!(dup, Err(DomainError::Conflict(_))), "{dup:?}");
    let global = SigningProfileRepository::insert(pg, profile(None, "Resoluciones"))
        .await
        .unwrap();
    let dup = SigningProfileRepository::insert(pg, profile(None, "Resoluciones")).await;
    assert!(
        matches!(dup, Err(DomainError::Conflict(_))),
        "globales únicos"
    );
    let missing = profile(Some("00000000-0000-0000-0000-000000000000"), "X");
    let err = SigningProfileRepository::insert(pg, missing).await;
    assert!(matches!(err, Err(DomainError::NotFound(_))), "{err:?}");

    assert_eq!(
        SigningProfileRepository::list(pg, None)
            .await
            .unwrap()
            .len(),
        2
    );
    let globals = SigningProfileRepository::list(pg, Some(None))
        .await
        .unwrap();
    assert_eq!(globals, vec![global.clone()]);
    let mine = SigningProfileRepository::list(pg, Some(Some(key)))
        .await
        .unwrap();
    assert_eq!(mine, vec![own.clone()]);
    assert_eq!(
        SigningProfileRepository::get(pg, &own.id).await.unwrap(),
        Some(own.clone())
    );

    let mut changed = NewSigningProfile::from(own.clone());
    changed.signature_level = "B".into();
    changed.pages = vec![];
    changed.page_mode = "last".into();
    let updated = SigningProfileRepository::update(pg, &own.id, &changed)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (updated.signature_level.as_str(), updated.page_mode.as_str()),
        ("B", "last")
    );
    assert!(updated.pages.is_empty() && updated.updated_at >= own.updated_at);
    assert_eq!(updated.created_at, own.created_at);
    let none =
        SigningProfileRepository::update(pg, "00000000-0000-0000-0000-000000000000", &changed);
    assert!(none.await.unwrap().is_none());

    assert!(
        SigningProfileRepository::delete(pg, &global.id)
            .await
            .unwrap()
    );
    assert!(
        !SigningProfileRepository::delete(pg, &global.id)
            .await
            .unwrap()
    );
    logos(pg, key).await;

    // Deleting the key deletes its profiles and logos.
    sqlx::query("DELETE FROM sign_audit WHERE api_key_id = $1::uuid")
        .bind(key)
        .execute(pg.pool())
        .await
        .unwrap();
    sqlx::query("DELETE FROM api_keys WHERE id = $1::uuid")
        .bind(key)
        .execute(pg.pool())
        .await
        .unwrap();
    assert!(
        SigningProfileRepository::get(pg, &own.id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        SystemLogoRepository::list(pg, key)
            .await
            .unwrap()
            .is_empty()
    );
}

fn logo(key: &str, kind: &str, png: &[u8]) -> NewSystemLogo {
    NewSystemLogo {
        api_key_id: key.into(),
        kind: kind.into(),
        png: png.to_vec(),
        sha256: format!("sha-{kind}"),
        width: 10,
        height: 5,
    }
}

/// System logos: upsert replaces, list in kind order, get with bytes, delete, unknown key.
async fn logos(pg: &Postgres, key: &str) {
    let m = SystemLogoRepository::upsert(pg, logo(key, "membrete", b"m"))
        .await
        .unwrap();
    assert_eq!((m.size_bytes, m.width, m.height), (1, 10, 5));
    SystemLogoRepository::upsert(pg, logo(key, "firma", b"f1"))
        .await
        .unwrap();
    let f = SystemLogoRepository::upsert(pg, logo(key, "firma", b"f22"))
        .await
        .unwrap();
    assert_eq!(f.size_bytes, 3);
    let kinds: Vec<String> = SystemLogoRepository::list(pg, key)
        .await
        .unwrap()
        .into_iter()
        .map(|l| l.kind)
        .collect();
    assert_eq!(kinds, ["firma", "membrete"]);
    let (meta, png) = SystemLogoRepository::get(pg, key, "firma")
        .await
        .unwrap()
        .unwrap();
    assert_eq!((meta, png.as_slice()), (f, &b"f22"[..]));
    assert!(
        SystemLogoRepository::get(pg, key, "recibido")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        SystemLogoRepository::delete(pg, key, "membrete")
            .await
            .unwrap()
    );
    assert!(
        !SystemLogoRepository::delete(pg, key, "membrete")
            .await
            .unwrap()
    );
    let missing = SystemLogoRepository::upsert(
        pg,
        logo("00000000-0000-0000-0000-000000000000", "firma", b"x"),
    )
    .await;
    assert!(
        matches!(missing, Err(DomainError::NotFound(_))),
        "{missing:?}"
    );
    let bad = SystemLogoRepository::upsert(pg, logo(key, "otro", b"x")).await;
    assert!(bad.is_err(), "CHECK de kind");
}
