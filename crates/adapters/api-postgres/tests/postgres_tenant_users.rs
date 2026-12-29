//! Entity users on real PostgreSQL (only with `TD_TEST_DATABASE_URL`, which is wiped first).

use api_domain::*;
use api_postgres::Postgres;
use sqlx::Executor;

fn user(dni: &str, name: &str) -> NewTenantUser {
    NewTenantUser {
        dni: dni.into(),
        full_name: name.into(),
    }
}

#[tokio::test]
async fn postgres_tenant_users() {
    let Ok(url) = std::env::var("TD_TEST_DATABASE_URL") else {
        eprintln!("TD_TEST_DATABASE_URL no definida: se omiten las pruebas de PostgreSQL");
        return;
    };
    let pg = Postgres::connect(&url).await.expect("conexión");
    pg.pool()
        .execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public;")
        .await
        .unwrap();
    pg.migrate().await.unwrap();
    let mut ids = Vec::new();
    for (slug, issuer) in [
        ("usrslug00000000001", "https://a.test"),
        ("usrslug00000000002", "https://b.test"),
    ] {
        let new = NewTenant {
            slug: slug.into(),
            name: slug.into(),
            issuer: issuer.into(),
            audiences: vec!["sgd".into()],
            dni_claim: "dni".into(),
        };
        ids.push(TenantRepository::insert(&pg, new).await.unwrap().id);
    }
    let repo: &dyn TenantUserRepository = &pg;
    let names = |l: Vec<TenantUser>| l.into_iter().map(|u| u.full_name).collect::<Vec<_>>();

    let first = vec![user("1", "LUIS"), user("2", "ANA")];
    assert_eq!(repo.replace(&ids[0], first.clone()).await.unwrap(), 2);
    assert_eq!(
        repo.replace(&ids[1], vec![user("1", "OTRO")])
            .await
            .unwrap(),
        1
    );
    let before = repo.list(&ids[0]).await.unwrap();
    // Same list: nothing changes, not even the date.
    assert_eq!(repo.replace(&ids[0], first).await.unwrap(), 0);
    assert_eq!(repo.list(&ids[0]).await.unwrap(), before);

    // One renamed, one gone, one new; the other entity stays as it was.
    let next = vec![user("2", "ANA MARIA"), user("3", "ZOE")];
    assert_eq!(repo.replace(&ids[0], next).await.unwrap(), 3);
    assert_eq!(
        names(repo.list(&ids[0]).await.unwrap()),
        ["ANA MARIA", "ZOE"]
    );
    assert_eq!(names(repo.list(&ids[1]).await.unwrap()), ["OTRO"]);

    TenantRepository::delete(&pg, &ids[0]).await.unwrap();
    assert!(repo.list(&ids[0]).await.unwrap().is_empty());
}
