//! The audit has every write, not only the signatures.

use super::*;

impl Env {
    /// Everything recorded, oldest first.
    async fn audit(&self, query: &str) -> Vec<Value> {
        let path = format!("/api/admin/audit?limit=200&{query}");
        let (s, v) = self.admin(Method::GET, &path, None).await;
        assert_eq!(s, 200, "{v}");
        let mut rows = v["audit"].as_array().unwrap().clone();
        rows.reverse();
        rows
    }
}

fn actions(rows: &[Value]) -> Vec<&str> {
    rows.iter().map(|r| r["action"].as_str().unwrap()).collect()
}

#[tokio::test]
async fn changes_of_admins_and_systems_with_who_and_what() {
    let env = Env::new().await;
    let a = env.tenant("Entidad A", ISSUER_A).await;
    let (slug, tid) = (a["slug"].as_str().unwrap(), a["id"].as_str().unwrap());
    let (key_id, key) = env.key("SGD A", slug).await;
    let users = json!({"users": [{"dni": "12345678", "full_name": "ROJAS JUAN"}]});
    for _ in 0..2 {
        let (s, _) = env
            .call(
                Method::PUT,
                "/api/sgd/users",
                &key,
                None,
                Some(users.clone()),
            )
            .await;
        assert_eq!(s, 200);
    }
    let tests = format!("/api/admin/tenants/{slug}/test-certificates");
    let (_, cert) = env
        .admin(
            Method::POST,
            &tests,
            Some(json!({"dni": "12345678", "certificate_key": "clave-larga"})),
        )
        .await;
    let cert_path = format!("/api/admin/certificates/{}", cert["id"].as_str().unwrap());
    env.admin(Method::PATCH, &cert_path, Some(json!({"name": "Otra"})))
        .await;
    env.admin(Method::DELETE, &cert_path, None).await;
    env.admin(Method::DELETE, &cert_path, None).await;
    env.admin(
        Method::POST,
        &format!("/api/admin/keys/{key_id}/test-sign"),
        Some(json!({"template": "a4-1p"})),
    )
    .await;
    let bad = json!({"name": "x", "pfx": "AA==", "password": "secreto-1", "tenant_id": slug});
    env.admin(Method::POST, "/api/admin/certificates", Some(bad))
        .await;

    let rows = env.audit("kind=all").await;
    assert_eq!(
        actions(&rows),
        [
            "tenant.create",
            "key.create",
            // Once: the second list changed nothing.
            "users.sync",
            "certificate.generate_test",
            "certificate.update",
            "certificate.delete",
            "certificate.delete",
            "test.sign",
            "certificate.create",
        ]
    );
    assert_eq!(rows[0]["target"]["id"], tid);
    assert!(rows.iter().all(|r| r["kind"] == "event"));
    assert_eq!(rows[1]["target"]["name"], "SGD A");
    assert_eq!(
        (
            &rows[2]["actor"]["type"],
            &rows[2]["key_name"],
            &rows[2]["detail"]
        ),
        (&json!("system"), &json!("SGD A"), &json!("1"))
    );
    assert_eq!(rows[3]["actor"]["name"], "Admin Uno");
    assert_eq!(
        (&rows[4]["fields"], &rows[4]["target"]["name"]),
        (&json!("name"), &json!("Otra"))
    );
    // Deleted: its name stays; deleting it again is a failed attempt.
    assert_eq!(
        (&rows[5]["success"], &rows[5]["target"]["name"]),
        (&json!(true), &json!("Otra"))
    );
    assert_eq!(rows[6]["success"], false);
    assert_eq!(rows[8]["success"], false, "{}", rows[8]);
    for r in &rows[1..6] {
        assert_eq!(r["tenant_id"], tid, "{r}");
    }
    let dump = serde_json::to_string(&rows).unwrap();
    assert!(
        !dump.contains("secreto-1") && !dump.contains(&key),
        "{dump}"
    );

    // 1.x reads: only signatures, and none was made.
    assert!(env.audit("").await.is_empty());
    assert_eq!(env.audit("kind=all&success=false").await.len(), 2);
    assert_eq!(env.audit("kind=event&action=key.create").await.len(), 1);
    assert_eq!(env.audit("kind=all&q=otra").await.len(), 2);
    let (_, v) = env
        .admin(
            Method::GET,
            &format!("/api/admin/audit?kind=all&limit=1&tenant_id={tid}"),
            None,
        )
        .await;
    assert!(v["total"].as_i64().unwrap() > 1 && v["audit"].as_array().unwrap().len() == 1);
    let (s, _) = env
        .admin(Method::GET, "/api/admin/audit?kind=todo", None)
        .await;
    assert_eq!(s, 422);
}

#[tokio::test]
async fn refused_signatures_and_attempts() {
    let env = Env::new().await;
    let a = env.tenant("Entidad A", ISSUER_A).await;
    let (_, key) = env.key("SGD A", a["slug"].as_str().unwrap()).await;
    let doc = json!({"url": format!("{}/a4-1p.pdf", env.www.base), "filename": "a.pdf",
                     "certificate_id": "6f1c0000-0000-4000-a000-000000000001"});
    // Without the user, with an unknown certificate, and a system whose key doesn't exist (nobody to record).
    for (token, signer) in [
        (key.as_str(), None),
        (key.as_str(), Some("a-juan")),
        ("tda_no-existe", None),
    ] {
        let (s, _) = env
            .call(Method::POST, "/api/sign", token, signer, Some(doc.clone()))
            .await;
        assert!(s >= 400, "{s}");
    }
    // Logged in, but not an administrator.
    let (s, _) = env
        .call(
            Method::POST,
            "/api/admin/tenants",
            "user-token",
            None,
            Some(json!({"name": "X"})),
        )
        .await;
    assert_eq!(s, 403);

    let rows = env.audit("kind=all&success=false").await;
    assert_eq!(
        actions(&rows),
        ["sign_document", "sign_document", "tenant.create"]
    );
    assert_eq!(rows[0]["actor"]["type"], "system");
    assert_eq!(rows[1]["actor"]["type"], "signer");
    assert_eq!(rows[1]["actor"]["dni"], "12345678");
    assert!(rows[1]["error"].as_str().is_some_and(|e| !e.is_empty()));
    assert_eq!(
        (&rows[2]["actor"], &rows[2]["error"]),
        (&Value::Null, &json!("Se requiere rol admin"))
    );
}
