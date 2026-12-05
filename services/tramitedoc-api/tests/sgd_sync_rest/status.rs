//! The status report an SGD pushes and how the console shows it.

use super::*;

#[tokio::test]
async fn status_report_and_admin_view() {
    let env = Env::new().await;
    let a = env.tenant("GORE").await;
    let b = env.tenant("OTRA").await;
    let (tid, tslug) = (a["id"].as_str().unwrap(), a["slug"].as_str().unwrap());
    let (kid, key) = env.key("SGD GORE", Some(tid)).await;
    let (_, legacy) = env.key("Antiguo", None).await;
    let status = json!({"version": "2.3.0", "app_url": "https://sgd.gore.gob.pe", "checks": {"db": "ok", "storage": {"ok": true}}});

    // Same authentication as /api/sign; a key must belong to an entity.
    let (s, _) = env
        .call(
            Method::PUT,
            "/api/sgd/status",
            "tda_mala",
            Some(status.clone()),
        )
        .await;
    assert_eq!(s, 401);
    let (s, v) = env
        .call(
            Method::PUT,
            "/api/sgd/status",
            &legacy,
            Some(status.clone()),
        )
        .await;
    assert_eq!(
        (s, v["detail"].as_str().unwrap()),
        (403, "La credencial no pertenece a una entidad")
    );

    // Effective logos: own `firma` wins over the entity's; `membrete` is inherited.
    for path in [
        format!("/api/admin/tenants/{tid}/logos/firma"),
        format!("/api/admin/tenants/{tid}/logos/membrete"),
        format!("/api/admin/keys/{kid}/logos/firma"),
    ] {
        let (s, v) = env
            .admin(
                Method::PUT,
                &path,
                Some(json!({"png_base64": png_of(4, 2)})),
            )
            .await;
        assert_eq!(s, 200, "{path}: {v}");
    }

    let (s, v) = env
        .call(Method::PUT, "/api/sgd/status", &key, Some(status.clone()))
        .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(
        keys_of(&v),
        ["tenant", "key", "logos", "certificates", "server_time"]
    );
    assert_eq!(
        v["tenant"],
        json!({"id": tid, "slug": tslug, "name": "GORE"})
    );
    assert_eq!(v["key"], json!({"id": kid, "name": "SGD GORE"}));
    assert_eq!(
        v["logos"],
        json!([{"kind": "firma", "source": "system"}, {"kind": "membrete", "source": "tenant"}])
    );
    assert_eq!(
        v["certificates"],
        json!({"total": 0, "active": 0, "expiring_30d": 0})
    );
    assert!(v["server_time"].as_str().unwrap().ends_with("+00:00"));

    // Validation: checks must be an object ≤ 16 KB, app_url http(s) or empty.
    for (body, needle) in [
        (json!({"version": "1", "checks": [1]}), "checks"),
        (
            json!({"version": "1", "checks": {"x": "a".repeat(16 * 1024)}}),
            "16 KB",
        ),
        (json!({"version": "1", "app_url": "ftp://sgd"}), "app_url"),
    ] {
        let (s, v) = env
            .call(Method::PUT, "/api/sgd/status", &key, Some(body))
            .await;
        assert_eq!(s, 422, "{v}");
        assert!(v["detail"].to_string().contains(needle), "{v}");
    }

    // Admin view: newest report per system, with the caller IP.
    let (s, v) = env
        .admin(
            Method::GET,
            &format!("/api/admin/tenants/{tslug}/sgd-status"),
            None,
        )
        .await;
    assert_eq!(s, 200, "{v}");
    let sys = &v["systems"][0];
    assert_eq!(v["systems"].as_array().unwrap().len(), 1);
    assert_eq!(
        keys_of(sys),
        [
            "key_id",
            "key_name",
            "version",
            "app_url",
            "checks",
            "remote_ip",
            "reported_at"
        ]
    );
    assert_eq!(
        (
            &sys["key_id"],
            &sys["key_name"],
            &sys["version"],
            &sys["remote_ip"]
        ),
        (
            &json!(kid),
            &json!("SGD GORE"),
            &json!("2.3.0"),
            &json!("203.0.113.9")
        )
    );
    assert_eq!(sys["checks"], status["checks"]);
    let (s, v) = env
        .admin(
            Method::GET,
            &format!(
                "/api/admin/tenants/{}/sgd-status",
                b["id"].as_str().unwrap()
            ),
            None,
        )
        .await;
    assert_eq!((s, v), (200, json!({"systems": []})));
    let (s, _) = env
        .admin(
            Method::GET,
            "/api/admin/tenants/noexiste000000000/sgd-status",
            None,
        )
        .await;
    assert_eq!(s, 404);
    let (s, _) = env
        .call(
            Method::GET,
            &format!("/api/admin/tenants/{tid}/sgd-status"),
            &key,
            None,
        )
        .await;
    assert_eq!(s, 401);

    // A deactivated entity can't sync.
    let (s, _) = env
        .admin(
            Method::PATCH,
            &format!("/api/admin/tenants/{tid}"),
            Some(json!({"is_active": false})),
        )
        .await;
    assert_eq!(s, 200);
    let (s, v) = env
        .call(Method::PUT, "/api/sgd/status", &key, Some(status))
        .await;
    assert_eq!(s, 403, "{v}");
}
