//! Entity logos and how its systems inherit them.

use super::*;

#[tokio::test]
async fn tenant_logos_are_inherited() {
    let env = Env::new().await;
    let t = env.tenant("Entidad A", ISSUER_A).await;
    let (slug, tid) = (t["slug"].as_str().unwrap(), t["id"].as_str().unwrap());
    let (key_id, key) = env.key("SGD", slug).await;
    let base = format!("/api/admin/tenants/{slug}/logos");

    let (s, _) = env.call(Method::GET, &base, "user-token", None, None).await;
    assert_eq!(s, 403);
    let (s, v) = env.admin(Method::GET, &base, None).await;
    assert_eq!((s, v), (200, json!({"logos": []})));

    // Upload (also as a data: URL), same metadata as a system logo.
    let firma = png_of(30, 12, 1);
    let body = json!({"png_base64": format!("data:image/png;base64,{}", STANDARD.encode(&firma))});
    let (s, l) = env
        .admin(Method::PUT, &format!("{base}/firma"), Some(body))
        .await;
    assert_eq!(s, 200, "{l}");
    assert_eq!(
        fields(&l),
        [
            "kind",
            "content_type",
            "size_bytes",
            "width",
            "height",
            "sha256",
            "updated_at"
        ]
    );
    assert_eq!(
        (l["width"].as_u64(), l["height"].as_u64()),
        (Some(30), Some(12))
    );
    for (kind, body, want) in [
        (
            "firma",
            json!({"png_base64": STANDARD.encode(b"GIF89a")}),
            400,
        ),
        ("sello", json!({"png_base64": STANDARD.encode(&firma)}), 400),
        ("firma", json!({}), 422),
    ] {
        let (s, v) = env
            .admin(Method::PUT, &format!("{base}/{kind}"), Some(body))
            .await;
        assert_eq!(s, want, "{kind}: {v}");
    }
    let (s, _) = env
        .admin(
            Method::GET,
            "/api/admin/tenants/zzzzzzzzzzzzzzzzzz/logos",
            None,
        )
        .await;
    assert_eq!(s, 404);
    let (s, got) = env
        .admin(
            Method::GET,
            &format!("/api/admin/tenants/{tid}/logos/firma"),
            None,
        )
        .await;
    assert_eq!(s, 200, "{got}");
    assert_eq!(got["png_base64"], STANDARD.encode(&firma));

    // The system shows what it inherits next to its own logos.
    let (s, v) = env
        .admin(
            Method::GET,
            &format!("/api/admin/keys/{key_id}/logos"),
            None,
        )
        .await;
    assert_eq!(s, 200);
    assert_eq!(v["logos"], json!([]));
    assert_eq!(v["tenant_logos"][0]["kind"], "firma", "{v}");

    // `/api/logos/{kind}`: the system's own logo, else the entity's, else 404.
    let (s, png) = env
        .raw(Method::GET, "/api/logos/firma", &key, None, None)
        .await;
    assert_eq!((s, png.as_slice()), (200, firma.as_slice()));
    let own = png_of(5, 5, 2);
    let (s, _) = env
        .admin(
            Method::PUT,
            &format!("/api/admin/keys/{key_id}/logos/firma"),
            Some(json!({"png_base64": STANDARD.encode(&own)})),
        )
        .await;
    assert_eq!(s, 200);
    let (_, png) = env
        .raw(Method::GET, "/api/logos/firma", &key, None, None)
        .await;
    assert_eq!(png, own);
    let (s, _) = env
        .raw(Method::GET, "/api/logos/recibido", &key, None, None)
        .await;
    assert_eq!(s, 404);

    // Delete, then a deactivated entity accepts no new logos.
    let (s, _) = env
        .admin(Method::DELETE, &format!("{base}/firma"), None)
        .await;
    assert_eq!(s, 204);
    let (s, _) = env
        .admin(Method::DELETE, &format!("{base}/firma"), None)
        .await;
    assert_eq!(s, 404);
    env.admin(
        Method::PATCH,
        &format!("/api/admin/tenants/{slug}"),
        Some(json!({"is_active": false})),
    )
    .await;
    let (s, v) = env
        .admin(
            Method::PUT,
            &format!("{base}/membrete"),
            Some(json!({"png_base64": STANDARD.encode(&firma)})),
        )
        .await;
    assert_eq!(s, 409, "{v}");
}

/// Stamp box of the first signature of a test-sign response.
fn stamp_rect(v: &Value) -> Vec<f64> {
    assert_eq!(v["ok"], true, "{v}");
    let pdf = STANDARD.decode(v["pdf_base64"].as_str().unwrap()).unwrap();
    td_application::signatures::list(&pdf).unwrap()[0]
        .rect
        .clone()
}

#[tokio::test]
async fn one_logo_for_every_stamp_and_its_label() {
    let env = Env::new().await;
    let t = env.tenant("Entidad A", ISSUER_A).await;
    let slug = t["slug"].as_str().unwrap();
    assert_eq!(t["logo_label"], false);
    let (key_id, key) = env.key("SGD", slug).await;
    let base = format!("/api/admin/tenants/{slug}/logos");

    let body = json!({"png_base64": STANDARD.encode(png_of(30, 12, 1))});
    let (s, _) = env
        .call(Method::PUT, &base, "user-token", None, Some(body.clone()))
        .await;
    assert_eq!(s, 403);
    let bad = json!({"png_base64": STANDARD.encode(b"GIF89a")});
    assert_eq!(env.admin(Method::PUT, &base, Some(bad)).await.0, 400);
    let (s, v) = env.admin(Method::PUT, &base, Some(body)).await;
    assert_eq!(s, 200, "{v}");
    let logos = v["logos"].as_array().unwrap();
    let kinds: Vec<_> = logos.iter().map(|l| l["kind"].as_str().unwrap()).collect();
    assert_eq!(
        kinds,
        ["firma", "visto_bueno", "solo_logo", "recibido", "membrete"]
    );
    assert!(logos.iter().all(|l| l["sha256"] == logos[0]["sha256"]));

    // The option widens the `firma` stamp to the left, and only that one.
    let run = async |style: &str| {
        let path = format!("/api/admin/keys/{key_id}/test-sign");
        let body = json!({"template": "sgd-oficio", "stamp_style": style});
        let (s, v) = env.admin(Method::POST, &path, Some(body)).await;
        assert_eq!(s, 200, "{v}");
        stamp_rect(&v)
    };
    let (firma, vb) = (run("firma").await, run("visto_bueno").await);
    let session = async || {
        let body = json!({"url": format!("{}/a4-1p.pdf", env.www.base), "filename": "a4-1p.pdf"});
        let (s, c) = env
            .call(
                Method::POST,
                "/api/sign-sessions",
                &key,
                Some("a-juan"),
                Some(body),
            )
            .await;
        assert_eq!(s, 201, "{c}");
        let path = format!(
            "/api/sign-sessions/{}/document",
            c["session_id"].as_str().unwrap()
        );
        let ticket = c["ticket"].as_str().unwrap();
        env.call(Method::GET, &path, ticket, None, None).await.1
    };
    assert!(session().await["options"].get("logo_label").is_none());

    let (s, t) = env
        .admin(
            Method::PATCH,
            &format!("/api/admin/tenants/{slug}"),
            Some(json!({"logo_label": true})),
        )
        .await;
    assert_eq!((s, &t["logo_label"]), (200, &json!(true)));
    let wide = run("firma").await;
    assert!((wide[2] - firma[2]).abs() < 0.01 && wide[0] < firma[0] - 25.0);
    assert_eq!(run("visto_bueno").await, vb);
    assert_eq!(session().await["options"]["logo_label"], true);

    assert_eq!(env.admin(Method::DELETE, &base, None).await.0, 204);
    assert_eq!(env.admin(Method::DELETE, &base, None).await.0, 404);
}
