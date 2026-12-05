//! Profile stamp styles and the stored logo a signature picks up.

use super::*;

#[tokio::test]
async fn profile_stamp_style() {
    let c = Client::new().await;
    let (_, id, _) = c.key("SGD").await;
    let create = |body: Value| c.admin(Method::POST, "/api/admin/profiles", Some(body));

    // Legacy: only visto_bueno → style derived.
    let (s, p) = create(json!({"key_id": id, "name": "VB", "visto_bueno": true})).await;
    assert_eq!(s, 201, "{p}");
    assert_eq!(
        (p["stamp_style"].as_str(), p["visto_bueno"].as_bool()),
        (Some("visto_bueno"), Some(true))
    );
    let (_, p0) = create(json!({"key_id": id, "name": "Normal"})).await;
    assert_eq!(
        (p0["stamp_style"].as_str(), p0["visto_bueno"].as_bool()),
        (Some("firma"), Some(false))
    );
    // An explicit style wins and sets visto_bueno.
    let (s, p) = create(
        json!({"key_id": id, "name": "Rec", "stamp_style": "Recibido", "visto_bueno": true}),
    )
    .await;
    assert_eq!(s, 201, "{p}");
    assert_eq!(
        (p["stamp_style"].as_str(), p["visto_bueno"].as_bool()),
        (Some("recibido"), Some(false))
    );
    let pid = p["id"].as_str().unwrap().to_string();
    let (s, v) = create(json!({"key_id": id, "name": "Malo", "stamp_style": "sello"})).await;
    assert_eq!(s, 422, "{v}");
    assert!(detail(&v).contains("stamp_style"), "{v}");

    // GET and list carry it.
    let (_, g) = c
        .admin(Method::GET, &format!("/api/admin/profiles/{pid}"), None)
        .await;
    assert_eq!(g["stamp_style"], "recibido");
    let (_, l) = c
        .admin(
            Method::GET,
            &format!("/api/admin/profiles?key_id={id}"),
            None,
        )
        .await;
    assert!(
        l["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .all(|p| p["stamp_style"].is_string())
    );

    // PATCH: lone visto_bueno switches the style; stamp_style sets both.
    let path = format!("/api/admin/profiles/{pid}");
    let (s, u) = c
        .admin(Method::PATCH, &path, Some(json!({"visto_bueno": true})))
        .await;
    assert_eq!(s, 200, "{u}");
    assert_eq!(
        (u["stamp_style"].as_str(), u["visto_bueno"].as_bool()),
        (Some("visto_bueno"), Some(true))
    );
    let (_, u) = c
        .admin(Method::PATCH, &path, Some(json!({"visto_bueno": false})))
        .await;
    assert_eq!(
        (u["stamp_style"].as_str(), u["visto_bueno"].as_bool()),
        (Some("firma"), Some(false))
    );
    let (_, u) = c
        .admin(
            Method::PATCH,
            &path,
            Some(json!({"stamp_style": "solo_logo"})),
        )
        .await;
    assert_eq!(
        (u["stamp_style"].as_str(), u["visto_bueno"].as_bool()),
        (Some("solo_logo"), Some(false))
    );
    let (s, _) = c
        .admin(Method::PATCH, &path, Some(json!({"stamp_style": "x"})))
        .await;
    assert_eq!(s, 422);
}

#[tokio::test]
async fn stored_logo_is_used_when_signing() {
    let www = common::serve_www().await;
    let c = Client::new().await;
    let (raw, id, _) = c.key("SGD").await;
    let ts_path = format!("/api/admin/keys/{id}/test-sign");
    let test_sign = |body: Value| c.admin(Method::POST, &ts_path, Some(body));
    let pdf_of = |run: &Value| {
        STANDARD
            .decode(run["pdf_base64"].as_str().unwrap())
            .unwrap()
    };

    // No stored logo and no server default: no image in the stamp.
    let (s, run) = test_sign(json!({"template": "a4-1p"})).await;
    assert_eq!(
        (s, run["ok"].as_bool(), run["stamp_style"].as_str()),
        (200, Some(true), Some("firma")),
        "{run}"
    );
    assert!(!has_image(&pdf_of(&run), 37, 23));

    for (kind, w, h) in [
        ("firma", 37, 23),
        ("solo_logo", 53, 29),
        ("recibido", 61, 31),
        ("visto_bueno", 43, 17),
        ("membrete", 71, 13),
    ] {
        let (s, v) = c.put_logo(&id, kind, &png_of(w, h)).await;
        assert_eq!(s, 200, "{v}");
    }

    // Each style picks its own stored logo, signs and validates.
    for (style, w, h) in [
        ("firma", 37, 23),
        ("solo_logo", 53, 29),
        ("recibido", 61, 31),
        ("visto_bueno", 43, 17),
    ] {
        let (s, run) = test_sign(json!({"template": "a4-1p", "stamp_style": style})).await;
        assert_eq!(
            (s, run["ok"].as_bool()),
            (200, Some(true)),
            "{style}: {run}"
        );
        assert_eq!(run["stamp_style"].as_str(), Some(style));
        assert_eq!(
            run["validation"]["valid"], true,
            "{style}: {}",
            run["validation"]
        );
        assert!(
            has_image(&pdf_of(&run), w, h),
            "{style}: logo {w}x{h} del sistema"
        );
    }
    let (s, v) = test_sign(json!({"template": "a4-1p", "stamp_style": "sello"})).await;
    assert_eq!(s, 422, "{v}");

    // With a profile its style applies (the request's stamp_style is ignored) and is echoed.
    let (_, p) = c
        .admin(
            Method::POST,
            "/api/admin/profiles",
            Some(json!({"key_id": id, "name": "Rec", "stamp_style": "recibido"})),
        )
        .await;
    let pid = p["id"].as_str().unwrap();
    let (_, run) =
        test_sign(json!({"template": "a4-1p", "profile_id": pid, "stamp_style": "firma"})).await;
    assert_eq!(
        (run["ok"].as_bool(), run["stamp_style"].as_str()),
        (Some(true), Some("recibido")),
        "{run}"
    );
    assert!(has_image(&pdf_of(&run), 61, 31));

    // A profile logo_url beats the stored logo.
    std::fs::write(www.dir.path().join("perfil.png"), png_of(19, 11)).unwrap();
    let (_, p) = c
        .admin(
            Method::POST,
            "/api/admin/profiles",
            Some(json!({"key_id": id, "name": "Con logo", "logo_url": format!("{}/perfil.png", www.base)})),
        )
        .await;
    let (_, run) = test_sign(json!({"template": "a4-1p", "profile_id": p["id"]})).await;
    assert_eq!(run["ok"].as_bool(), Some(true), "{run}");
    let pdf = pdf_of(&run);
    assert!(
        has_image(&pdf, 19, 11) && !has_image(&pdf, 37, 23),
        "logo_url del perfil"
    );

    // /api/sign: stored logo by default, request logo_url wins.
    std::fs::write(www.dir.path().join("propio.png"), png_of(23, 7)).unwrap();
    let sign = |path: &'static str, extra: Value| {
        let mut body = json!({
            "url": format!("{}/a4-1p.pdf", www.base), "filename": "a4-1p.pdf",
            "pfx_url": format!("{}/fir.pfx", www.base), "pfx_password": "prueba123",
            "nombre_doc": "Oficio 1", "lugar_y_fecha": "Ayacucho, 1 de enero",
        });
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        c.call(Method::POST, path, &raw, None, Some(body))
    };
    let (s, _, pdf) = sign("/api/sign", json!({"stamp_style": "solo_logo"})).await;
    assert_eq!(s, 200, "{}", String::from_utf8_lossy(&pdf));
    assert!(has_image(&pdf, 53, 29));
    let (s, _, pdf) = sign("/api/sign", json!({"visto_bueno": true})).await;
    assert_eq!(s, 200);
    assert!(
        has_image(&pdf, 43, 17),
        "visto_bueno legado → logo visto_bueno"
    );
    let (s, _, pdf) = sign(
        "/api/sign",
        json!({"logo_url": format!("{}/propio.png", www.base)}),
    )
    .await;
    assert_eq!(s, 200);
    assert!(
        has_image(&pdf, 23, 7) && !has_image(&pdf, 37, 23),
        "logo_url de la petición"
    );
    let (s, _, pdf) = sign("/api/sign-membrete", json!({"stamp_style": "recibido"})).await;
    assert_eq!(s, 200, "{}", String::from_utf8_lossy(&pdf));
    assert!(has_image(&pdf, 71, 13), "membrete → logo membrete");

    // DNIe session: style and the stored logo travel inline to the agent.
    let (s, created, _) = c
        .call(
            Method::POST,
            "/api/sign-sessions",
            &raw,
            Some("signer-juan"),
            Some(json!({"url": format!("{}/a4-1p.pdf", www.base), "filename": "a4-1p.pdf", "stamp_style": "recibido"})),
        )
        .await;
    assert_eq!(s, 201, "{created}");
    let path = format!(
        "/api/sign-sessions/{}/document",
        created["session_id"].as_str().unwrap()
    );
    let ticket = created["ticket"].as_str().unwrap();
    let (s, doc, _) = c.call(Method::GET, &path, ticket, None, None).await;
    assert_eq!(s, 200, "{doc}");
    assert_eq!(doc["options"]["stamp_style"], "recibido");
    let (_, rec) = c
        .admin(
            Method::GET,
            &format!("/api/admin/keys/{id}/logos/recibido"),
            None,
        )
        .await;
    assert_eq!(doc["options"]["logo_png_base64"], rec["png_base64"]);
    // With a logo_url there is no inline logo.
    let (_, created, _) = c
        .call(
            Method::POST,
            "/api/sign-sessions",
            &raw,
            Some("signer-juan"),
            Some(json!({"url": format!("{}/a4-1p.pdf", www.base), "filename": "a4-1p.pdf", "logo_url": "https://logo.test/x.png"})),
        )
        .await;
    let path = format!(
        "/api/sign-sessions/{}/document",
        created["session_id"].as_str().unwrap()
    );
    let (_, doc, _) = c
        .call(
            Method::GET,
            &path,
            created["ticket"].as_str().unwrap(),
            None,
            None,
        )
        .await;
    assert_eq!(doc["options"]["stamp_style"], "");
    assert!(doc["options"].get("logo_png_base64").is_none(), "{doc}");
    let (s, v, _) = c
        .call(
            Method::POST,
            "/api/sign-sessions",
            &raw,
            Some("signer-juan"),
            Some(json!({"url": format!("{}/a4-1p.pdf", www.base), "filename": "a4-1p.pdf", "stamp_style": "sello"})),
        )
        .await;
    assert_eq!(s, 422, "{v}");
}
