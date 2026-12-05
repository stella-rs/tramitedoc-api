//! Admin logo CRUD with its validation, and a system reading its own logo with its key.

use super::*;

#[tokio::test]
async fn logo_crud_and_validation() {
    let c = Client::new().await;
    let (_, id, slug) = c.key("SGD").await;
    let base = format!("/api/admin/keys/{id}/logos");

    // Admin guard.
    let (s, _, _) = c.call(Method::GET, &base, "", None, None).await;
    assert_eq!(s, 401);
    let (s, _, _) = c.call(Method::GET, &base, "user-token", None, None).await;
    assert_eq!(s, 403);

    let (s, v) = c.admin(Method::GET, &base, None).await;
    assert_eq!((s, v), (200, json!({"logos": [], "tenant_logos": []})));

    // Upload: metadata back, fields in contract order.
    let firma = png_of(30, 12);
    let (s, l) = c.put_logo(&id, "firma", &firma).await;
    assert_eq!(s, 200, "{l}");
    let fields: Vec<&str> = l.as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(
        fields,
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
        (
            l["kind"].as_str(),
            l["content_type"].as_str(),
            l["width"].as_u64(),
            l["height"].as_u64()
        ),
        (Some("firma"), Some("image/png"), Some(30), Some(12))
    );
    assert_eq!(l["size_bytes"].as_u64(), Some(firma.len() as u64));
    assert_eq!(l["sha256"].as_str().unwrap().len(), 64);
    assert!(l["updated_at"].as_str().unwrap().ends_with("+00:00"));

    // The slug works too; list in kind order.
    let (s, _) = c.put_logo(&slug, "membrete", &png_of(8, 8)).await;
    assert_eq!(s, 200);
    let (s, _) = c.put_logo(&id, "recibido", &png_of(5, 5)).await;
    assert_eq!(s, 200);
    let (s, v) = c
        .admin(Method::GET, &format!("/api/admin/keys/{slug}/logos"), None)
        .await;
    assert_eq!(s, 200, "{v}");
    let kinds: Vec<&str> = v["logos"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l["kind"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, ["firma", "recibido", "membrete"]);
    assert!(
        v["logos"][0].get("png_base64").is_none(),
        "el listado no trae bytes"
    );

    // Get with bytes; replace changes hash and size.
    let (s, g) = c.admin(Method::GET, &format!("{base}/firma"), None).await;
    assert_eq!(s, 200, "{g}");
    assert_eq!(
        STANDARD.decode(g["png_base64"].as_str().unwrap()).unwrap(),
        firma
    );
    assert_eq!(g["sha256"], l["sha256"]);
    let replaced = png_of(40, 20);
    let (s, r) = c.put_logo(&id, "firma", &replaced).await;
    assert_eq!((s, r["width"].as_u64()), (200, Some(40)));
    assert_ne!(r["sha256"], l["sha256"]);
    let (_, g) = c.admin(Method::GET, &format!("{base}/firma"), None).await;
    assert_eq!(
        STANDARD.decode(g["png_base64"].as_str().unwrap()).unwrap(),
        replaced
    );
    // A data URL (browser FileReader) is accepted.
    let data_url = format!("data:image/png;base64,{}", STANDARD.encode(png_of(6, 6)));
    let (s, v) = c
        .admin(
            Method::PUT,
            &format!("{base}/solo_logo"),
            Some(json!({"png_base64": data_url})),
        )
        .await;
    assert_eq!(s, 200, "{v}");

    // Validation: 400 with a Spanish detail.
    let (s, v) = c.put_logo(&id, "firma", b"GIF89a no es png").await;
    assert_eq!(s, 400);
    assert!(detail(&v).contains("PNG"), "{v}");
    let mut big = png_of(4, 4);
    big.resize(512 * 1024 + 1, 0);
    let (s, v) = c.put_logo(&id, "firma", &big).await;
    assert_eq!(s, 400);
    assert!(detail(&v).contains("512 KB"), "{v}");
    let (s, v) = c.put_logo(&id, "firma", &png_of(2001, 1)).await;
    assert_eq!(s, 400);
    assert!(detail(&v).contains("2000"), "{v}");
    let mut truncated = png_of(10, 10);
    truncated.truncate(60);
    let (s, v) = c.put_logo(&id, "firma", &truncated).await;
    assert_eq!(s, 400, "{v}");
    let (s, v) = c.put_logo(&id, "sello", &png_of(4, 4)).await;
    assert_eq!(s, 400);
    assert!(detail(&v).contains("Tipo de logo"), "{v}");
    let (s, v) = c
        .admin(
            Method::PUT,
            &format!("{base}/firma"),
            Some(json!({"png_base64": "%%%"})),
        )
        .await;
    assert_eq!(s, 400);
    assert!(detail(&v).contains("base64"), "{v}");
    let (s, _) = c
        .admin(Method::PUT, &format!("{base}/firma"), Some(json!({})))
        .await;
    assert_eq!(s, 422, "png_base64 es requerido");
    let (s, _) = c.admin(Method::GET, &format!("{base}/sello"), None).await;
    assert_eq!(s, 400);
    let (_, g) = c.admin(Method::GET, &format!("{base}/firma"), None).await;
    assert_eq!(
        g["width"].as_u64(),
        Some(40),
        "los rechazos no cambian nada"
    );

    // Unknown key: 404 everywhere.
    let unknown = "/api/admin/keys/00000000-0000-4000-8000-000000000000/logos";
    assert_eq!(c.admin(Method::GET, unknown, None).await.0, 404);
    assert_eq!(
        c.admin(Method::GET, &format!("{unknown}/firma"), None)
            .await
            .0,
        404
    );
    assert_eq!(
        c.put_logo(
            "00000000-0000-4000-8000-000000000000",
            "firma",
            &png_of(4, 4)
        )
        .await
        .0,
        404
    );
    assert_eq!(
        c.admin(Method::DELETE, &format!("{unknown}/firma"), None)
            .await
            .0,
        404
    );
    assert_eq!(
        c.admin(
            Method::GET,
            "/api/admin/keys/zzzzzzzzzzzzzzzzzz/logos",
            None
        )
        .await
        .0,
        404
    );

    // Delete: 204, then 404.
    let (s, _) = c
        .admin(Method::DELETE, &format!("{base}/recibido"), None)
        .await;
    assert_eq!(s, 204);
    let (s, _) = c
        .admin(Method::DELETE, &format!("{base}/recibido"), None)
        .await;
    assert_eq!(s, 404);
    let (s, _) = c
        .admin(Method::GET, &format!("{base}/recibido"), None)
        .await;
    assert_eq!(s, 404);

    // Revoked key: logos stay readable, but no new uploads (409).
    let (s, _) = c
        .admin(Method::DELETE, &format!("/api/admin/keys/{id}"), None)
        .await;
    assert_eq!(s, 204);
    let (s, v) = c.admin(Method::GET, &base, None).await;
    assert_eq!((s, v["logos"].as_array().unwrap().len()), (200, 3));
    let (s, v) = c.put_logo(&id, "firma", &png_of(4, 4)).await;
    assert_eq!(s, 409, "{v}");
}

#[tokio::test]
async fn system_reads_its_own_logo() {
    let c = Client::new().await;
    let (raw, id, _) = c.key("SGD").await;
    let (other_raw, _, _) = c.key("Otro").await;
    let firma = png_of(12, 6);
    let (s, l) = c.put_logo(&id, "firma", &firma).await;
    assert_eq!(s, 200, "{l}");

    // API key required.
    let (s, _, _) = c
        .call(Method::GET, "/api/logos/firma", "", None, None)
        .await;
    assert_eq!(s, 401);

    // Raw PNG of the caller's logo, with its hash as ETag.
    let resp = c
        .http
        .get(format!("{}/api/logos/firma", c.base))
        .bearer_auth(&raw)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(resp.headers()["content-type"], "image/png");
    assert_eq!(
        resp.headers()["etag"].to_str().unwrap(),
        format!("\"{}\"", l["sha256"].as_str().unwrap())
    );
    assert_eq!(resp.bytes().await.unwrap().to_vec(), firma);

    // Kind not uploaded, another system, unknown kind.
    let (s, v, _) = c
        .call(Method::GET, "/api/logos/visto_bueno", &raw, None, None)
        .await;
    assert_eq!((s, detail(&v)), (404, "Logo no encontrado".into()));
    let (s, _, _) = c
        .call(Method::GET, "/api/logos/firma", &other_raw, None, None)
        .await;
    assert_eq!(s, 404, "cada sistema ve solo sus logos");
    let (s, _, _) = c
        .call(Method::GET, "/api/logos/sello", &raw, None, None)
        .await;
    assert_eq!(s, 400);
}
