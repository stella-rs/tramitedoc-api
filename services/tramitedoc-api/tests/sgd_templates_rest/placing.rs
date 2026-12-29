//! The unsigned PDF the SGD places a type's stamps over.

use super::*;

fn png_of(w: u32, h: u32) -> String {
    let mut out = Vec::new();
    let mut enc = png::Encoder::new(&mut out, w, h);
    enc.set_color(png::ColorType::Rgba);
    let mut wr = enc.write_header().unwrap();
    wr.write_image_data(&vec![200; (w * h * 4) as usize])
        .unwrap();
    wr.finish().unwrap();
    STANDARD.encode(out)
}

/// The console's PDF, with the entity's logos and label.
pub async fn type_pdf(f: &Flow) {
    let Flow { env, key, .. } = f;
    let tenant = format!("/api/admin/tenants/{}", f.tslug);
    let pdf_path = "/api/sgd/templates/OFI/pdf";
    let console = format!("{tenant}/templates/OFI/pdf");
    let (_, v) = env.admin(Method::GET, &console, None).await;
    let (s, own) = env.call(Method::GET, pdf_path, key, None).await;
    assert_eq!(s, 200, "{own}");
    assert_eq!(
        (&own["pdf_base64"], &own["filename"], &own["pages"]),
        (&v["pdf_base64"], &v["filename"], &v["pages"])
    );
    assert_eq!(
        (&own["logos"], &own["logo_label"]),
        (&json!({}), &json!(false))
    );
    let png = png_of(20, 30);
    let logos = "/api/sgd/logos";
    // The SGD sets the logo and the label itself; the console sees the same.
    for bad in [json!({}), json!({"png_base64": "bm8="})] {
        assert_eq!(env.call(Method::PUT, logos, key, Some(bad)).await.0, 422);
    }
    let body = json!({"png_base64": png, "logo_label": true});
    let (s, v) = env.call(Method::PUT, logos, key, Some(body)).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(env.call(Method::GET, logos, key, None).await.1, v);
    let (_, t) = env.admin(Method::GET, &tenant, None).await;
    assert_eq!(t["logo_label"], true, "{t}");
    let (_, own) = env.call(Method::GET, pdf_path, key, None).await;
    assert_eq!(own["logo_label"], true);
    for style in ["firma", "visto_bueno", "solo_logo", "recibido"] {
        assert!(
            own["logos"][style]["width"].as_u64().unwrap() > 0,
            "{style}"
        );
    }
    let off = json!({"logo_label": false});
    let (_, v) = env.call(Method::PUT, logos, key, Some(off)).await;
    assert_eq!(v["logo_label"], false);
    assert!(v["logos"]["firma"].is_object());
    assert_eq!(env.call(Method::DELETE, logos, key, None).await.0, 204);
    assert_eq!(env.call(Method::DELETE, logos, key, None).await.0, 404);

    // And the type's PDF.
    assert_eq!(own["uploaded"], false);
    let body = json!({"pdf_base64": own["pdf_base64"], "filename": "Con guías.pdf"});
    let (s, v) = env.call(Method::PUT, pdf_path, key, Some(body)).await;
    assert_eq!(s, 200, "{v}");
    let (_, own) = env.call(Method::GET, pdf_path, key, None).await;
    assert_eq!(
        (&own["uploaded"], &own["filename"]),
        (&json!(true), &json!("Con guías.pdf"))
    );
    let (_, v) = env.admin(Method::GET, &console, None).await;
    assert_eq!(v["filename"], "Con guías.pdf");
    let (s, _) = env
        .call(
            Method::PUT,
            pdf_path,
            key,
            Some(json!({"pdf_base64": "bm8="})),
        )
        .await;
    assert_eq!(s, 422);
    assert_eq!(env.call(Method::DELETE, pdf_path, key, None).await.0, 204);
    let (_, own) = env.call(Method::GET, pdf_path, key, None).await;
    assert_eq!(own["uploaded"], false);
    let (s, _) = env
        .call(Method::GET, "/api/sgd/templates/INF/pdf", key, None)
        .await;
    assert_eq!(s, 404);
}
