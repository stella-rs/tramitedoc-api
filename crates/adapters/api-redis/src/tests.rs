//! Stored session JSON: round trip and sessions written by earlier versions.

use super::*;

#[test]
fn sessions_round_trip_and_old_ones_still_load() {
    let session = SignSession {
        id: "s".into(),
        api_key_id: "k".into(),
        ticket_hash: "t".into(),
        signer: SignerIdentity::default(),
        filename: "a.pdf".into(),
        options: SessionOptions {
            stamp_style: "recibido".into(),
            logo_png: Some(vec![0x89, b'P', b'N', b'G']),
            ..Default::default()
        },
        original_hash: "h".into(),
        expected_signatures: 1,
        status: SessionStatus::Pending,
        error: None,
        created_at: 1,
        expires_at: 2,
    };
    let json = to_json(&session).unwrap();
    assert_eq!(from_json(&json).unwrap(), session);
    // A session stored by the previous version (no stamp_style / logo).
    let mut v: serde_json::Value = serde_json::from_str(&json).unwrap();
    let o = v["options"].as_object_mut().unwrap();
    o.remove("stamp_style");
    o.remove("logo_png_base64");
    let old = from_json(&v.to_string()).unwrap();
    assert_eq!(
        (old.options.stamp_style.as_str(), old.options.logo_png),
        ("", None)
    );
}

#[test]
fn letterhead_and_placements_round_trip() {
    let mut session = SignSession {
        id: "s".into(),
        api_key_id: "k".into(),
        ticket_hash: "t".into(),
        signer: SignerIdentity::default(),
        filename: "a.pdf".into(),
        options: SessionOptions {
            placements: vec![
                SessionPlacement {
                    page_mode: "list".into(),
                    pages: vec![1],
                    stamp_x: 0.1,
                    stamp_y: 0.2,
                },
                SessionPlacement {
                    page_mode: "last".into(),
                    pages: vec![],
                    stamp_x: 0.6,
                    stamp_y: 0.1,
                },
            ],
            ..Default::default()
        },
        original_hash: "h".into(),
        expected_signatures: 2,
        status: SessionStatus::Pending,
        error: None,
        created_at: 1,
        expires_at: 2,
    };
    assert_eq!(from_json(&to_json(&session).unwrap()).unwrap(), session);
    session.options = SessionOptions {
        membrete: true,
        lugar_y_fecha: "Ayacucho, 21 de diciembre del 2026".into(),
        nombre_doc: "OFICIO N° 1".into(),
        ..Default::default()
    };
    let json = to_json(&session).unwrap();
    assert_eq!(from_json(&json).unwrap(), session);
    // Plain sessions keep the old JSON shape (none of the new keys).
    session.options = SessionOptions::default();
    let plain = to_json(&session).unwrap();
    for k in ["membrete", "lugar_y_fecha", "nombre_doc", "placements"] {
        assert!(!plain.contains(k), "{k} en {plain}");
    }
}
