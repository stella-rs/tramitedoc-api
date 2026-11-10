//! Real Redis (skipped without TD_TEST_REDIS_URL): round trip, one-time claim and expiry.

use api_domain::{SessionOptions, SessionStatus, SignSession, SignSessionStore, SignerIdentity};
use api_redis::Redis;

fn session(id: &str) -> SignSession {
    SignSession {
        id: id.into(),
        api_key_id: "k".into(),
        ticket_hash: "h".into(),
        signer: SignerIdentity {
            subject: "u".into(),
            dni: "12345678".into(),
            ..Default::default()
        },
        filename: "a.pdf".into(),
        options: SessionOptions {
            page_mode: "all".into(),
            pages: vec![1, 2],
            ..Default::default()
        },
        original_hash: "o".into(),
        expected_signatures: 2,
        status: SessionStatus::Pending,
        error: None,
        created_at: 1,
        expires_at: 2,
    }
}

#[tokio::test]
async fn sessions_round_trip() {
    let Ok(url) = std::env::var("TD_TEST_REDIS_URL") else {
        eprintln!("TD_TEST_REDIS_URL no definido: se omite");
        return;
    };
    let r = Redis::connect(&url).await.unwrap();
    let id = format!("test-{}", std::process::id());
    let mut s = session(&id);
    r.create(&s, b"%PDF-original", 60).await.unwrap();
    assert_eq!(r.get(&id).await.unwrap(), Some(s.clone()));
    assert_eq!(r.original(&id).await.unwrap().unwrap(), b"%PDF-original");

    assert!(r.claim_completion(&id, 60).await.unwrap());
    assert!(!r.claim_completion(&id, 60).await.unwrap());

    s.status = SessionStatus::Signed;
    r.finish(&s, Some(b"%PDF-signed"), 1).await.unwrap();
    assert_eq!(
        r.get(&id).await.unwrap().unwrap().status,
        SessionStatus::Signed
    );
    assert_eq!(r.signed(&id).await.unwrap().unwrap(), b"%PDF-signed");
    assert_eq!(r.original(&id).await.unwrap(), None);

    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    assert_eq!(r.get(&id).await.unwrap(), None);
}
