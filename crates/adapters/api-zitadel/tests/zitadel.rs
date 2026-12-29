//! Zitadel JWT against a local OIDC issuer (discovery + JWKS).

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use api_domain::AdminAuthenticator;
use api_domain::DomainError;
use api_zitadel::{ZitadelConfig, ZitadelVerifier};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use rsa::pkcs8::DecodePrivateKey;
use rsa::traits::PublicKeyParts;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const PROJECT: &str = "td-project";
const KID: &str = "k1";

fn pki(name: &str) -> String {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../test/pki")
        .join(name);
    std::fs::read_to_string(p).unwrap()
}

/// Minimal OIDC issuer; counts how many times the JWKS is requested.
async fn issuer(jwks: Value) -> (String, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let hits = Arc::new(AtomicUsize::new(0));
    let (b, h) = (base.clone(), hits.clone());
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                continue;
            };
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let path = req.split_whitespace().nth(1).unwrap_or("").to_string();
            let body = match path.as_str() {
                "/.well-known/openid-configuration" => {
                    json!({"issuer": b, "jwks_uri": format!("{b}/oauth/v2/keys")}).to_string()
                }
                "/oauth/v2/keys" => {
                    h.fetch_add(1, Ordering::SeqCst);
                    jwks.to_string()
                }
                "/oidc/v1/userinfo" => {
                    h.fetch_add(100, Ordering::SeqCst);
                    json!({"sub": "admin-1", "name": "Ana Ríos", "email": "ana@gra.pe"}).to_string()
                }
                _ => String::new(),
            };
            let status = if body.is_empty() {
                "404 Not Found"
            } else {
                "200 OK"
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });
    (base, hits)
}

fn rsa_jwk(kid: &str) -> Value {
    let key = rsa::RsaPrivateKey::from_pkcs8_pem(&pki("fir.key.pem")).unwrap();
    json!({
        "kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid,
        "n": B64.encode(key.n().to_bytes_be()),
        "e": B64.encode(key.e().to_bytes_be()),
    })
}

fn token(iss: &str, claims: Value, kid: &str) -> String {
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(kid.into());
    let mut c = json!({"iss": iss, "sub": "admin-1", "exp": now() + 300, "aud": ["cliente"]});
    for (k, v) in claims.as_object().unwrap() {
        c[k] = v.clone();
    }
    use rsa::pkcs1::EncodeRsaPrivateKey;
    let der = rsa::RsaPrivateKey::from_pkcs8_pem(&pki("fir.key.pem"))
        .unwrap()
        .to_pkcs1_der()
        .unwrap();
    let key = EncodingKey::from_rsa_der(der.as_bytes());
    encode(&header, &c, &key).unwrap()
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn admin_role() -> Value {
    json!({format!("urn:zitadel:iam:org:project:{PROJECT}:roles"): {"admin": {"org": "gra"}}})
}

fn verifier(iss: &str, client_id: &str, project: &str) -> ZitadelVerifier {
    ZitadelVerifier::new(ZitadelConfig {
        issuer: iss.into(),
        client_id: client_id.into(),
        project_id: project.into(),
        ..Default::default()
    })
    .unwrap()
}

fn detail(r: api_domain::Result<api_domain::Admin>) -> String {
    match r {
        Err(DomainError::Unauthenticated(m)) => format!("401 {m}"),
        Err(DomainError::Forbidden(m)) => format!("403 {m}"),
        Err(e) => format!("500 {e}"),
        Ok(a) => format!("ok {}", a.subject),
    }
}

#[tokio::test]
async fn zitadel_tokens() {
    let (iss, hits) = issuer(json!({"keys": [rsa_jwk(KID)]})).await;
    let v = verifier(&iss, "", PROJECT);

    let ok = token(&iss, admin_role(), KID);
    assert_eq!(detail(v.authenticate(&ok).await), "ok admin-1");
    assert_eq!(detail(v.authenticate(&ok).await), "ok admin-1");
    assert_eq!(hits.load(Ordering::SeqCst), 1, "JWKS en caché");

    let viewer = json!({format!("urn:zitadel:iam:org:project:{PROJECT}:roles"): {"viewer": {}}});
    assert_eq!(
        detail(v.authenticate(&token(&iss, viewer, KID)).await),
        "403 Se requiere rol admin"
    );
    let other_project = json!({"urn:zitadel:iam:org:project:otro:roles": {"admin": {}}});
    assert_eq!(
        detail(v.authenticate(&token(&iss, other_project, KID)).await),
        "403 Se requiere rol admin"
    );

    let mut expired = admin_role();
    expired["exp"] = json!(now() - 10);
    assert_eq!(
        detail(v.authenticate(&token(&iss, expired, KID)).await),
        "401 Token expirado"
    );

    let mut wrong_iss = admin_role();
    wrong_iss["iss"] = json!("https://otro.issuer");
    assert_eq!(
        detail(v.authenticate(&token(&iss, wrong_iss, KID)).await),
        "401 Token inválido: Invalid issuer"
    );

    // Tampered signature: one payload character changed.
    let mut parts: Vec<String> = ok.split('.').map(String::from).collect();
    let mut payload: Value = serde_json::from_slice(&B64.decode(&parts[1]).unwrap()).unwrap();
    payload["sub"] = json!("intruso");
    parts[1] = B64.encode(payload.to_string());
    assert_eq!(
        detail(v.authenticate(&parts.join(".")).await),
        "401 Token inválido: Signature verification failed"
    );

    assert_eq!(
        detail(v.authenticate("abc").await),
        "401 Token inválido: Not enough segments"
    );

    // HS256 with the public key as secret (algorithm confusion).
    let mut h = Header::new(Algorithm::HS256);
    h.kid = Some(KID.into());
    let mut c = admin_role();
    c["iss"] = json!(iss);
    c["exp"] = json!(now() + 60);
    let hs = encode(
        &h,
        &c,
        &EncodingKey::from_secret(pki("fir.pem").as_bytes()).unwrap(),
    )
    .unwrap();
    assert_eq!(
        detail(v.authenticate(&hs).await),
        "401 Token inválido: The specified alg value is not allowed"
    );

    // Unknown kid: at most one reload per minute, and a generic error.
    assert_eq!(
        detail(v.authenticate(&token(&iss, admin_role(), "otro")).await),
        "401 No autorizado"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Audience: checked only when the client id is configured.
    let aud = verifier(&iss, "cliente", PROJECT);
    assert_eq!(detail(aud.authenticate(&ok).await), "ok admin-1");
    let aud = verifier(&iss, "otro-cliente", PROJECT);
    assert_eq!(
        detail(aud.authenticate(&ok).await),
        "401 Token inválido: Audience doesn't match"
    );

    // Without project or issuer, administration stays closed.
    assert!(
        detail(verifier(&iss, "", "").authenticate(&ok).await)
            .starts_with("500 ZITADEL_PROJECT_ID")
    );
    assert_eq!(
        detail(verifier("", "", PROJECT).authenticate(&ok).await),
        "500 ZITADEL_ISSUER no configurado"
    );

    // Issuer down: generic error (details go to the log).
    assert_eq!(
        detail(
            verifier("http://127.0.0.1:9", "", PROJECT)
                .authenticate(&ok)
                .await
        ),
        "401 No autorizado"
    );
}

/// Entities: a signer token is validated only against its entity's issuer and audiences, each with its own JWKS cache.
#[tokio::test]
async fn signer_tokens_per_entity_issuer() {
    use api_domain::{SignerAuthenticator, SignerIssuer};
    let (iss_a, hits_a) = issuer(json!({"keys": [rsa_jwk(KID)]})).await;
    let (iss_b, hits_b) = issuer(json!({"keys": [rsa_jwk(KID)]})).await;
    // Global issuer = A (legacy keys); entity B has its own Zitadel.
    let v = verifier(&iss_a, "", PROJECT);
    let signer = |t: String, i: Option<SignerIssuer>| {
        let v = &v;
        async move { SignerAuthenticator::authenticate(v, &t, i.as_ref()).await }
    };
    let entity_b = SignerIssuer {
        issuer: iss_b.clone(),
        audiences: vec!["sgd-b".into()],
        dni_claim: "documento".into(),
    };
    let user = |iss: &str, aud: &str| {
        token(
            iss,
            json!({"sub": "u-1", "aud": [aud], "documento": "12345678", "name": "Juan"}),
            KID,
        )
    };

    let ok = signer(user(&iss_b, "sgd-b"), Some(entity_b.clone()))
        .await
        .unwrap();
    assert_eq!((ok.subject.as_str(), ok.dni.as_str()), ("u-1", "12345678"));

    // Entity A's token (same key, same sub) is not valid for entity B, nor the wrong audience.
    let wrong_iss = signer(user(&iss_a, "sgd-b"), Some(entity_b.clone())).await;
    assert!(
        matches!(&wrong_iss, Err(DomainError::Unauthenticated(m)) if m.contains("Invalid issuer")),
        "{wrong_iss:?}"
    );
    let wrong_aud = signer(user(&iss_b, "otra-app"), Some(entity_b.clone())).await;
    assert!(
        matches!(wrong_aud, Err(DomainError::Unauthenticated(_))),
        "{wrong_aud:?}"
    );

    // Without an entity the global issuer applies: B's token fails there.
    let global = signer(user(&iss_b, PROJECT), None).await;
    assert!(
        matches!(global, Err(DomainError::Unauthenticated(_))),
        "{global:?}"
    );
    assert!(signer(user(&iss_a, PROJECT), None).await.is_ok());

    // Each issuer's JWKS was fetched from that issuer, once.
    assert_eq!(
        (hits_a.load(Ordering::SeqCst), hits_b.load(Ordering::SeqCst)),
        (1, 1)
    );

    // An entity without audiences is a configuration error, never "any app".
    let open = SignerIssuer {
        audiences: vec![],
        ..entity_b
    };
    let r = signer(user(&iss_b, "sgd-b"), Some(open.clone())).await;
    assert!(matches!(r, Err(DomainError::Internal(_))), "{r:?}");
}

#[tokio::test]
async fn the_audit_gets_the_administrators_name_once() {
    let (iss, hits) = issuer(json!({"keys": [rsa_jwk(KID)]})).await;
    let v = verifier(&iss, "", PROJECT);
    let t = token(&iss, admin_role(), KID);
    for _ in 0..2 {
        let admin = v.authenticate(&t).await.unwrap();
        assert!(admin.name.is_empty());
        let admin = v.describe(&t, admin).await;
        assert_eq!(
            (admin.name.as_str(), admin.email.as_str()),
            ("Ana Ríos", "ana@gra.pe")
        );
    }
    assert_eq!(hits.load(Ordering::SeqCst), 101, "un JWKS y un userinfo");
    // Someone else's data is never taken.
    let other = api_domain::Admin {
        subject: "admin-2".into(),
        name: String::new(),
        email: String::new(),
    };
    assert!(v.describe(&t, other).await.name.is_empty());
}
