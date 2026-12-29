//! Names of the administrators, for the audit.

use std::time::{Duration, Instant};

use api_domain::Admin;
use serde_json::Value;
use tracing::warn;

use crate::{ZitadelVerifier, signer_from};

/// How long an administrator's name is remembered, and the most the audit waits for it.
const PERSON_TTL: Duration = Duration::from_secs(600);
const USERINFO_TIMEOUT: Duration = Duration::from_secs(3);

impl ZitadelVerifier {
    /// Zitadel access tokens don't carry the name: userinfo does (remembered, a failure too, for [`PERSON_TTL`]).
    pub(crate) async fn userinfo(&self, token: &str, mut admin: Admin) -> Admin {
        if !admin.name.is_empty() {
            return admin;
        }
        if let Some((known, at)) = self.people.lock().await.get(&admin.subject)
            && at.elapsed() < PERSON_TTL
        {
            return known.clone();
        }
        let url = format!("{}/oidc/v1/userinfo", self.cfg.issuer.trim_end_matches('/'));
        let request = self
            .client
            .get(&url)
            .bearer_auth(token)
            .timeout(USERINFO_TIMEOUT)
            .send();
        let claims: Value = match request.await.and_then(reqwest::Response::error_for_status) {
            Ok(r) => r
                .bytes()
                .await
                .ok()
                .and_then(|b| serde_json::from_slice(&b).ok())
                .unwrap_or_default(),
            Err(e) => {
                warn!("Sin el nombre del administrador para la auditoría: {e}");
                Value::Null
            }
        };
        // Only this same person's data.
        if claims["sub"].as_str() == Some(admin.subject.as_str()) {
            let who = signer_from(&claims, "");
            admin.name = who.name;
            admin.email = who.email;
        }
        let mut people = self.people.lock().await;
        people.insert(admin.subject.clone(), (admin.clone(), Instant::now()));
        admin
    }
}
