//! Records in the audit every write that isn't a signature, whatever its handler: who, on what and how it ended.

use std::sync::{Arc, Mutex};

use api_domain::{
    Admin, ApiKey, AuditActor, AuditEvent, AuditTarget, NewAuditEvent, SignerIdentity,
};
use axum::body::Body;
use axum::extract::{MatchedPath, RawPathParams, Request, State};
use axum::http::{Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::Response;
use serde::Deserialize;
use serde_json::Value;

use crate::audit_rules::{Rule, rule_for};
use crate::context::Caller;
use crate::{Api, St};

const MAX_TEXT: usize = 500;

/// What the handler finds out about the request while it runs.
#[derive(Default)]
struct Trail {
    event: NewAuditEvent,
    tenant_ref: Option<String>,
    /// The use case already recorded it (a signature).
    recorded: bool,
}

tokio::task_local! {
    static TRAIL: Arc<Mutex<Trail>>;
}

/// Does nothing outside an audited request.
fn note(f: impl FnOnce(&mut Trail)) {
    let _ = TRAIL.try_with(|t| f(&mut t.lock().unwrap()));
}

fn cut(s: &str) -> String {
    s.chars().take(MAX_TEXT).collect()
}

/// The verified administrator; also looks up what the action is about, before it is changed or deleted.
pub(crate) async fn admin(api: &Api, token: &str, admin: Admin) {
    if TRAIL.try_with(|_| ()).is_err() {
        return;
    }
    let admin = api.server.admins.describe(token, admin).await;
    note(|t| {
        t.event.event.actor = Some(AuditActor::Admin);
        t.event.who = Some(SignerIdentity {
            subject: admin.subject,
            name: admin.name,
            email: admin.email,
            ..Default::default()
        });
    });
    look_up(api).await;
}

/// The system, by its verified API key.
pub(crate) async fn system(api: &Api, key: &ApiKey) {
    if TRAIL.try_with(|_| ()).is_err() {
        return;
    }
    note(|t| {
        t.event.event.actor = Some(AuditActor::System);
        t.event.api_key_id = Some(key.id.clone());
        t.event.tenant_id = key.tenant_id.clone();
    });
    look_up(api).await;
}

/// The system's user.
pub(crate) fn signer(signer: Option<&SignerIdentity>) {
    if let Some(s) = signer {
        note(|t| {
            t.event.event.actor = Some(AuditActor::Signer);
            t.event.who = Some(s.clone());
        });
    }
}

/// The use case records this request itself, whatever its result.
pub(crate) fn recorded() {
    note(|t| t.recorded = true);
}

/// Field names of the body (never their values) and the few values that say what it is about.
pub(crate) fn body(obj: &serde_json::Map<String, Value>) {
    note(|t| {
        let text = |k: &str| {
            obj.get(k)
                .and_then(Value::as_str)
                .filter(|v| !v.trim().is_empty())
                .map(cut)
        };
        let names: Vec<&str> = obj.keys().map(String::as_str).collect();
        t.event.event.fields = Some(cut(&names.join(", ")));
        if let Some(target) = &mut t.event.event.target {
            target.name = target.name.take().or_else(|| text("name"));
        }
        if t.event.event.detail.is_none() {
            t.event.event.detail = ["doc_type_code", "template", "filename", "domain", "dni"]
                .into_iter()
                .find_map(text);
        }
        if t.tenant_ref.is_none() {
            t.tenant_ref = text("tenant").or_else(|| text("tenant_id"));
        }
    });
}

async fn look_up(api: &Api) {
    let Ok((target, tenant_ref)) = TRAIL.try_with(|t| {
        let t = t.lock().unwrap();
        (t.event.event.target.clone(), t.tenant_ref.clone())
    }) else {
        return;
    };
    let s = &api.server;
    let mut tenant_id = match &tenant_ref {
        Some(r) => s.get_tenant(r).await.ok().map(|t| t.id),
        None => None,
    };
    let mut found: Option<(String, String)> = None;
    if let Some(id) = target.as_ref().and_then(|t| t.id.as_deref()) {
        match target.as_ref().map_or("", |t| t.kind.as_str()) {
            "tenant" => {
                if let Ok(t) = s.get_tenant(id).await {
                    tenant_id = Some(t.id.clone());
                    found = Some((t.id, t.name));
                }
            }
            "key" => {
                if let Ok((k, _)) = s.get_key_by_ref(id).await {
                    tenant_id = k.tenant_id;
                    found = Some((k.id, k.name));
                }
            }
            "certificate" => {
                if let Ok(c) = s.get_certificate(id).await {
                    tenant_id = c.tenant_id;
                    found = Some((c.id, c.name));
                }
            }
            "profile" => {
                if let Ok(p) = s.get_profile(id).await {
                    found = Some((p.id, p.name));
                }
            }
            "sample" => {
                if let Some(r) = &tenant_ref
                    && let Ok((p, _)) = s.get_sample(r, id).await
                {
                    found = Some((p.id, p.name));
                }
            }
            _ => {}
        }
    }
    note(|t| {
        t.event.tenant_id = t.event.tenant_id.take().or(tenant_id);
        if let (Some(target), Some((id, name))) = (&mut t.event.event.target, found) {
            target.id = Some(id);
            target.name = Some(name);
        }
    });
}

/// The fields of a JSON response the audit uses; anything else (a new key's secret, a PDF) is skipped unread.
#[derive(Default, Deserialize)]
struct Outcome {
    id: Option<Value>,
    name: Option<Value>,
    tenant_id: Option<Value>,
    /// Test signatures answer 200 with `ok: false`.
    ok: Option<bool>,
    error: Option<Value>,
    detail: Option<Value>,
    changed: Option<u64>,
}

fn text(v: Option<Value>) -> Option<String> {
    v.as_ref().and_then(Value::as_str).map(cut)
}

/// Validation errors keep only where they are: their text may quote what was sent.
fn problem(detail: Option<Value>) -> Option<String> {
    match detail? {
        Value::String(s) => Some(cut(&s)),
        Value::Array(errors) => {
            let at: Vec<String> = errors
                .iter()
                .filter_map(|e| e["loc"].as_array())
                .filter_map(|loc| loc.last())
                .map(|l| l.as_str().map_or_else(|| l.to_string(), String::from))
                .collect();
            Some(cut(&format!("Datos no válidos: {}", at.join(", "))))
        }
        _ => None,
    }
}

pub(crate) async fn layer(
    State(api): St,
    path: MatchedPath,
    params: RawPathParams,
    caller: Caller,
    request: Request,
    next: Next,
) -> Response {
    let method = request.method().clone();
    let Some(rule) = rule_for(&method, path.as_str()) else {
        return next.run(request).await;
    };
    let trail = Arc::new(Mutex::new(start(
        &rule,
        &method,
        path.as_str(),
        &params,
        caller,
    )));
    let response = TRAIL.scope(trail.clone(), next.run(request)).await;
    let mut trail = std::mem::take(&mut *trail.lock().unwrap());
    if trail.recorded {
        return response;
    }
    let status = response.status();
    let (response, outcome) = read(response).await;
    // Without a verified credential there is nobody to write down (and anyone could fill the table).
    if trail.event.event.actor.is_none() && status != StatusCode::FORBIDDEN {
        return response;
    }
    let ok = !status.is_client_error() && !status.is_server_error();
    // The SGD sends its users every few minutes: only the changes matter.
    if rule.action == "users.sync" {
        if !ok || outcome.changed == Some(0) {
            return response;
        }
        trail.event.event.detail = outcome.changed.map(|n| n.to_string());
    }
    if trail.event.tenant_id.is_none()
        && let Some(r) = &trail.tenant_ref
    {
        trail.event.tenant_id = api.server.get_tenant(r).await.ok().map(|t| t.id);
    }
    finish(&mut trail.event, &rule, &method, status, ok, outcome);
    api.server.audit_event(trail.event).await;
    response
}

fn start(
    rule: &Rule,
    method: &Method,
    path: &str,
    params: &RawPathParams,
    caller: Caller,
) -> Trail {
    let param = |name: &str| {
        params
            .iter()
            .find(|(k, _)| !name.is_empty() && *k == name)
            .map(|(_, v)| cut(v))
    };
    let detail = if rule.action == "other" {
        Some(format!("{method} {path}"))
    } else {
        param(rule.detail)
    };
    Trail {
        event: NewAuditEvent {
            action: rule.action.into(),
            event: AuditEvent {
                target: (!rule.target.is_empty()).then(|| AuditTarget {
                    kind: rule.target.into(),
                    id: param(rule.id),
                    name: None,
                }),
                detail,
                ..Default::default()
            },
            client_ip: caller.client_ip,
            ..Default::default()
        },
        tenant_ref: param("tenant_ref"),
        recorded: false,
    }
}

/// The response untouched, plus what its JSON says (it is already in memory).
async fn read(response: Response) -> (Response, Outcome) {
    let json = response
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|v| v.as_bytes().starts_with(b"application/json"));
    if !json {
        return (response, Outcome::default());
    }
    let (parts, body) = response.into_parts();
    match axum::body::to_bytes(body, usize::MAX).await {
        Ok(bytes) => {
            let outcome = serde_json::from_slice(&bytes).unwrap_or_default();
            (Response::from_parts(parts, Body::from(bytes)), outcome)
        }
        Err(e) => {
            tracing::warn!("Respuesta ilegible para la auditoría: {e}");
            let mut response = Response::new(Body::empty());
            *response.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
            (response, Outcome::default())
        }
    }
}

fn finish(
    e: &mut NewAuditEvent,
    rule: &Rule,
    method: &Method,
    status: StatusCode,
    ok: bool,
    outcome: Outcome,
) {
    e.success = ok && outcome.ok != Some(false);
    if !e.success {
        e.error = text(outcome.error)
            .or_else(|| problem(outcome.detail))
            .or_else(|| Some(format!("HTTP {}", status.as_u16())));
    } else if let Some(target) = &mut e.event.target {
        // A created thing gets its id now; the ones in the path keep the name they had, unless renamed.
        let created = target.id.is_none();
        if created {
            target.id = text(outcome.id);
        }
        if created || *method == Method::PATCH {
            target.name = text(outcome.name).or(target.name.take());
        }
        if created && rule.target == "tenant" {
            e.tenant_id = target.id.clone();
        }
        e.tenant_id = e.tenant_id.take().or_else(|| text(outcome.tenant_id));
    }
    if *method != Method::PATCH {
        e.event.fields = None;
    }
}
