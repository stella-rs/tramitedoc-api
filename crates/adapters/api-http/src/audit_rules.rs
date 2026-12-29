//! What each route means in the audit: action, target and the path parameter worth keeping.

use axum::http::Method;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Rule {
    pub action: &'static str,
    /// Kind of thing it acts on ("" = none).
    pub target: &'static str,
    /// Path parameter with the target's id ("" = it comes in the response, if any).
    pub id: &'static str,
    /// Path parameter kept as the event's detail.
    pub detail: &'static str,
}

const fn rule(
    action: &'static str,
    target: &'static str,
    id: &'static str,
    detail: &'static str,
) -> Rule {
    Rule {
        action,
        target,
        id,
        detail,
    }
}

/// Writes nobody needs to review: reads made with POST, the SGD's periodic reports and the session completion,
/// which the use case records with its signature.
const SILENT: [&str; 7] = [
    "/api/signatures",
    "/api/validate",
    "/api/certificate-details",
    "/api/admin/validate-pdf",
    "/api/sgd/status",
    "/api/sgd/document-types",
    "/api/sign-sessions/{id}/complete",
];

/// `None`: not audited. A write missing from the table is still audited, as `other`.
pub(crate) fn rule_for(method: &Method, path: &str) -> Option<Rule> {
    if [Method::GET, Method::HEAD, Method::OPTIONS].contains(method) || SILENT.contains(&path) {
        return None;
    }
    let sgd_or_tenant = path
        .strip_prefix("/api/sgd")
        .or_else(|| path.strip_prefix("/api/admin/tenants/{tenant_ref}"));
    if let Some(rest) = sgd_or_tenant
        && let Some(found) = entity_rule(method, rest)
    {
        return Some(found);
    }
    Some(match (method.as_str(), path) {
        ("POST", "/api/sign") => rule("sign_document", "", "", ""),
        ("POST", "/api/sign-membrete") => rule("sign_membrete_document", "", "", ""),
        ("POST", "/api/sign-receipts") => rule("agent_receipt", "", "", ""),
        ("POST", "/api/sign-sessions") => rule("session.create", "session", "", ""),
        ("POST", "/api/admin/keys") => rule("key.create", "key", "", ""),
        ("PATCH", "/api/admin/keys/{key_id}") => rule("key.update", "key", "key_id", ""),
        ("DELETE", "/api/admin/keys/{key_id}") => rule("key.revoke", "key", "key_id", ""),
        ("POST", "/api/admin/keys/{key_id}/domains") => rule("key.domain_add", "key", "key_id", ""),
        ("DELETE", "/api/admin/keys/{key_id}/domains/{domain}") => {
            rule("key.domain_remove", "key", "key_id", "domain")
        }
        ("PUT", "/api/admin/keys/{key_id}/logos/{kind}") => {
            rule("key.logo_save", "key", "key_id", "kind")
        }
        ("DELETE", "/api/admin/keys/{key_id}/logos/{kind}") => {
            rule("key.logo_delete", "key", "key_id", "kind")
        }
        ("POST", "/api/admin/keys/{key_id}/test-sign") => rule("test.sign", "key", "key_id", ""),
        ("POST", "/api/admin/test-sign-pdf") => rule("test.sign", "", "", ""),
        ("POST", "/api/admin/certificates") => rule("certificate.create", "certificate", "", ""),
        ("PATCH", "/api/admin/certificates/{id}") => {
            rule("certificate.update", "certificate", "id", "")
        }
        ("DELETE", "/api/admin/certificates/{id}") => {
            rule("certificate.delete", "certificate", "id", "")
        }
        ("POST", "/api/admin/tenants") => rule("tenant.create", "tenant", "", ""),
        ("PATCH", "/api/admin/tenants/{tenant_ref}") => {
            rule("tenant.update", "tenant", "tenant_ref", "")
        }
        ("DELETE", "/api/admin/tenants/{tenant_ref}") => {
            rule("tenant.delete", "tenant", "tenant_ref", "")
        }
        ("POST", "/api/admin/profiles") => rule("profile.create", "profile", "", ""),
        ("PATCH", "/api/admin/profiles/{profile_id}") => {
            rule("profile.update", "profile", "profile_id", "")
        }
        ("DELETE", "/api/admin/profiles/{profile_id}") => {
            rule("profile.delete", "profile", "profile_id", "")
        }
        _ => rule("other", "", "", ""),
    })
}

/// Routes under an entity, for the console (`/api/admin/tenants/{tenant_ref}…`) and its SGD (`/api/sgd…`).
fn entity_rule(method: &Method, rest: &str) -> Option<Rule> {
    const TYPE: &str = "document_type";
    Some(match (method.as_str(), rest) {
        ("PUT", "/users") => rule("users.sync", "", "", ""),
        ("POST", "/certificates") => rule("certificate.create", "certificate", "", ""),
        ("PATCH", "/certificates/{id}") => rule("certificate.update", "certificate", "id", ""),
        ("DELETE", "/certificates/{id}") => rule("certificate.delete", "certificate", "id", ""),
        ("POST", "/test-certificates") => rule("certificate.generate_test", "certificate", "", ""),
        ("PATCH", "/test-certificates/{id}") => rule("certificate.update", "certificate", "id", ""),
        ("DELETE", "/test-certificates/{id}") => {
            rule("certificate.delete", "certificate", "id", "")
        }
        ("PUT", "/templates/{code}") => rule("template.save", TYPE, "code", ""),
        ("DELETE", "/templates/{code}") => rule("template.delete", TYPE, "code", ""),
        ("PUT", "/templates/{code}/pdf") => rule("template.pdf_save", TYPE, "code", ""),
        ("DELETE", "/templates/{code}/pdf") => rule("template.pdf_delete", TYPE, "code", ""),
        ("POST", "/templates/{code}/preview") => rule("test.sign", TYPE, "code", ""),
        ("PUT", "/document-types/{code}/guide") => rule("template.guide", TYPE, "code", ""),
        ("PUT", "/document-types/{code}/stamps/{style}") => {
            rule("stamp.save", TYPE, "code", "style")
        }
        ("DELETE", "/document-types/{code}/stamps/{style}") => {
            rule("stamp.delete", TYPE, "code", "style")
        }
        ("PUT", "/logos") => rule("tenant.logo_save", "", "", ""),
        ("DELETE", "/logos") => rule("tenant.logo_delete", "", "", ""),
        ("PUT", "/logos/{kind}") => rule("tenant.logo_save", "", "", "kind"),
        ("DELETE", "/logos/{kind}") => rule("tenant.logo_delete", "", "", "kind"),
        ("POST", "/samples") => rule("sample.create", "sample", "", ""),
        ("PATCH", "/samples/{sample_id}") => rule("sample.update", "sample", "sample_id", ""),
        ("DELETE", "/samples/{sample_id}") => rule("sample.delete", "sample", "sample_id", ""),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every write route of the router, read from its source: none may fall into `other` unnoticed.
    #[test]
    fn every_write_route_has_its_rule() {
        let source = include_str!("lib.rs");
        let (mut routes, mut writes) = (0, 0);
        for chunk in source.split(".route(").skip(1) {
            let path = chunk.split('"').nth(1).unwrap();
            routes += 1;
            for (name, method) in [
                ("post(", Method::POST),
                ("put(", Method::PUT),
                ("patch(", Method::PATCH),
                ("delete(", Method::DELETE),
            ] {
                if chunk.contains(name) {
                    writes += 1;
                    let action = rule_for(&method, path).map(|r| r.action);
                    assert_ne!(action, Some("other"), "{method} {path}");
                }
            }
        }
        assert!(
            routes > 40 && writes > 35,
            "{routes} rutas, {writes} escrituras"
        );
    }

    #[test]
    fn reads_are_silent_and_the_unknown_is_not() {
        assert_eq!(rule_for(&Method::GET, "/api/admin/keys"), None);
        assert_eq!(rule_for(&Method::POST, "/api/validate"), None);
        assert_eq!(
            rule_for(&Method::POST, "/api/nueva").unwrap().action,
            "other"
        );
    }
}
