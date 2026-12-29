//! Server-mode REST API, 1.x FastAPI-compatible (`contracts/rest/session.json`), plus 2.x DNIe sign sessions.

mod admin;
mod admin_audit;
mod admin_console;
mod admin_logos;
mod admin_profiles;
mod admin_samples;
mod admin_tenants;
mod admin_tests;
mod audit_rules;
mod audit_trail;
mod certificates;
mod certificates_admin;
mod context;
mod doc_type_stamps;
pub use context::SIGNER_HEADER;
mod error;
mod extract;
pub mod format;
mod receipts;
mod sessions;
mod sgd;
mod sgd_manage;
mod sgd_templates;
mod sgd_test_certificates;
mod signing;
mod tenant_users;
mod test_templates;
mod type_tests;

use std::sync::Arc;

use api_application::ServerUseCases;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{delete, get, patch, post, put};
use axum::{Json, Router};
use serde_json::{Value, json};

pub use error::ApiError;

/// JSON body limit (documents arrive by URL).
pub const MAX_BODY_BYTES: usize = 32 * 1024 * 1024;

struct Api {
    server: ServerUseCases,
    version: String,
}

type St = State<Arc<Api>>;
type ApiResult<T> = Result<T, ApiError>;

pub fn router(server: ServerUseCases, version: impl Into<String>) -> Router {
    let api = Arc::new(Api {
        server,
        version: version.into(),
    });
    Router::new()
        .route("/api/health", get(health))
        .route("/api/sign", post(signing::sign_document))
        .route("/api/sign-membrete", post(signing::sign_membrete))
        .route("/api/signatures", post(signing::list_signatures))
        .route("/api/validate", post(signing::validate_document))
        .route("/api/certificates", get(certificates_admin::mine))
        .route("/api/logos/{kind}", get(admin_logos::own))
        .route(
            "/api/admin/certificates",
            post(certificates_admin::upload).get(certificates_admin::list),
        )
        .route(
            "/api/admin/certificates/{id}",
            get(certificates_admin::get)
                .patch(certificates_admin::update)
                .delete(certificates_admin::delete),
        )
        .route("/api/sgd/status", put(sgd::put_status))
        .route(
            "/api/sgd/certificates",
            get(sgd::list_certificates).post(sgd::upload_certificate),
        )
        .route(
            "/api/sgd/test-certificates",
            get(sgd_test_certificates::list).post(sgd_test_certificates::generate),
        )
        .route(
            "/api/sgd/test-certificates/{id}",
            patch(sgd_test_certificates::update).delete(sgd_test_certificates::delete),
        )
        .route(
            "/api/sgd/certificates/{id}",
            patch(sgd::update_certificate).delete(sgd::delete_certificate),
        )
        .route(
            "/api/admin/tenants/{tenant_ref}/sgd-status",
            get(sgd::admin_status),
        )
        .route(
            "/api/sgd/document-types",
            put(sgd_templates::put_document_types),
        )
        .route("/api/sgd/templates", get(sgd_templates::list_templates))
        .route(
            "/api/sgd/templates/{code}",
            get(sgd_templates::get_template).put(sgd_templates::import_template),
        )
        .route(
            "/api/sgd/templates/{code}/pdf",
            get(sgd_manage::get_pdf)
                .put(sgd_manage::put_pdf)
                .delete(sgd_manage::delete_pdf),
        )
        .route(
            "/api/sgd/logos",
            get(sgd_manage::get_logos)
                .put(sgd_manage::put_logos)
                .delete(sgd_manage::delete_logos),
        )
        .route(
            "/api/sgd/templates/{code}/preview",
            post(sgd_templates::preview),
        )
        .route(
            "/api/admin/tenants/{tenant_ref}/document-types",
            get(sgd_templates::admin_document_types),
        )
        .route(
            "/api/admin/tenants/{tenant_ref}/templates/{code}",
            get(sgd_templates::admin_get_template)
                .put(sgd_templates::admin_put_template)
                .delete(sgd_templates::admin_delete_template),
        )
        .route(
            "/api/admin/tenants/{tenant_ref}/templates/{code}/pdf",
            get(type_tests::admin_template_pdf)
                .put(type_tests::admin_put_pdf)
                .delete(type_tests::admin_delete_pdf),
        )
        .route(
            "/api/admin/tenants/{tenant_ref}/document-types/{code}/guide",
            put(type_tests::admin_put_guide),
        )
        .route("/api/sgd/users", put(tenant_users::sgd_put))
        .route(
            "/api/admin/tenants/{tenant_ref}/users",
            get(tenant_users::admin_list),
        )
        .route(
            "/api/admin/tenants/{tenant_ref}/test-certificates",
            post(certificates_admin::generate_test),
        )
        .route("/api/sgd/stamps", get(doc_type_stamps::sgd_list))
        .route(
            "/api/sgd/document-types/{code}/stamps/{style}",
            put(doc_type_stamps::sgd_put).delete(doc_type_stamps::sgd_delete),
        )
        .route(
            "/api/admin/tenants/{tenant_ref}/stamps",
            get(doc_type_stamps::admin_list),
        )
        .route(
            "/api/admin/tenants/{tenant_ref}/document-types/{code}/stamps/{style}",
            put(doc_type_stamps::admin_put).delete(doc_type_stamps::admin_delete),
        )
        .route("/api/sign-receipts", post(receipts::create))
        .route("/api/sign-sessions", post(sessions::create))
        .route("/api/sign-sessions/{id}", get(sessions::status))
        .route("/api/sign-sessions/{id}/result", get(sessions::result))
        .route("/api/sign-sessions/{id}/document", get(sessions::document))
        .route("/api/sign-sessions/{id}/complete", post(sessions::complete))
        .route(
            "/api/certificate-details",
            post(certificates::certificate_details),
        )
        .route(
            "/api/admin/keys",
            post(admin::create_key).get(admin::list_keys),
        )
        .route(
            "/api/admin/keys/{key_id}",
            get(admin::get_key)
                .patch(admin::update_key)
                .delete(admin::revoke_key),
        )
        .route("/api/admin/keys/{key_id}/domains", post(admin::add_domain))
        .route(
            "/api/admin/keys/{key_id}/domains/{domain}",
            delete(admin::remove_domain),
        )
        .route("/api/admin/keys/{key_id}/logos", get(admin_logos::list))
        .route(
            "/api/admin/keys/{key_id}/logos/{kind}",
            get(admin_logos::get)
                .put(admin_logos::put)
                .delete(admin_logos::delete),
        )
        .route("/api/admin/audit", get(admin_audit::audit))
        .route(
            "/api/admin/tenants",
            get(admin_tenants::list).post(admin_tenants::create),
        )
        .route(
            "/api/admin/tenants/{tenant_ref}",
            get(admin_tenants::get)
                .patch(admin_tenants::update)
                .delete(admin_tenants::delete),
        )
        .route(
            "/api/admin/tenants/{tenant_ref}/logos",
            get(admin_logos::tenant_list)
                .put(admin_logos::tenant_put_all)
                .delete(admin_logos::tenant_delete_all),
        )
        .route(
            "/api/admin/tenants/{tenant_ref}/logos/{kind}",
            get(admin_logos::tenant_get)
                .put(admin_logos::tenant_put)
                .delete(admin_logos::tenant_delete),
        )
        .route(
            "/api/admin/tenants/{tenant_ref}/samples",
            get(admin_samples::list).post(admin_samples::create),
        )
        .route(
            "/api/admin/tenants/{tenant_ref}/samples/{sample_id}",
            get(admin_samples::get)
                .patch(admin_samples::update)
                .delete(admin_samples::delete),
        )
        .route("/api/admin/test-templates", get(admin_tests::templates))
        .route(
            "/api/admin/test-templates/{template_id}",
            get(admin_tests::template_pdf),
        )
        .route(
            "/api/admin/keys/{key_id}/test-sign",
            post(admin_tests::test_sign),
        )
        .route(
            "/api/admin/test-sign-pdf",
            post(admin_console::test_sign_pdf),
        )
        .route("/api/admin/validate-pdf", post(admin_console::validate_pdf))
        .route(
            "/api/admin/profiles",
            post(admin_profiles::create_profile).get(admin_profiles::list_profiles),
        )
        .route(
            "/api/admin/profiles/{profile_id}",
            get(admin_profiles::get_profile)
                .patch(admin_profiles::update_profile)
                .delete(admin_profiles::delete_profile),
        )
        .route_layer(axum::middleware::from_fn_with_state(
            api.clone(),
            audit_trail::layer,
        ))
        .fallback(|| async { ApiError::new(StatusCode::NOT_FOUND, "Not Found") })
        .layer(axum::extract::DefaultBodyLimit::max(MAX_BODY_BYTES))
        .with_state(api)
}

async fn health(State(api): St) -> Json<Value> {
    Json(json!({"status": "ok", "version": api.version, "service": "tramitedoc-api"}))
}
