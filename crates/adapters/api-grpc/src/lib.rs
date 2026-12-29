//! Inbound gRPC (server mode): API key for signing/documents, Zitadel `admin` JWT for admin, open system service.

mod admin;
mod convert;
mod documents;

use api_application::ServerUseCases;
use api_domain::ApiKey as DomainKey;
use api_domain::{AuditActor, AuditEvent, AuditTarget, DomainError, NewAuditEvent, SignerIdentity};
use td_proto::v1::admin_service_server::AdminServiceServer;
use td_proto::v1::document_service_server::DocumentServiceServer;
use td_proto::v1::signing_service_server::SigningServiceServer;
use td_proto::v1::system_service_server::{SystemService, SystemServiceServer};
use td_proto::v1::*;
use tonic::metadata::MetadataMap;
use tonic::service::Routes;
use tonic::{Request, Response, Status};

use convert::to_proto;
use td_grpc::MAX_MESSAGE_BYTES;
use td_grpc::error::to_status;

fn bearer(meta: &MetadataMap) -> Result<&str, Status> {
    meta.get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '))
        .filter(|(scheme, cred)| scheme.eq_ignore_ascii_case("bearer") && !cred.is_empty())
        .map(|(_, cred)| cred)
        .ok_or_else(|| Status::unauthenticated("falta authorization: Bearer <credencial>"))
}

#[derive(Clone)]
pub struct ApiServices {
    server: ServerUseCases,
    version: String,
}

impl ApiServices {
    pub fn new(server: ServerUseCases, version: impl Into<String>) -> Self {
        Self {
            server,
            version: version.into(),
        }
    }

    async fn client(&self, meta: &MetadataMap) -> Result<DomainKey, Status> {
        self.server
            .authenticate(bearer(meta)?)
            .await
            .map_err(to_status)
    }

    /// The verified administrator, as the audit writes them down.
    async fn admin(&self, meta: &MetadataMap) -> Result<SignerIdentity, Status> {
        let token = bearer(meta)?;
        let who = self.server.admin(token).await.map_err(to_status)?;
        let who = self.server.admins.describe(token, who).await;
        Ok(SignerIdentity {
            subject: who.subject,
            name: who.name,
            email: who.email,
            ..Default::default()
        })
    }

    /// Records a change to an API key, like the REST routes do.
    async fn audit_key<T>(
        &self,
        action: &str,
        who: SignerIdentity,
        (id, name): (&str, &str),
        detail: Option<&str>,
        result: &Result<T, DomainError>,
    ) {
        let current = self.server.get_key(id).await.ok().map(|(k, _)| k);
        let name = current.as_ref().map_or(name, |k| k.name.as_str());
        self.server
            .audit_event(NewAuditEvent {
                action: action.into(),
                event: AuditEvent {
                    actor: Some(AuditActor::Admin),
                    target: Some(AuditTarget {
                        kind: "key".into(),
                        id: Some(id.to_string()).filter(|i| !i.is_empty()),
                        name: Some(name.to_string()).filter(|n| !n.is_empty()),
                    }),
                    detail: detail.map(String::from),
                    fields: None,
                },
                who: Some(who),
                tenant_id: current.as_ref().and_then(|k| k.tenant_id.clone()),
                success: result.is_ok(),
                error: result.as_ref().err().map(ToString::to_string),
                ..Default::default()
            })
            .await;
    }

    async fn api_key(&self, key: DomainKey) -> Result<ApiKey, Status> {
        let domains = self
            .server
            .get_key(&key.id)
            .await
            .map(|(_, d)| d)
            .map_err(to_status)?;
        Ok(to_proto(key, &domains))
    }
}

#[tonic::async_trait]
impl SystemService for ApiServices {
    async fn get_info(
        &self,
        _: Request<GetInfoRequest>,
    ) -> Result<Response<GetInfoResponse>, Status> {
        Ok(Response::new(GetInfoResponse {
            version: self.version.clone(),
            platform: match std::env::consts::OS {
                "macos" => "darwin".into(),
                os => os.into(),
            },
            documents_path: String::new(),
            mode: "api".into(),
        }))
    }
}

/// Server gRPC services plus health and reflection, mountable beside REST via `Routes::into_axum_router`.
pub async fn api_routes(server: ServerUseCases, version: impl Into<String>) -> Routes {
    let api = ApiServices::new(server, version);

    let (health, health_service) = tonic_health::server::health_reporter();
    health
        .set_serving::<SystemServiceServer<ApiServices>>()
        .await;
    health
        .set_serving::<SigningServiceServer<ApiServices>>()
        .await;
    health
        .set_serving::<DocumentServiceServer<ApiServices>>()
        .await;
    health
        .set_serving::<AdminServiceServer<ApiServices>>()
        .await;
    let reflection = tonic_reflection::server::Builder::configure()
        .register_encoded_file_descriptor_set(td_proto::v1::FILE_DESCRIPTOR_SET)
        .build_v1()
        .expect("descriptor generado en compilación");

    Routes::new(health_service)
        .add_service(reflection)
        .add_service(
            SystemServiceServer::new(api.clone())
                .max_decoding_message_size(MAX_MESSAGE_BYTES)
                .max_encoding_message_size(MAX_MESSAGE_BYTES),
        )
        .add_service(
            SigningServiceServer::new(api.clone())
                .max_decoding_message_size(MAX_MESSAGE_BYTES)
                .max_encoding_message_size(MAX_MESSAGE_BYTES),
        )
        .add_service(
            DocumentServiceServer::new(api.clone())
                .max_decoding_message_size(MAX_MESSAGE_BYTES)
                .max_encoding_message_size(MAX_MESSAGE_BYTES),
        )
        .add_service(
            AdminServiceServer::new(api)
                .max_decoding_message_size(MAX_MESSAGE_BYTES)
                .max_encoding_message_size(MAX_MESSAGE_BYTES),
        )
}
