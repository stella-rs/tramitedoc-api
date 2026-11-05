//! Inbound gRPC (server mode): API-key bearer for signing/documents, Zitadel `admin` JWT for administration, open system service.

mod admin;
mod convert;
mod documents;

use api_application::ServerUseCases;
use api_domain::ApiKey as DomainKey;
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

    async fn admin(&self, meta: &MetadataMap) -> Result<(), Status> {
        self.server
            .admin(bearer(meta)?)
            .await
            .map(|_| ())
            .map_err(to_status)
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

/// Server gRPC services (plus `grpc.health.v1` and reflection), ready to mount beside the REST API via `Routes::into_axum_router`.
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
