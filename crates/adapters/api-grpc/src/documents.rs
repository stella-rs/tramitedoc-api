//! Server-mode `SigningService` and `DocumentService` implementations.

use api_application::Document as ServerDocument;
use td_proto::v1::document_service_server::DocumentService;
use td_proto::v1::signing_service_server::SigningService;
use td_proto::v1::*;
use tonic::{Request, Response, Status};

use super::ApiServices;
use super::convert::document;
use td_grpc::convert::{listing_response, sign_options, sign_response, validation_response};
use td_grpc::error::to_status;

#[tonic::async_trait]
impl SigningService for ApiServices {
    async fn sign_document(
        &self,
        req: Request<SignDocumentRequest>,
    ) -> Result<Response<SignDocumentResponse>, Status> {
        let key = self.client(req.metadata()).await?;
        let (kind, mut opts, doc) = sign_options(req.into_inner())?;
        if !opts.certificate_id.is_empty() {
            return Err(Status::invalid_argument(
                "en el servidor solo se firma con PKCS#12 (pkcs12.url o pkcs12.content)",
            ));
        }
        if !opts.logo_path.is_empty() {
            return Err(Status::invalid_argument(
                "logo.local_path no está disponible en el servidor",
            ));
        }
        match document(Some(doc))? {
            ServerDocument::Content(b) => opts.content = Some(b),
            ServerDocument::Url(u) => opts.url = u,
        }
        let signed = self
            .server
            .sign(&key, kind, &opts)
            .await
            .map_err(to_status)?;
        Ok(Response::new(sign_response(signed)))
    }
}

#[tonic::async_trait]
impl DocumentService for ApiServices {
    async fn list_signatures(
        &self,
        req: Request<ListSignaturesRequest>,
    ) -> Result<Response<ListSignaturesResponse>, Status> {
        self.client(req.metadata()).await?;
        let doc = document(req.into_inner().document)?;
        let list = self.server.list_signatures(&doc).await.map_err(to_status)?;
        Ok(Response::new(listing_response(list)))
    }

    async fn validate_document(
        &self,
        req: Request<ValidateDocumentRequest>,
    ) -> Result<Response<ValidateDocumentResponse>, Status> {
        self.client(req.metadata()).await?;
        let doc = document(req.into_inner().document)?;
        let results = self.server.validate(&doc).await.map_err(to_status)?;
        Ok(Response::new(validation_response(results)))
    }
}
