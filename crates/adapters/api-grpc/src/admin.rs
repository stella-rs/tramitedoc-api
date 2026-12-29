//! Server-mode `AdminService`: API keys, allowed domains and audit log.

use api_domain::{ApiKeyUpdate, AuditFilter};
use td_proto::v1::admin_service_server::AdminService;
use td_proto::v1::*;
use tonic::{Request, Response, Status};

use super::ApiServices;
use super::convert::{audit_proto, micros, to_proto};
use td_grpc::error::to_status;

/// Audit page size: 50 by default, 200 at most.
const AUDIT_PAGE: u32 = 50;
const AUDIT_MAX_PAGE: u32 = 200;

#[tonic::async_trait]
impl AdminService for ApiServices {
    async fn create_api_key(
        &self,
        req: Request<CreateApiKeyRequest>,
    ) -> Result<Response<CreateApiKeyResponse>, Status> {
        let who = self.admin(req.metadata()).await?;
        let r = req.into_inner();
        if r.name.trim().is_empty() {
            return Err(Status::invalid_argument("name es requerido"));
        }
        let created = self
            .server
            .create_key(
                &r.name,
                r.check_domains,
                false,
                r.expires_at.as_ref().map(micros),
                None,
            )
            .await;
        let id = created.as_ref().map_or("", |(_, k)| k.id.as_str());
        self.audit_key("key.create", who, (id, &r.name), None, &created)
            .await;
        let (secret, key) = created.map_err(to_status)?;
        Ok(Response::new(CreateApiKeyResponse {
            api_key: Some(to_proto(key, &[])),
            secret,
        }))
    }

    async fn list_api_keys(
        &self,
        req: Request<ListApiKeysRequest>,
    ) -> Result<Response<ListApiKeysResponse>, Status> {
        self.admin(req.metadata()).await?;
        let mut api_keys = Vec::new();
        for k in self.server.list_keys().await.map_err(to_status)? {
            api_keys.push(self.api_key(k).await?);
        }
        Ok(Response::new(ListApiKeysResponse { api_keys }))
    }

    async fn get_api_key(
        &self,
        req: Request<GetApiKeyRequest>,
    ) -> Result<Response<GetApiKeyResponse>, Status> {
        self.admin(req.metadata()).await?;
        let (key, domains) = self
            .server
            .get_key(&req.into_inner().id)
            .await
            .map_err(to_status)?;
        Ok(Response::new(GetApiKeyResponse {
            api_key: Some(to_proto(key, &domains)),
        }))
    }

    async fn update_api_key(
        &self,
        req: Request<UpdateApiKeyRequest>,
    ) -> Result<Response<UpdateApiKeyResponse>, Status> {
        let who = self.admin(req.metadata()).await?;
        let r = req.into_inner();
        let update = ApiKeyUpdate {
            name: r.name,
            check_domains: r.check_domains,
            require_signer: None,
            tenant_id: None,
            expires_at: if r.clear_expires_at {
                Some(None)
            } else {
                r.expires_at.as_ref().map(|t| Some(micros(t)))
            },
        };
        let updated = self.server.update_key(&r.id, &update).await;
        self.audit_key("key.update", who, (&r.id, ""), None, &updated)
            .await;
        let key = updated.map_err(to_status)?;
        Ok(Response::new(UpdateApiKeyResponse {
            api_key: Some(self.api_key(key).await?),
        }))
    }

    async fn revoke_api_key(
        &self,
        req: Request<RevokeApiKeyRequest>,
    ) -> Result<Response<RevokeApiKeyResponse>, Status> {
        let who = self.admin(req.metadata()).await?;
        let id = req.into_inner().id;
        let revoked = self.server.revoke_key(&id).await;
        self.audit_key("key.revoke", who, (&id, ""), None, &revoked)
            .await;
        revoked.map_err(to_status)?;
        Ok(Response::new(RevokeApiKeyResponse {}))
    }

    async fn add_allowed_domain(
        &self,
        req: Request<AddAllowedDomainRequest>,
    ) -> Result<Response<AddAllowedDomainResponse>, Status> {
        let who = self.admin(req.metadata()).await?;
        let r = req.into_inner();
        let done = self.server.add_domain(&r.api_key_id, &r.domain).await;
        self.audit_key(
            "key.domain_add",
            who,
            (&r.api_key_id, ""),
            Some(&r.domain),
            &done,
        )
        .await;
        done.map_err(to_status)?;
        Ok(Response::new(AddAllowedDomainResponse {}))
    }

    async fn remove_allowed_domain(
        &self,
        req: Request<RemoveAllowedDomainRequest>,
    ) -> Result<Response<RemoveAllowedDomainResponse>, Status> {
        let who = self.admin(req.metadata()).await?;
        let r = req.into_inner();
        let done = self.server.remove_domain(&r.api_key_id, &r.domain).await;
        self.audit_key(
            "key.domain_remove",
            who,
            (&r.api_key_id, ""),
            Some(&r.domain),
            &done,
        )
        .await;
        done.map_err(to_status)?;
        Ok(Response::new(RemoveAllowedDomainResponse {}))
    }

    async fn list_audit_entries(
        &self,
        req: Request<ListAuditEntriesRequest>,
    ) -> Result<Response<ListAuditEntriesResponse>, Status> {
        self.admin(req.metadata()).await?;
        let r = req.into_inner();
        let size = match r.page_size {
            0 => AUDIT_PAGE,
            n => n.min(AUDIT_MAX_PAGE),
        };
        // The token is the offset; opaque to the client.
        let offset: i64 = if r.page_token.is_empty() {
            0
        } else {
            r.page_token
                .parse()
                .map_err(|_| Status::invalid_argument("page_token inválido"))?
        };
        let entries = self
            .server
            .audit_entries(&AuditFilter::default(), i64::from(size), offset)
            .await
            .map_err(to_status)?;
        let next = if entries.len() == size as usize {
            (offset + i64::from(size)).to_string()
        } else {
            String::new()
        };
        Ok(Response::new(ListAuditEntriesResponse {
            entries: entries.into_iter().map(audit_proto).collect(),
            next_page_token: next,
        }))
    }
}
