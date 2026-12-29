//! `doc_type_guides` and `tenant_template_pdfs`: [`TypeTestRepository`] for [`Postgres`].

use api_domain::{BoxFuture, DocTypeGuide, Result, TypeTestRepository};
use sqlx::Row;

use crate::{Postgres, db};

impl TypeTestRepository for Postgres {
    fn guides<'a>(&'a self, tenant_id: &'a str) -> BoxFuture<'a, Result<Vec<DocTypeGuide>>> {
        Box::pin(async move {
            let rows = sqlx::query(
                "SELECT tenant_id::text AS tenant_id, doc_type_code, profile_id::text AS profile_id, stamp_style \
                 FROM doc_type_guides WHERE tenant_id = $1::uuid ORDER BY doc_type_code",
            )
            .bind(tenant_id)
            .fetch_all(self.pool())
            .await
            .map_err(db)?;
            rows.iter()
                .map(|r| {
                    Ok(DocTypeGuide {
                        tenant_id: r.try_get("tenant_id")?,
                        doc_type_code: r.try_get("doc_type_code")?,
                        profile_id: r.try_get("profile_id")?,
                        stamp_style: r.try_get("stamp_style")?,
                    })
                })
                .collect::<std::result::Result<_, sqlx::Error>>()
                .map_err(db)
        })
    }

    fn set_guide(&self, g: DocTypeGuide) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let query = if g.profile_id.is_none() && g.stamp_style.is_none() {
                sqlx::query(
                    "DELETE FROM doc_type_guides WHERE tenant_id = $1::uuid AND doc_type_code = $2",
                )
                .bind(&g.tenant_id)
                .bind(&g.doc_type_code)
            } else {
                sqlx::query(
                    "INSERT INTO doc_type_guides (tenant_id, doc_type_code, profile_id, stamp_style) \
                     VALUES ($1::uuid, $2, $3::uuid, $4) \
                     ON CONFLICT (tenant_id, doc_type_code) DO UPDATE SET profile_id = EXCLUDED.profile_id, \
                       stamp_style = EXCLUDED.stamp_style, updated_at = NOW()",
                )
                .bind(&g.tenant_id)
                .bind(&g.doc_type_code)
                .bind(g.profile_id.as_deref())
                .bind(g.stamp_style.as_deref())
            };
            query.execute(self.pool()).await.map_err(db)?;
            Ok(())
        })
    }

    fn template_pdf<'a>(
        &'a self,
        tenant_id: &'a str,
        code: &'a str,
        docx_sha256: &'a str,
    ) -> BoxFuture<'a, Result<Option<Vec<u8>>>> {
        Box::pin(async move {
            sqlx::query_scalar(
                "SELECT pdf FROM tenant_template_pdfs \
                 WHERE tenant_id = $1::uuid AND doc_type_code = $2 AND docx_sha256 = $3",
            )
            .bind(tenant_id)
            .bind(code)
            .bind(docx_sha256)
            .fetch_optional(self.pool())
            .await
            .map_err(db)
        })
    }

    fn save_template_pdf<'a>(
        &'a self,
        tenant_id: &'a str,
        code: &'a str,
        docx_sha256: &'a str,
        pdf: &'a [u8],
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            // From the template's own row: a template replaced or deleted meanwhile saves nothing.
            sqlx::query(
                "INSERT INTO tenant_template_pdfs (tenant_id, doc_type_code, docx_sha256, pdf) \
                 SELECT tenant_id, doc_type_code, sha256, $4 FROM tenant_templates \
                  WHERE tenant_id = $1::uuid AND doc_type_code = $2 AND sha256 = $3 \
                 ON CONFLICT (tenant_id, doc_type_code) DO UPDATE SET \
                   docx_sha256 = EXCLUDED.docx_sha256, pdf = EXCLUDED.pdf, created_at = NOW()",
            )
            .bind(tenant_id)
            .bind(code)
            .bind(docx_sha256)
            .bind(pdf)
            .execute(self.pool())
            .await
            .map_err(db)?;
            Ok(())
        })
    }
}
