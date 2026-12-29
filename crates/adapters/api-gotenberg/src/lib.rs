//! [`PdfConverter`] on Gotenberg: `POST /forms/libreoffice/convert` (the image is in `docker/converter`).

use std::time::Duration;

use api_domain::{BoxFuture, DomainError, PdfConverter, Result};
use reqwest::StatusCode;
use reqwest::multipart::{Form, Part};

const UNREACHABLE: &str = "El conversor de plantillas a PDF no responde: revisa que el servicio esté en marcha (APP__CONVERTER__URL)";
const UNREADABLE: &str =
    "No se pudo convertir la plantilla a PDF: comprueba que el .docx se abra bien en Word";

pub struct Gotenberg {
    client: reqwest::Client,
    endpoint: String,
}

impl Gotenberg {
    /// `url`: the service's base, e.g. `http://tramitedoc-converter:3000`.
    pub fn new(url: &str, timeout: Duration) -> Result<Self> {
        let base = url.trim().trim_end_matches('/');
        if !base.starts_with("http://") && !base.starts_with("https://") {
            return Err(DomainError::invalid(format!(
                "converter.url inválida: {url:?} (se espera http://… o https://…)"
            )));
        }
        let client = reqwest::Client::builder()
            .timeout(timeout)
            // An internal service: never through the machine's proxy.
            .no_proxy()
            .build()
            .map_err(|e| DomainError::internal(e.to_string()))?;
        Ok(Self {
            client,
            endpoint: format!("{base}/forms/libreoffice/convert"),
        })
    }

    async fn convert(&self, docx: Vec<u8>) -> Result<Vec<u8>> {
        let down = |e: reqwest::Error| {
            tracing::warn!(error = %e, "Conversor de plantillas no disponible");
            DomainError::unavailable(UNREACHABLE)
        };
        // Gotenberg picks the format by extension; the template's own name isn't sent.
        let form = Form::new().part("files", Part::bytes(docx).file_name("plantilla.docx"));
        let resp = self
            .client
            .post(&self.endpoint)
            .multipart(form)
            .send()
            .await
            .map_err(down)?;
        let status = resp.status();
        let body = resp.bytes().await.map_err(down)?;
        if status.is_success() {
            return Ok(body.to_vec());
        }
        let text: String = String::from_utf8_lossy(&body).chars().take(300).collect();
        tracing::warn!(%status, "El conversor rechazó la plantilla: {text}");
        // 404/502/503/504: not Gotenberg, or it is starting, saturated or out of time.
        Err(match status {
            StatusCode::NOT_FOUND
            | StatusCode::BAD_GATEWAY
            | StatusCode::SERVICE_UNAVAILABLE
            | StatusCode::GATEWAY_TIMEOUT
            | StatusCode::TOO_MANY_REQUESTS => DomainError::unavailable(UNREACHABLE),
            _ => DomainError::UnsupportedDocument(UNREADABLE.into()),
        })
    }
}

impl PdfConverter for Gotenberg {
    fn enabled(&self) -> bool {
        true
    }
    fn docx_to_pdf(&self, docx: Vec<u8>) -> BoxFuture<'_, Result<Vec<u8>>> {
        Box::pin(self.convert(docx))
    }
}

#[cfg(test)]
mod tests;
