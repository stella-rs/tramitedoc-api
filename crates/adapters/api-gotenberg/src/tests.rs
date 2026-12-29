//! Against a one-shot local server, and a real Gotenberg if `TD_TEST_CONVERTER_URL` is set.

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;

const DOCX: &[u8] = include_bytes!("../../../../test/docx/minimal.docx");

/// Answers one request with `status` and `body`; resolves to what it received.
async fn one_shot(status: &str, body: &'static [u8]) -> (String, tokio::task::JoinHandle<Vec<u8>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let task = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut got = Vec::new();
        let mut buf = [0u8; 8192];
        // The multipart body ends with the closing boundary.
        while !got.ends_with(b"--\r\n") {
            match sock.read(&mut buf).await.unwrap() {
                0 => break,
                n => got.extend_from_slice(&buf[..n]),
            }
        }
        sock.write_all(head.as_bytes()).await.unwrap();
        sock.write_all(body).await.unwrap();
        got
    });
    (url, task)
}

fn at(url: &str) -> Gotenberg {
    Gotenberg::new(url, Duration::from_secs(5)).unwrap()
}

#[tokio::test]
async fn posts_the_docx_and_returns_the_pdf() {
    let (url, task) = one_shot("200 OK", b"%PDF-1.7 hola").await;
    let pdf = at(&url).docx_to_pdf(DOCX.to_vec()).await.unwrap();
    assert_eq!(pdf, b"%PDF-1.7 hola");
    let got = task.await.unwrap();
    let head = String::from_utf8_lossy(&got);
    assert!(head.starts_with("POST /forms/libreoffice/convert HTTP/1.1"));
    assert!(head.contains("name=\"files\"; filename=\"plantilla.docx\""));
    assert!(got.windows(DOCX.len()).any(|w| w == DOCX));
}

#[tokio::test]
async fn errors_say_whose_fault_it_is() {
    let (url, _t) = one_shot("500 Internal Server Error", b"LibreOffice failed").await;
    assert_eq!(
        at(&url).docx_to_pdf(DOCX.to_vec()).await,
        Err(DomainError::UnsupportedDocument(UNREADABLE.into()))
    );
    let (url, _t) = one_shot("503 Service Unavailable", b"").await;
    let down = Err(DomainError::unavailable(UNREACHABLE));
    assert_eq!(at(&url).docx_to_pdf(DOCX.to_vec()).await, down);
    // Nobody listening.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let gone = at(&format!("http://127.0.0.1:{port}"));
    assert_eq!(gone.docx_to_pdf(DOCX.to_vec()).await, down);
    assert!(Gotenberg::new("localhost:3010", Duration::from_secs(5)).is_err());
}

#[tokio::test]
async fn real_converter() {
    let Ok(url) = std::env::var("TD_TEST_CONVERTER_URL") else {
        eprintln!("TD_TEST_CONVERTER_URL no definida: se omite la prueba con Gotenberg");
        return;
    };
    let g = Gotenberg::new(&url, Duration::from_secs(60)).unwrap();
    let pdf = g.docx_to_pdf(DOCX.to_vec()).await.unwrap();
    assert!(pdf.starts_with(b"%PDF"));
    let damaged = DOCX[..DOCX.len() / 2].to_vec();
    assert!(matches!(
        g.docx_to_pdf(damaged).await,
        Err(DomainError::UnsupportedDocument(_))
    ));
}
