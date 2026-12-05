use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

use crate::auth::Credentials;
use crate::target::{Target, TargetError};

/// Maximum size of the HTTP response header block. A proxy that sends more is rejected.
pub const MAX_HEADER_BYTES: usize = 8 * 1024;

const MAX_HEADERS: usize = 64;

#[derive(Debug, thiserror::Error)]
pub enum HttpConnectError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("invalid target: {0}")]
    Target(#[from] TargetError),

    #[error("proxy returned HTTP status {0}, expected 200")]
    Status(u16),

    #[error("malformed HTTP CONNECT response: {0}")]
    Malformed(String),

    #[error("HTTP CONNECT response headers exceeded {0} bytes")]
    HeadersTooLarge(usize),

    #[error("proxy returned a response body for a CONNECT tunnel")]
    UnexpectedBody,
}

#[derive(Debug)]
enum ParsedResponse {
    Complete(usize),
    Partial,
}

/// Perform an HTTP/1.1 `CONNECT` handshake over an existing byte stream.
///
/// Returns any bytes read beyond the response headers. Those bytes belong to the tunnel
/// and must be preserved by the caller.
pub async fn connect<S>(
    stream: &mut S,
    target: &Target,
    credentials: Option<&Credentials>,
) -> Result<Vec<u8>, HttpConnectError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    target.validate()?;
    let authority = target.authority();

    // The request may contain a Basic token, so wipe the buffer on drop.
    let mut request = Zeroizing::new(Vec::with_capacity(256));
    request.extend_from_slice(b"CONNECT ");
    request.extend_from_slice(authority.as_bytes());
    request.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    request.extend_from_slice(authority.as_bytes());
    request.extend_from_slice(b"\r\n");

    if let Some(credentials) = credentials {
        let token = credentials.basic_token();
        request.extend_from_slice(b"Proxy-Authorization: Basic ");
        request.extend_from_slice(token.as_bytes());
        request.extend_from_slice(b"\r\n");
    }

    request.extend_from_slice(b"\r\n");

    stream.write_all(request.as_slice()).await?;
    stream.flush().await?;

    read_response(stream).await
}

async fn read_response<S>(stream: &mut S) -> Result<Vec<u8>, HttpConnectError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buffer = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];

    loop {
        match parse_response(&buffer)? {
            ParsedResponse::Complete(len) => return Ok(buffer.split_off(len)),
            ParsedResponse::Partial => {
                if buffer.len() > MAX_HEADER_BYTES {
                    return Err(HttpConnectError::HeadersTooLarge(MAX_HEADER_BYTES));
                }
            }
        }

        let count = stream.read(&mut chunk).await?;
        if count == 0 {
            return Err(HttpConnectError::Malformed(
                "connection closed before response headers".to_owned(),
            ));
        }
        buffer.extend_from_slice(&chunk[..count]);
    }
}

fn parse_response(buffer: &[u8]) -> Result<ParsedResponse, HttpConnectError> {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut response = httparse::Response::new(&mut headers);

    match response.parse(buffer) {
        Ok(httparse::Status::Complete(len)) => {
            if len > MAX_HEADER_BYTES {
                return Err(HttpConnectError::HeadersTooLarge(MAX_HEADER_BYTES));
            }
            if !matches!(response.version, Some(0 | 1)) {
                return Err(HttpConnectError::Malformed(
                    "unsupported or missing HTTP version".to_owned(),
                ));
            }
            let status = response.code.ok_or_else(|| {
                HttpConnectError::Malformed("response has no status code".to_owned())
            })?;
            if status != 200 {
                return Err(HttpConnectError::Status(status));
            }

            for header in response.headers {
                if header.name.eq_ignore_ascii_case("transfer-encoding") {
                    return Err(HttpConnectError::UnexpectedBody);
                }
                if header.name.eq_ignore_ascii_case("content-length") {
                    let value = std::str::from_utf8(header.value).map_err(|_| {
                        HttpConnectError::Malformed("content-length is not valid ASCII".to_owned())
                    })?;
                    if value.trim() != "0" {
                        return Err(HttpConnectError::UnexpectedBody);
                    }
                }
            }

            Ok(ParsedResponse::Complete(len))
        }
        Ok(httparse::Status::Partial) => Ok(ParsedResponse::Partial),
        Err(error) => Err(HttpConnectError::Malformed(error.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn rejects_injected_target_without_sending_any_bytes() {
        let (mut client, mut server) = duplex(1024);
        let target = Target {
            host: crate::target::Host::Domain("example.com\r\nX-Injected: yes".to_owned()),
            port: 443,
        };
        assert!(matches!(
            connect(&mut client, &target, None).await,
            Err(HttpConnectError::Target(_))
        ));
        drop(client);
        let mut byte = [0u8; 1];
        assert_eq!(server.read(&mut byte).await.unwrap(), 0);
    }

    async fn read_request(server: &mut tokio::io::DuplexStream) -> Vec<u8> {
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 256];
        loop {
            let count = server.read(&mut chunk).await.unwrap();
            assert!(count > 0);
            buffer.extend_from_slice(&chunk[..count]);
            if buffer.windows(4).any(|window| window == b"\r\n\r\n") {
                return buffer;
            }
        }
    }

    #[tokio::test]
    async fn formats_request_and_returns_empty_leftover() {
        let (mut client, mut server) = duplex(8192);
        let server_task = tokio::spawn(async move {
            let request = read_request(&mut server).await;
            let text = String::from_utf8(request).unwrap();
            assert!(text.starts_with("CONNECT example.com:443 HTTP/1.1\r\n"));
            assert!(text.contains("Host: example.com:443\r\n"));
            assert!(!text.contains("Proxy-Authorization"));
            server
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
        });

        let target = Target::parse("example.com:443").unwrap();
        let leftover = connect(&mut client, &target, None).await.unwrap();
        assert!(leftover.is_empty());
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn sends_basic_authentication() {
        let (mut client, mut server) = duplex(8192);
        let server_task = tokio::spawn(async move {
            let request = read_request(&mut server).await;
            let text = String::from_utf8(request).unwrap();
            assert!(text.contains("Proxy-Authorization: Basic YWxpY2U6aHVudGVyMg==\r\n"));
            server
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
        });

        let credentials = Credentials::new("alice", "hunter2").unwrap();
        let target = Target::parse("example.com:443").unwrap();
        let leftover = connect(&mut client, &target, Some(&credentials))
            .await
            .unwrap();
        assert!(leftover.is_empty());
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn preserves_bytes_after_headers() {
        let (mut client, mut server) = duplex(8192);
        let server_task = tokio::spawn(async move {
            let _ = read_request(&mut server).await;
            server
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nHELLO")
                .await
                .unwrap();
        });

        let target = Target::parse("example.com:443").unwrap();
        let leftover = connect(&mut client, &target, None).await.unwrap();
        assert_eq!(leftover, b"HELLO");
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn reports_proxy_authentication_required() {
        let (mut client, mut server) = duplex(8192);
        let server_task = tokio::spawn(async move {
            let _ = read_request(&mut server).await;
            server
                .write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"proxy\"\r\n\r\n",
                )
                .await
                .unwrap();
        });

        let target = Target::parse("example.com:443").unwrap();
        let error = connect(&mut client, &target, None).await.unwrap_err();
        assert!(matches!(error, HttpConnectError::Status(407)));
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn rejects_response_body_headers() {
        let (mut client, mut server) = duplex(8192);
        let server_task = tokio::spawn(async move {
            let _ = read_request(&mut server).await;
            server
                .write_all(
                    b"HTTP/1.1 200 Connection Established\r\nTransfer-Encoding: chunked\r\n\r\n",
                )
                .await
                .unwrap();
        });

        let target = Target::parse("example.com:443").unwrap();
        let error = connect(&mut client, &target, None).await.unwrap_err();
        assert!(matches!(error, HttpConnectError::UnexpectedBody));
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn rejects_oversized_headers() {
        let (mut client, mut server) = duplex(32 * 1024);
        let server_task = tokio::spawn(async move {
            let _ = read_request(&mut server).await;
            server
                .write_all(b"HTTP/1.1 200 Connection Established\r\nX-Fill: ")
                .await
                .unwrap();
            server
                .write_all(&vec![b'a'; MAX_HEADER_BYTES + 1024])
                .await
                .unwrap();
        });

        let target = Target::parse("example.com:443").unwrap();
        let error = connect(&mut client, &target, None).await.unwrap_err();
        assert!(matches!(
            error,
            HttpConnectError::HeadersTooLarge(MAX_HEADER_BYTES)
        ));
        server_task.await.unwrap();
    }

    #[test]
    fn parses_complete_response() {
        let response = b"HTTP/1.1 200 Connection Established\r\n\r\nremainder";
        let parsed = parse_response(response).unwrap();
        match parsed {
            ParsedResponse::Complete(len) => {
                assert_eq!(&response[len..], b"remainder");
            }
            ParsedResponse::Partial => panic!("expected complete response"),
        }
    }

    #[test]
    fn rejects_malformed_response() {
        let error = parse_response(b"not http at all\r\n\r\n").unwrap_err();
        assert!(matches!(error, HttpConnectError::Malformed(_)));
    }

    #[test]
    fn rejects_missing_version() {
        let error = parse_response(b"200 OK\r\n\r\n").unwrap_err();
        assert!(matches!(error, HttpConnectError::Malformed(_)));
    }
}
