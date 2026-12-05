//! In-process proxy servers used by the integration tests.
//!
//! These are deliberately small and test-only. They exist to prove the client protocol
//! implementation and the chain nesting order, not to be production proxies.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use pclient_core::target::Target;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

pub struct TestProxy {
    pub addr: SocketAddr,
    requested: Arc<Mutex<Vec<String>>>,
    handle: JoinHandle<()>,
}

impl TestProxy {
    pub fn requested(&self) -> Vec<String> {
        self.requested.lock().unwrap().clone()
    }
}

impl Drop for TestProxy {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

pub struct EchoServer {
    pub addr: SocketAddr,
    handle: JoinHandle<()>,
}

impl Drop for EchoServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

pub async fn spawn_echo() -> EchoServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buffer = [0u8; 8192];
                loop {
                    match socket.read(&mut buffer).await {
                        Ok(0) | Err(_) => break,
                        Ok(count) => {
                            if socket.write_all(&buffer[..count]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    EchoServer { addr, handle }
}

pub async fn spawn_socks5(auth: Option<(String, String)>) -> TestProxy {
    spawn_socks5_with(auth, None).await
}

pub async fn spawn_socks5_tls(
    auth: Option<(String, String)>,
    server_config: Arc<rustls::ServerConfig>,
) -> TestProxy {
    spawn_socks5_with(auth, Some(server_config)).await
}

async fn spawn_socks5_with(
    auth: Option<(String, String)>,
    tls: Option<Arc<rustls::ServerConfig>>,
) -> TestProxy {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let requested = Arc::new(Mutex::new(Vec::new()));
    let requested_task = requested.clone();

    let handle = tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            let auth = auth.clone();
            let requested = requested_task.clone();
            let tls = tls.clone();

            tokio::spawn(async move {
                if let Some(config) = tls {
                    let acceptor = TlsAcceptor::from(config);
                    if let Ok(stream) = acceptor.accept(socket).await {
                        let _ = handle_socks5(stream, auth, requested).await;
                    }
                } else {
                    let _ = handle_socks5(socket, auth, requested).await;
                }
            });
        }
    });

    TestProxy {
        addr,
        requested,
        handle,
    }
}

async fn handle_socks5<S>(
    mut stream: S,
    auth: Option<(String, String)>,
    requested: Arc<Mutex<Vec<String>>>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).await?;
    if greeting[0] != 5 {
        return Ok(());
    }

    let mut methods = vec![0u8; greeting[1] as usize];
    stream.read_exact(&mut methods).await?;

    let selected = if auth.is_some() { 2u8 } else { 0u8 };
    if !methods.contains(&selected) {
        stream.write_all(&[5, 0xFF]).await?;
        return Ok(());
    }
    stream.write_all(&[5, selected]).await?;

    if selected == 2 {
        let expected = auth.as_ref().expect("auth configured");
        let mut header = [0u8; 2];
        stream.read_exact(&mut header).await?;
        if header[0] != 1 {
            return Ok(());
        }
        let mut username = vec![0u8; header[1] as usize];
        stream.read_exact(&mut username).await?;
        let mut length = [0u8; 1];
        stream.read_exact(&mut length).await?;
        let mut password = vec![0u8; length[0] as usize];
        stream.read_exact(&mut password).await?;

        let ok = username == expected.0.as_bytes() && password == expected.1.as_bytes();
        stream.write_all(&[1, if ok { 0 } else { 1 }]).await?;
        if !ok {
            return Ok(());
        }
    }

    let mut request = [0u8; 4];
    stream.read_exact(&mut request).await?;
    if request[0] != 5 || request[1] != 1 {
        return Ok(());
    }

    let host = match request[3] {
        1 => {
            let mut address = [0u8; 4];
            stream.read_exact(&mut address).await?;
            IpAddr::from(address).to_string()
        }
        4 => {
            let mut address = [0u8; 16];
            stream.read_exact(&mut address).await?;
            IpAddr::from(address).to_string()
        }
        3 => {
            let mut length = [0u8; 1];
            stream.read_exact(&mut length).await?;
            let mut name = vec![0u8; length[0] as usize];
            stream.read_exact(&mut name).await?;
            String::from_utf8(name).unwrap_or_default()
        }
        _ => return Ok(()),
    };

    let mut port = [0u8; 2];
    stream.read_exact(&mut port).await?;
    let port = u16::from_be_bytes(port);
    requested.lock().unwrap().push(format!("{host}:{port}"));

    match TcpStream::connect((host.as_str(), port)).await {
        Ok(mut upstream) => {
            stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
        }
        Err(error) => {
            let code = match error.kind() {
                io::ErrorKind::ConnectionRefused => 5,
                _ => 4,
            };
            stream.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        }
    }
    Ok(())
}

pub async fn spawn_http(auth: Option<(String, String)>) -> TestProxy {
    spawn_http_with(auth, None, None).await
}

pub async fn spawn_http_failing(status: u16) -> TestProxy {
    spawn_http_with(None, Some(status), None).await
}

pub async fn spawn_https(
    auth: Option<(String, String)>,
    server_config: Arc<rustls::ServerConfig>,
) -> TestProxy {
    spawn_http_with(auth, None, Some(server_config)).await
}

async fn spawn_http_with(
    auth: Option<(String, String)>,
    fail_with: Option<u16>,
    tls: Option<Arc<rustls::ServerConfig>>,
) -> TestProxy {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let requested = Arc::new(Mutex::new(Vec::new()));
    let requested_task = requested.clone();

    let handle = tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            let auth = auth.clone();
            let requested = requested_task.clone();
            let tls = tls.clone();

            tokio::spawn(async move {
                if let Some(config) = tls {
                    let acceptor = TlsAcceptor::from(config);
                    if let Ok(stream) = acceptor.accept(socket).await {
                        let _ = handle_http(stream, auth, requested, fail_with).await;
                    }
                } else {
                    let _ = handle_http(socket, auth, requested, fail_with).await;
                }
            });
        }
    });

    TestProxy {
        addr,
        requested,
        handle,
    }
}

async fn handle_http<S>(
    mut stream: S,
    auth: Option<(String, String)>,
    requested: Arc<Mutex<Vec<String>>>,
    fail_with: Option<u16>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (header_len, buffer) = read_headers(&mut stream).await?;
    let head = std::str::from_utf8(&buffer[..header_len])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 headers"))?;

    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let authority = parts.next().unwrap_or_default();
    let version = parts.next().unwrap_or_default();

    if method != "CONNECT" || !version.starts_with("HTTP/1.") {
        stream
            .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
            .await?;
        return Ok(());
    }

    if let Some(status) = fail_with {
        let response = format!("HTTP/1.1 {status} Test Failure\r\nContent-Length: 0\r\n\r\n");
        stream.write_all(response.as_bytes()).await?;
        return Ok(());
    }

    if let Some((username, password)) = auth.as_ref() {
        let expected = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"))
        );
        let provided = lines.find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if name.eq_ignore_ascii_case("proxy-authorization") {
                Some(value.trim().to_owned())
            } else {
                None
            }
        });

        if provided.as_deref() != Some(expected.as_str()) {
            stream
                .write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"test\"\r\nContent-Length: 0\r\n\r\n",
                )
                .await?;
            return Ok(());
        }
    }

    requested.lock().unwrap().push(authority.to_owned());

    let target = match Target::parse(authority) {
        Ok(target) => target,
        Err(_) => {
            stream
                .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                .await?;
            return Ok(());
        }
    };

    let host = target.host_string();
    match TcpStream::connect((host.as_str(), target.port)).await {
        Ok(mut upstream) => {
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\nContent-Length: 0\r\n\r\n")
                .await?;
            if header_len < buffer.len() {
                upstream.write_all(&buffer[header_len..]).await?;
            }
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
        }
        Err(_) => {
            stream
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                .await?;
        }
    }
    Ok(())
}

async fn read_headers<S>(stream: &mut S) -> io::Result<(usize, Vec<u8>)>
where
    S: AsyncRead + Unpin,
{
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 1024];

    loop {
        if buffer.len() > 16 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "request headers too large",
            ));
        }
        let count = stream.read(&mut chunk).await?;
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed before request headers",
            ));
        }
        buffer.extend_from_slice(&chunk[..count]);

        if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            return Ok((position + 4, buffer));
        }
    }
}

pub struct TlsFixture {
    pub server_config: Arc<rustls::ServerConfig>,
    pub ca_pem: String,
}

/// Create a test CA and a leaf certificate for `localhost`.
pub fn make_tls_fixture() -> TlsFixture {
    use rcgen::{
        BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa,
        KeyPair, KeyUsagePurpose,
    };
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_key = KeyPair::generate().unwrap();
    let ca = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();

    let mut leaf_params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_key = KeyPair::generate().unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_key, &ca).unwrap();

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf_cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
        )
        .unwrap();

    TlsFixture {
        server_config: Arc::new(server_config),
        ca_pem: ca.pem(),
    }
}

pub fn write_ca_file(directory: &std::path::Path, ca_pem: &str) -> std::path::PathBuf {
    let path = directory.join("test-ca.pem");
    std::fs::write(&path, ca_pem).unwrap();
    path
}

pub fn timeout() -> Duration {
    Duration::from_secs(10)
}
