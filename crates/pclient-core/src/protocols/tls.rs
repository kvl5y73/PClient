use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::chain::Hop;

#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("invalid TLS server name '{0}'")]
    InvalidServerName(String),

    #[error("failed to read CA file '{path}': {source}")]
    CaFile {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[error("invalid CA certificate in '{path}': {source}")]
    CaCert {
        path: PathBuf,
        #[source]
        source: rustls::Error,
    },

    #[error("CA file '{0}' contains no certificates")]
    CaEmpty(PathBuf),

    #[error("TLS configuration error: {0}")]
    Config(String),

    #[error("TLS handshake failed: {0}")]
    Handshake(#[source] io::Error),
}

/// A TLS client configured for one destination name.
pub struct ClientTls {
    connector: TlsConnector,
    server_name: ServerName<'static>,
}

impl ClientTls {
    /// Build a client using the bundled Mozilla root store plus an optional PEM CA file.
    ///
    /// There is deliberately no "skip certificate validation" option.
    pub fn new(
        server_name: &str,
        ca_file: Option<&Path>,
        alpn_protocols: &[&[u8]],
    ) -> Result<Self, TlsError> {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

        if let Some(path) = ca_file {
            let file = std::fs::File::open(path).map_err(|source| TlsError::CaFile {
                path: path.to_path_buf(),
                source,
            })?;
            let mut reader = std::io::BufReader::new(file);
            let mut added = 0usize;

            for certificate in rustls_pemfile::certs(&mut reader) {
                let certificate = certificate.map_err(|source| TlsError::CaFile {
                    path: path.to_path_buf(),
                    source,
                })?;
                roots.add(certificate).map_err(|source| TlsError::CaCert {
                    path: path.to_path_buf(),
                    source,
                })?;
                added += 1;
            }

            if added == 0 {
                return Err(TlsError::CaEmpty(path.to_path_buf()));
            }
        }

        // `ring` avoids the CMake/nasm build required by aws-lc-rs in this workspace.
        // Rustls deprecates this provider because it lacks post-quantum key exchange;
        // all connections using it, including nested TLS, lack that protection.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|error| TlsError::Config(error.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = alpn_protocols
            .iter()
            .map(|protocol| protocol.to_vec())
            .collect();

        let server_name = ServerName::try_from(server_name.to_owned())
            .map_err(|_| TlsError::InvalidServerName(server_name.to_owned()))?;

        Ok(Self {
            connector: TlsConnector::from(Arc::new(config)),
            server_name,
        })
    }

    pub async fn connect<S>(&self, stream: S) -> Result<TlsStream<S>, TlsError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        self.connector
            .connect(self.server_name.clone(), stream)
            .await
            .map_err(TlsError::Handshake)
    }
}

/// Build the TLS transport for a hop, if that hop requires TLS.
pub fn build_hop(hop: &Hop) -> Result<Option<ClientTls>, TlsError> {
    if !hop.protocol.requires_tls() {
        return Ok(None);
    }

    let server_name = hop
        .tls_server_name
        .clone()
        .unwrap_or_else(|| hop.host.to_host_string());
    let alpn: &[&[u8]] = if hop.protocol.is_http() {
        &[b"http/1.1"]
    } else {
        &[]
    };

    Ok(Some(ClientTls::new(
        &server_name,
        hop.tls_ca_file.as_deref(),
        alpn,
    )?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Protocol;
    use crate::target::Host;
    use std::time::Duration;

    fn hop(protocol: Protocol) -> Hop {
        Hop {
            protocol,
            host: Host::parse("proxy.example").unwrap(),
            port: 443,
            auth: None,
            tls_server_name: Some("proxy.example".to_owned()),
            tls_ca_file: None,
            timeout: Duration::from_secs(5),
        }
    }

    #[test]
    fn plain_hop_has_no_tls() {
        assert!(build_hop(&hop(Protocol::Socks5)).unwrap().is_none());
        assert!(build_hop(&hop(Protocol::HttpConnect)).unwrap().is_none());
    }

    #[test]
    fn tls_hop_builds_a_client() {
        assert!(build_hop(&hop(Protocol::Socks5Tls)).unwrap().is_some());
        assert!(build_hop(&hop(Protocol::HttpsConnect)).unwrap().is_some());
    }

    #[test]
    fn rejects_invalid_server_name() {
        let result = ClientTls::new("not a valid name", None, &[]);
        let Err(error) = result else {
            panic!("expected an invalid server name error");
        };
        assert!(matches!(error, TlsError::InvalidServerName(_)));
    }

    #[test]
    fn reports_missing_ca_file() {
        let result = ClientTls::new("proxy.example", Some(Path::new("/nonexistent/ca.pem")), &[]);
        let Err(error) = result else {
            panic!("expected a CA file error");
        };
        assert!(matches!(error, TlsError::CaFile { .. }));
    }
}
