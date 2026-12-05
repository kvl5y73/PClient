//! DNS-over-TLS upstream over the configured proxy chain.
//!
//! This module does not listen for DNS queries, intercept system DNS, configure the OS
//! resolver, or install firewall rules. It only transports explicit DNS wire messages.

use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::chain::ChainDialer;
use crate::protocols::tls::{ClientTls, TlsError};
use crate::target::{Target, TargetError};

const DNS_HEADER_BYTES: usize = 12;
const MAX_DNS_BYTES: usize = u16::MAX as usize;

#[derive(Debug, thiserror::Error)]
pub enum DnsError {
    #[error("invalid DNS-over-TLS destination: {0}")]
    Target(#[from] TargetError),
    #[error("DNS-over-TLS timeout must be greater than zero")]
    InvalidTimeout,
    #[error("invalid DNS query: {0}")]
    InvalidQuery(&'static str),
    #[error("invalid DNS response: {0}")]
    InvalidResponse(&'static str),
    #[error("proxy chain failed: {0}")]
    Chain(#[from] crate::Error),
    #[error("DNS TLS failed: {0}")]
    Tls(#[from] TlsError),
    #[error("DNS transport I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("DNS-over-TLS query timed out after {0:?}")]
    Timeout(Duration),
}

/// Sends one DNS wire query per TLS connection, always through the given chain.
pub struct DnsOverTls {
    dialer: Arc<ChainDialer>,
    server: Target,
    tls: ClientTls,
    timeout: Duration,
}

impl DnsOverTls {
    /// Configure the resolver address and its certificate name. `ca_file`, if provided,
    /// adds PEM certificates to the bundled trust roots.
    pub fn new(
        dialer: impl Into<Arc<ChainDialer>>,
        server: Target,
        server_name: &str,
        ca_file: Option<&Path>,
        timeout: Duration,
    ) -> Result<Self, DnsError> {
        server.validate()?;
        if timeout.is_zero() {
            return Err(DnsError::InvalidTimeout);
        }
        let tls = ClientTls::new(server_name, ca_file, &[])?;
        Ok(Self {
            dialer: dialer.into(),
            server,
            tls,
            timeout,
        })
    }

    /// Resolve a DNS wire-format query with a single bounded timeout and no fallback.
    ///
    /// Checks the response header's QR bit and transaction ID; consumers must still
    /// parse and validate the DNS message and its question/records.
    pub async fn query(&self, query: &[u8]) -> Result<Vec<u8>, DnsError> {
        if query.len() < DNS_HEADER_BYTES || query.len() > MAX_DNS_BYTES {
            return Err(DnsError::InvalidQuery("invalid message length"));
        }
        if query[2] & 0x80 != 0 {
            return Err(DnsError::InvalidQuery("QR must indicate a query"));
        }
        tokio::time::timeout(self.timeout, self.query_inner(query))
            .await
            .map_err(|_| DnsError::Timeout(self.timeout))?
    }

    async fn query_inner(&self, query: &[u8]) -> Result<Vec<u8>, DnsError> {
        let outcome = self.dialer.dial(&self.server).await?;
        let mut stream = self.tls.connect(outcome.stream).await?;
        let length = u16::try_from(query.len())
            .map_err(|_| DnsError::InvalidQuery("message exceeds 65535 bytes"))?;
        stream.write_all(&length.to_be_bytes()).await?;
        stream.write_all(query).await?;
        stream.flush().await?;

        let mut prefix = [0u8; 2];
        stream.read_exact(&mut prefix).await?;
        let response_length = u16::from_be_bytes(prefix) as usize;
        if response_length < DNS_HEADER_BYTES {
            return Err(DnsError::InvalidResponse("message shorter than DNS header"));
        }
        let mut response = vec![0u8; response_length];
        stream.read_exact(&mut response).await?;
        if response[..2] != query[..2] {
            return Err(DnsError::InvalidResponse("transaction ID does not match"));
        }
        if response[2] & 0x80 == 0 {
            return Err(DnsError::InvalidResponse("QR does not indicate a response"));
        }
        Ok(response)
    }
}
