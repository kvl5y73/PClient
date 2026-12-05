use std::io;
use std::time::Duration;

use crate::auth::CredentialError;
use crate::config::ConfigError;
use crate::protocols::http_connect::HttpConnectError;
use crate::protocols::socks5::Socks5Error;
use crate::protocols::tls::TlsError;
use crate::target::TargetError;

/// Top-level error type used by the chain dialer.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Config(#[from] ConfigError),

    #[error(transparent)]
    Target(#[from] TargetError),

    #[error(transparent)]
    Credential(#[from] CredentialError),

    #[error("hop {hop}: TCP connection failed: {source}")]
    Io {
        hop: usize,
        #[source]
        source: io::Error,
    },

    #[error("hop {hop}: TLS: {source}")]
    Tls {
        hop: usize,
        #[source]
        source: TlsError,
    },

    #[error("hop {hop}: SOCKS5: {source}")]
    Socks5 {
        hop: usize,
        #[source]
        source: Socks5Error,
    },

    #[error("hop {hop}: HTTP CONNECT: {source}")]
    HttpConnect {
        hop: usize,
        #[source]
        source: HttpConnectError,
    },

    #[error("proxy chain is invalid: {0}")]
    InvalidChain(String),

    #[error("hop {hop}: timed out after {timeout:?}")]
    HopTimeout { hop: usize, timeout: Duration },

    #[error("operation timed out after {0:?}")]
    Timeout(Duration),
}
