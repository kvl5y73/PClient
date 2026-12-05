use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use tokio::net::{TcpSocket, TcpStream};

use crate::auth::{AuthRef, Credentials};
use crate::config::Protocol;
use crate::error::Error;
use crate::protocols::http_connect;
use crate::protocols::socks5;
use crate::protocols::tls::{self, ClientTls};
use crate::protocols::util::{BoxStream, PrefixedStream};
use crate::target::{Host, Target};

/// A single validated proxy hop.
#[derive(Debug, Clone)]
pub struct Hop {
    pub protocol: Protocol,
    pub host: Host,
    pub port: u16,
    pub auth: Option<AuthRef>,
    pub tls_server_name: Option<String>,
    pub tls_ca_file: Option<PathBuf>,
    pub timeout: Duration,
}

impl Hop {
    pub fn endpoint(&self) -> String {
        self.host.authority(self.port)
    }

    /// True when the client-to-hop leg is protected by TLS.
    pub fn is_encrypted(&self) -> bool {
        self.protocol.requires_tls()
    }
}

/// A validated, ordered chain of proxies.
#[derive(Debug, Clone)]
pub struct Chain {
    pub id: String,
    pub name: String,
    pub hops: Vec<Hop>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepKind {
    TcpConnect,
    TlsHandshake,
    ProxyHandshake,
}

impl StepKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TcpConnect => "tcp-connect",
            Self::TlsHandshake => "tls-handshake",
            Self::ProxyHandshake => "proxy-handshake",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Step {
    /// 1-based hop number.
    pub hop: usize,
    pub kind: StepKind,
    pub duration: Duration,
}

/// Timing data for a successful dial. No destination or credential data is included.
#[derive(Debug)]
pub struct DialReport {
    pub steps: Vec<Step>,
    pub total: Duration,
}

/// A stream tunneled through the chain plus its timing report.
pub struct DialOutcome {
    pub stream: BoxStream,
    pub report: DialReport,
}

/// Dials targets through a proxy chain.
pub struct ChainDialer {
    chain: Chain,
    credentials: Vec<Option<Credentials>>,
    tls: Vec<Option<ClientTls>>,
    overall_timeout: Duration,
    configure_socket: Option<Box<SocketSetup>>,
}

type SocketSetup = dyn Fn(&TcpSocket) -> io::Result<()> + Send + Sync;

impl ChainDialer {
    /// Build a dialer and resolve `env:` credential references.
    ///
    /// `keyring:` references are rejected here; the desktop app is responsible for
    /// resolving them in the user session and constructing the dialer with
    /// [`ChainDialer::with_credentials`].
    pub fn new(chain: Chain) -> Result<Self, Error> {
        let credentials = chain
            .hops
            .iter()
            .map(|hop| match &hop.auth {
                Some(auth) => auth.resolve(),
                None => Ok(None),
            })
            .collect::<Result<Vec<_>, _>>()?;
        Self::with_credentials(chain, credentials)
    }

    /// Build a dialer from already-resolved credentials.
    ///
    /// The credentials vector must be the same length as `chain.hops`. A `None` entry
    /// means that hop has no authentication.
    pub fn with_credentials(
        chain: Chain,
        credentials: Vec<Option<Credentials>>,
    ) -> Result<Self, Error> {
        chain.validate()?;
        if credentials.len() != chain.hops.len() {
            return Err(Error::InvalidChain(format!(
                "{} credentials provided for {} hops",
                credentials.len(),
                chain.hops.len()
            )));
        }
        for (index, (hop, credential)) in chain.hops.iter().zip(&credentials).enumerate() {
            if hop.auth.is_some() && credential.is_none() {
                return Err(Error::InvalidChain(format!(
                    "credentials are required for hop {}",
                    index + 1
                )));
            }
        }

        let mut tls = Vec::with_capacity(chain.hops.len());
        for (index, hop) in chain.hops.iter().enumerate() {
            tls.push(tls::build_hop(hop).map_err(|source| Error::Tls {
                hop: index + 1,
                source,
            })?);
        }

        let overall_timeout = chain
            .hops
            .iter()
            .map(|hop| hop.timeout)
            .sum::<Duration>()
            .clamp(Duration::from_secs(10), Duration::from_secs(300));

        Ok(Self {
            chain,
            credentials,
            tls,
            overall_timeout,
            configure_socket: None,
        })
    }

    /// Apply OS routing options to sockets for a pinned first hop. This path never
    /// resolves a hostname locally or falls back to a socket without those options.
    pub fn with_pinned_first_hop(
        mut self,
        configure_socket: impl Fn(&TcpSocket) -> io::Result<()> + Send + Sync + 'static,
    ) -> Result<Self, Error> {
        if !matches!(self.chain.hops[0].host, Host::Ip(_)) {
            return Err(Error::InvalidChain(
                "first hop must be an IP literal".into(),
            ));
        }
        self.configure_socket = Some(Box::new(configure_socket));
        Ok(self)
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        if !timeout.is_zero() {
            self.overall_timeout = timeout;
        }
        self
    }

    pub fn overall_timeout(&self) -> Duration {
        self.overall_timeout
    }

    pub fn chain(&self) -> &Chain {
        &self.chain
    }

    /// Dial `target` through the chain.
    ///
    /// On success the returned stream is the final tunnel. On failure no direct
    /// connection is attempted and the stream is dropped.
    pub async fn dial(&self, target: &Target) -> Result<DialOutcome, Error> {
        target.validate()?;
        match tokio::time::timeout(self.overall_timeout, self.dial_inner(target)).await {
            Ok(result) => result,
            Err(_) => Err(Error::Timeout(self.overall_timeout)),
        }
    }

    async fn dial_inner(&self, target: &Target) -> Result<DialOutcome, Error> {
        let started = Instant::now();
        let mut steps = Vec::new();

        let first = &self.chain.hops[0];
        let connect_started = Instant::now();
        let tcp = tokio::time::timeout(first.timeout, self.connect_first())
            .await
            .map_err(|_| Error::HopTimeout {
                hop: 1,
                timeout: first.timeout,
            })?
            .map_err(|source| Error::Io { hop: 1, source })?;
        let _ = tcp.set_nodelay(true);
        steps.push(Step {
            hop: 1,
            kind: StepKind::TcpConnect,
            duration: connect_started.elapsed(),
        });

        let mut stream: BoxStream = Box::new(tcp);

        if let Some(client_tls) = &self.tls[0] {
            let tls_started = Instant::now();
            let tls_stream = tokio::time::timeout(first.timeout, client_tls.connect(stream))
                .await
                .map_err(|_| Error::HopTimeout {
                    hop: 1,
                    timeout: first.timeout,
                })?
                .map_err(|source| Error::Tls { hop: 1, source })?;
            stream = Box::new(tls_stream);
            steps.push(Step {
                hop: 1,
                kind: StepKind::TlsHandshake,
                duration: tls_started.elapsed(),
            });
        }

        for (index, hop) in self.chain.hops.iter().enumerate() {
            let hop_number = index + 1;
            let next = match self.chain.hops.get(index + 1) {
                Some(next) => Target::new(next.host.clone(), next.port)
                    .map_err(|error| Error::InvalidChain(error.to_string()))?,
                None => target.clone(),
            };

            let handshake_started = Instant::now();
            let handshake = async {
                match hop.protocol {
                    Protocol::Socks5 | Protocol::Socks5Tls => {
                        socks5::connect(&mut stream, &next, self.credentials[index].as_ref())
                            .await
                            .map_err(|source| Error::Socks5 {
                                hop: hop_number,
                                source,
                            })?;
                        Ok::<Vec<u8>, Error>(Vec::new())
                    }
                    Protocol::HttpConnect | Protocol::HttpsConnect => {
                        http_connect::connect(&mut stream, &next, self.credentials[index].as_ref())
                            .await
                            .map_err(|source| Error::HttpConnect {
                                hop: hop_number,
                                source,
                            })
                    }
                }
            };
            let leftover = tokio::time::timeout(hop.timeout, handshake)
                .await
                .map_err(|_| Error::HopTimeout {
                    hop: hop_number,
                    timeout: hop.timeout,
                })??;
            if !leftover.is_empty() {
                stream = Box::new(PrefixedStream::new(stream, leftover));
            }
            steps.push(Step {
                hop: hop_number,
                kind: StepKind::ProxyHandshake,
                duration: handshake_started.elapsed(),
            });

            if let Some(next_tls) = self.tls.get(index + 1).and_then(Option::as_ref) {
                let next_hop = &self.chain.hops[index + 1];
                let tls_started = Instant::now();
                let tls_stream = tokio::time::timeout(next_hop.timeout, next_tls.connect(stream))
                    .await
                    .map_err(|_| Error::HopTimeout {
                        hop: hop_number + 1,
                        timeout: next_hop.timeout,
                    })?
                    .map_err(|source| Error::Tls {
                        hop: hop_number + 1,
                        source,
                    })?;
                stream = Box::new(tls_stream);
                steps.push(Step {
                    hop: hop_number + 1,
                    kind: StepKind::TlsHandshake,
                    duration: tls_started.elapsed(),
                });
            }
        }

        Ok(DialOutcome {
            stream,
            report: DialReport {
                steps,
                total: started.elapsed(),
            },
        })
    }

    async fn connect_first(&self) -> io::Result<TcpStream> {
        let first = &self.chain.hops[0];
        let Host::Ip(ip) = first.host else {
            return TcpStream::connect((first.host.to_host_string().as_str(), first.port)).await;
        };
        let address = SocketAddr::new(ip, first.port);
        let Some(configure) = &self.configure_socket else {
            return TcpStream::connect(address).await;
        };
        let socket = if ip.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        configure(&socket)?;
        socket.connect(address).await
    }
}
