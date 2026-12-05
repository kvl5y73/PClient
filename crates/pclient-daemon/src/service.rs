use std::fs::{self, File, OpenOptions};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, ensure};
use pclient_core::dns::DnsOverTls;
use pclient_core::{
    Chain, ChainDialer, Config, Credentials, DnsConfig, DnsMode, Host, Ipv6Mode, Mode,
    ProtectionConfig, Target,
};
use pclient_ipc::{ErrorCode, ProtectionState, Request, Response, SessionProfile, Status};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::platform::{Firewall, Network};
use crate::resolver::Resolver;
use crate::tunnel;

const DNS_TIMEOUT: Duration = Duration::from_secs(15);
const HEALTH_INTERVAL: Duration = Duration::from_secs(15);

/// Exclusive lock and durable armed marker in an administrator-owned directory.
pub struct StateStore {
    directory: PathBuf,
    _lock: File,
}

impl StateStore {
    pub fn open(directory: PathBuf) -> anyhow::Result<Self> {
        ensure!(
            directory.is_absolute() && fs::symlink_metadata(&directory)?.is_dir(),
            "state directory must be an existing absolute directory"
        );
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::MetadataExt;
            let metadata = fs::symlink_metadata(&directory)?;
            ensure!(
                metadata.uid() == 0 && metadata.mode() & 0o077 == 0,
                "state directory must be root-owned and private"
            );
        }
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(directory.join("service.lock"))?;
        lock.try_lock()
            .context("another PClient service or recovery process holds the state lock")?;
        Ok(Self {
            directory,
            _lock: lock,
        })
    }

    fn marked(&self) -> anyhow::Result<bool> {
        // Even an unreadable or corrupt marker is treated as armed.
        match fs::symlink_metadata(self.directory.join("armed")) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    fn mark(&self) -> anyhow::Result<()> {
        match File::create_new(self.directory.join("armed")) {
            Ok(file) => file.sync_all()?,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
        self.sync_directory()
    }

    fn clear(&self) -> anyhow::Result<()> {
        match fs::remove_file(self.directory.join("armed")) {
            Ok(()) => self.sync_directory(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    fn sync_directory(&self) -> anyhow::Result<()> {
        #[cfg(target_os = "linux")]
        File::open(&self.directory)?.sync_all()?;
        // Windows also has persistent WFP filters independent of the marker.
        Ok(())
    }
}

/// Recover the kernel block on boot before reading a potentially invalid configuration.
pub fn restore(store: &StateStore, firewall: &mut Firewall) -> anyhow::Result<bool> {
    let armed = store.marked()? || firewall.armed()?;
    if armed {
        store.mark()?;
        firewall.apply(None, None, Ipv6Mode::Block)?;
    }
    Ok(armed)
}

pub fn recover(store: &StateStore, firewall: &mut Firewall) -> anyhow::Result<()> {
    firewall.disarm()?;
    if let Err(error) = store.clear() {
        firewall.apply(None, None, Ipv6Mode::Block)?;
        return Err(error);
    }
    Ok(())
}

struct Upstream {
    target: Target,
    name: String,
    ca_file: Option<PathBuf>,
}

impl Upstream {
    fn new(dns: DnsConfig, ca_file: Option<PathBuf>) -> anyhow::Result<Self> {
        ensure!(
            dns.mode == DnsMode::Dot,
            "the service supports DNS-over-TLS only"
        );
        let target = Target::parse(&dns.server)?;
        ensure!(
            matches!(target.host, Host::Ip(_)),
            "use a numeric DNS-over-TLS resolver address"
        );
        Ok(Self {
            target,
            name: dns.server_name,
            ca_file,
        })
    }
}

#[derive(Clone)]
struct Session {
    chain: Chain,
    credentials: Vec<Option<Credentials>>,
    endpoint: SocketAddr,
    policy: ProtectionConfig,
}

impl Session {
    fn new(
        chain: Chain,
        credentials: Vec<Option<Credentials>>,
        policy: &ProtectionConfig,
    ) -> anyhow::Result<Self> {
        ensure!(
            policy.kill_switch && !policy.allow_lan,
            "this service requires the kill switch and does not allow direct LAN egress"
        );
        let first = &chain.hops[0];
        let Host::Ip(ip) = first.host else {
            anyhow::bail!(
                "hop 1 needs a numeric IP address; use tls_server_name for certificate names"
            );
        };
        let usable = match ip {
            std::net::IpAddr::V4(ip) => !ip.is_loopback() && !ip.is_link_local(),
            std::net::IpAddr::V6(ip) => {
                !ip.is_loopback() && !ip.is_unicast_link_local() && ip.to_ipv4_mapped().is_none()
            }
        };
        ensure!(
            usable,
            "hop 1 must be a remote proxy; local SOCKS/Tor is available in CLI test mode"
        );
        let endpoint = SocketAddr::new(ip, first.port);
        #[cfg(windows)]
        ensure!(
            endpoint.is_ipv4(),
            "the Windows service currently requires an IPv4 first proxy"
        );
        Ok(Self {
            chain,
            credentials,
            endpoint,
            policy: policy.clone(),
        })
    }

    fn id(&self) -> &str {
        &self.chain.id
    }
}

#[derive(Clone)]
pub struct Control {
    requests: mpsc::Sender<(Request, oneshot::Sender<Response>)>,
    status: watch::Receiver<Status>,
}

impl Control {
    pub async fn request(&self, request: Request) -> Response {
        if matches!(request, Request::GetStatus) {
            return Response::Status(self.status.borrow().clone());
        }
        let (answer, received) = oneshot::channel();
        if self.requests.try_send((request, answer)).is_err() {
            return error(ErrorCode::Busy, "the service cannot accept another request");
        }
        received
            .await
            .unwrap_or_else(|_| error(ErrorCode::Internal, "the service stopped"))
    }
}

struct Worker {
    ready: Arc<AtomicBool>,
    task: JoinHandle<anyhow::Result<()>>,
}

struct Manager {
    firewall: Firewall,
    store: StateStore,
    armed: bool,
    config: Option<Config>,
    upstream: Upstream,
    status: watch::Sender<Status>,
    desired: Option<Session>,
    worker: Option<Worker>,
    retry_at: Option<Instant>,
    backoff: u64,
}

/// The manager serializes all changes to networking and retains the lock until shutdown.
pub fn start(
    store: StateStore,
    firewall: Firewall,
    armed: bool,
    config_path: Option<&Path>,
    dns_ca: Option<PathBuf>,
    stop: oneshot::Receiver<()>,
) -> anyhow::Result<(Control, JoinHandle<()>)> {
    let config = config_path.map(Config::load).transpose()?;
    let upstream = Upstream::new(
        config
            .as_ref()
            .map_or_else(DnsConfig::default, |config| config.dns.clone()),
        dns_ca,
    )?;
    let (status, status_rx) = watch::channel(if armed {
        status(
            ProtectionState::Armed,
            None,
            "Traffic blocked until you connect or disable protection",
        )
    } else {
        status(ProtectionState::Disabled, None, "Protection is off")
    });
    let (requests, receiver) = mpsc::channel(8);
    let manager = Manager {
        firewall,
        store,
        armed,
        config,
        upstream,
        status,
        desired: None,
        worker: None,
        retry_at: None,
        backoff: 0,
    };
    Ok((
        Control {
            requests,
            status: status_rx,
        },
        tokio::spawn(manager.run(receiver, stop)),
    ))
}

impl Manager {
    async fn run(
        mut self,
        mut requests: mpsc::Receiver<(Request, oneshot::Sender<Response>)>,
        mut stop: oneshot::Receiver<()>,
    ) {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                _ = &mut stop => break,
                _ = tick.tick() => self.check().await,
                request = requests.recv() => {
                    let Some((request, response)) = request else { break };
                    if !response.is_closed() {
                        let _ = response.send(self.handle(request).await);
                    }
                }
            }
        }
        if self.armed
            && let Err(error) = self.firewall.apply(None, None, Ipv6Mode::Block)
        {
            eprintln!("Could not reconcile the kernel block at shutdown: {error:#}");
        }
        self.stop_worker().await;
    }

    async fn handle(&mut self, request: Request) -> Response {
        let result = match request {
            Request::Connect { chain_id } => self.configured_session(chain_id.as_deref()),
            Request::ConnectProfile { profile } => self.profile_session(&profile),
            Request::Disconnect => return self.disconnect(false).await,
            Request::DisableProtection => return self.disconnect(true).await,
            _ => return error(ErrorCode::InvalidRequest, "unsupported service request"),
        };
        if self.desired.is_some() {
            return error(
                ErrorCode::Busy,
                "disconnect the current chain before connecting again",
            );
        }
        let session = match result {
            Ok(session) => session,
            Err(err) => return error(ErrorCode::InvalidConfig, format!("{err:#}")),
        };
        if let Err(err) = self.store.mark() {
            return error(
                ErrorCode::Internal,
                format!("could not persist protection state: {err}"),
            );
        }
        self.armed = true;
        self.backoff = session.policy.reconnect_initial_ms;
        self.desired = Some(session.clone());
        if let Err(err) = self.launch(session) {
            self.failed(err).await;
        }
        Response::Accepted
    }

    fn configured_session(&self, id: Option<&str>) -> anyhow::Result<Session> {
        let config = self
            .config
            .as_ref()
            .context("no administrator chain configured; supply a desktop profile")?;
        ensure!(
            config.mode == Mode::Tun,
            "the installed service requires mode = \"tun\""
        );
        let chain = config.chain(id)?;
        ensure!(
            chain.hops.iter().all(|hop| hop.auth.is_none()),
            "provide proxy credentials using a session profile"
        );
        let count = chain.hops.len();
        Session::new(chain, vec![None; count], &config.protection)
    }

    fn profile_session(&self, profile: &SessionProfile) -> anyhow::Result<Session> {
        let config = Config::parse(&profile.config).map_err(|_| {
            anyhow::anyhow!("invalid session configuration; validate the profile locally")
        })?;
        ensure!(
            config.mode == Mode::Tun,
            "the installed service requires mode = \"tun\""
        );
        let chain = config.chain(profile.chain_id.as_deref())?;
        ensure!(
            chain.hops.iter().all(|hop| hop.tls_ca_file.is_none()),
            "desktop profiles cannot load CA files into the privileged service"
        );
        ensure!(
            profile.credentials.len() == chain.hops.len(),
            "credentials must match the selected chain"
        );
        let mut credentials = Vec::with_capacity(chain.hops.len());
        for (hop, credential) in chain.hops.iter().zip(&profile.credentials) {
            ensure!(
                hop.auth.is_some() == credential.is_some(),
                "missing or unexpected credentials for a proxy hop"
            );
            credentials.push(
                credential
                    .as_ref()
                    .map(|credential| {
                        Credentials::new(credential.username.as_str(), credential.password.as_str())
                    })
                    .transpose()?,
            );
        }
        Session::new(chain, credentials, &config.protection)
    }

    fn launch(&mut self, session: Session) -> anyhow::Result<()> {
        let ipv6 = session.policy.ipv6;
        let dialer = ChainDialer::with_credentials(session.chain, session.credentials)?;
        self.firewall.apply(None, None, ipv6)?;
        let network = Network::open(session.endpoint)?;
        let dialer = Arc::new(dialer.with_pinned_first_hop(network.proxy_socket_setup())?);
        let dns = Arc::new(Resolver(DnsOverTls::new(
            dialer.clone(),
            self.upstream.target.clone(),
            &self.upstream.name,
            self.upstream.ca_file.as_deref(),
            DNS_TIMEOUT,
        )?));
        self.firewall
            .apply(Some(session.endpoint), Some(network.id), ipv6)?;
        self.publish(
            ProtectionState::Connecting,
            "Checking the proxy chain and encrypted DNS",
        );
        let ready = Arc::new(AtomicBool::new(false));
        let checked = ready.clone();
        let upstream = dns.clone();
        let task = tokio::spawn(async move {
            let health = async {
                loop {
                    upstream
                        .probe()
                        .await
                        .context("proxy chain or encrypted DNS health check failed")?;
                    checked.store(true, Ordering::Release);
                    tokio::time::sleep(HEALTH_INTERVAL).await;
                }
            };
            tokio::select! {
                result = health => result,
                result = tunnel::run(network, dialer, dns, ipv6) => result,
            }
        });
        self.worker = Some(Worker { ready, task });
        self.retry_at = None;
        Ok(())
    }

    async fn check(&mut self) {
        if !self.armed {
            return;
        }
        if let Err(error) = self.firewall.verify() {
            self.failed(error.context("kernel protection could not be verified"))
                .await;
            return;
        }
        if let Some(worker) = &self.worker {
            if worker.task.is_finished() {
                let worker = self.worker.take().expect("worker present");
                let failure = match worker.task.await {
                    Ok(Ok(())) => anyhow::anyhow!("tunnel stopped"),
                    Ok(Err(error)) => error,
                    Err(error) => error.into(),
                };
                self.failed(failure).await;
            } else if worker.ready.load(Ordering::Acquire)
                && self.status.borrow().state != ProtectionState::Connected
            {
                self.backoff = self
                    .desired
                    .as_ref()
                    .expect("worker requires a session")
                    .policy
                    .reconnect_initial_ms;
                self.publish(
                    ProtectionState::Connected,
                    "TCP tunnel and encrypted DNS are running",
                );
            }
        } else if self.retry_at.is_some_and(|when| when <= Instant::now()) {
            let session = self.desired.clone().expect("retry requires a session");
            if let Err(error) = self.launch(session) {
                self.failed(error).await;
            }
        }
    }

    async fn failed(&mut self, failure: anyhow::Error) {
        let mut detail = format!("{failure:#}");
        if let Err(err) = self.firewall.apply(None, None, Ipv6Mode::Block) {
            detail.push_str(&format!("; traffic block could not be restored: {err:#}"));
        }
        self.stop_worker().await;
        self.publish(ProtectionState::Failed, &detail);
        if let Some(session) = &self.desired {
            let jitter = if session.policy.reconnect_jitter {
                rand::random::<u64>() % (self.backoff / 4 + 1)
            } else {
                0
            };
            let delay = (self.backoff + jitter).min(session.policy.reconnect_max_ms);
            self.retry_at = Some(Instant::now() + Duration::from_millis(delay));
            self.backoff = (self.backoff * 2).min(session.policy.reconnect_max_ms);
        }
    }

    async fn disconnect(&mut self, disable: bool) -> Response {
        self.desired = None;
        self.retry_at = None;
        if !self.armed {
            return Response::Accepted;
        }
        let block = self.firewall.apply(None, None, Ipv6Mode::Block);
        self.stop_worker().await;
        let result = if disable {
            recover(&self.store, &mut self.firewall)
        } else {
            block
        };
        match result {
            Ok(()) if disable => {
                self.armed = false;
                self.publish(ProtectionState::Disabled, "Protection is off");
                Response::Accepted
            }
            Ok(()) => {
                self.publish(
                    ProtectionState::Armed,
                    "Tunnel stopped; traffic remains blocked",
                );
                Response::Accepted
            }
            Err(err) => {
                self.failed(err).await;
                error(
                    ErrorCode::Internal,
                    self.status.borrow().detail.clone().unwrap_or_default(),
                )
            }
        }
    }

    async fn stop_worker(&mut self) {
        if let Some(worker) = self.worker.take() {
            worker.task.abort();
            let _ = worker.task.await;
        }
    }

    fn publish(&self, state: ProtectionState, detail: &str) {
        self.status.send_replace(status(
            state,
            self.desired.as_ref().map(Session::id),
            detail,
        ));
    }
}

fn status(state: ProtectionState, chain: Option<&str>, detail: &str) -> Status {
    Status {
        state,
        chain_id: chain.map(str::to_owned),
        detail: Some(detail.into()),
    }
}

fn error(code: ErrorCode, message: impl Into<String>) -> Response {
    Response::Error {
        code,
        message: message.into(),
    }
}
