use clap::Parser;
#[cfg(any(target_os = "linux", windows))]
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "pclientd",
    version,
    about = "PClient service and unprivileged IPC preview"
)]
struct Args {
    /// Unix socket path. Default for the service: /run/pclient/control.sock.
    #[cfg(target_os = "linux")]
    #[arg(long)]
    socket: Option<PathBuf>,

    /// Local named pipe. The service uses the installed pipe name by default.
    #[cfg(windows)]
    #[arg(long)]
    pipe: Option<String>,

    /// Run the privileged service. Without this, only the status preview is available.
    #[cfg(any(target_os = "linux", windows))]
    #[arg(long, conflicts_with_all = ["restore", "recover"])]
    service: bool,

    /// Trusted, existing state directory (required for service, restore and recovery).
    #[cfg(any(target_os = "linux", windows))]
    #[arg(long)]
    state_dir: Option<PathBuf>,

    /// Administrator-owned TOML for service DNS and optional predefined chains.
    #[cfg(any(target_os = "linux", windows))]
    #[arg(long, requires = "service")]
    config: Option<PathBuf>,

    /// Additional administrator-owned PEM trust roots for the DoT resolver.
    #[cfg(any(target_os = "linux", windows))]
    #[arg(long, requires = "service")]
    dns_ca: Option<PathBuf>,

    /// Only local processes with this UID may control the Linux service.
    #[cfg(target_os = "linux")]
    #[arg(long, requires = "service")]
    client_uid: Option<u32>,

    /// Only local processes with this SID may control the Windows service.
    #[cfg(windows)]
    #[arg(long, requires = "service")]
    client_sid: Option<String>,

    /// Restore blocking on Linux at early boot if protection was armed.
    #[cfg(any(target_os = "linux", windows))]
    #[arg(long, conflicts_with = "recover")]
    restore: bool,

    /// Explicit local administrator recovery: remove PClient's block while the service is stopped.
    #[cfg(any(target_os = "linux", windows))]
    #[arg(long)]
    recover: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    #[cfg(target_os = "linux")]
    return run_linux(args).await;
    #[cfg(windows)]
    return windows_service_main::run(args).await;
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = args;
        anyhow::bail!("Daemon transport is not implemented on this platform");
    }
}

#[cfg(windows)]
mod windows_service_main;

#[cfg(target_os = "linux")]
async fn run_linux(args: Args) -> anyhow::Result<()> {
    use anyhow::{Context, ensure};
    use pclient_daemon::{platform::Firewall, service};
    use pclient_ipc::unix;

    let uid = unix::effective_uid();
    if !args.service && !args.restore && !args.recover {
        ensure!(uid != 0, "do not run the IPC preview as root");
        let socket = args.socket.context("the preview requires --socket")?;
        let listener = unix::bind(&socket).await?;
        eprintln!(
            "IPC preview listening on {}; no device protection is provided",
            socket.display()
        );
        return tokio::select! {
            result = listen_unix(listener, uid, None) => result,
            result = linux_shutdown() => result,
        };
    }

    ensure!(
        uid == 0,
        "run the installed PClient service with system privileges"
    );
    let store = service::StateStore::open(args.state_dir.context("--state-dir is required")?)?;
    let mut firewall = Firewall::new()?;
    if args.recover {
        return service::recover(&store, &mut firewall);
    }
    let armed = service::restore(&store, &mut firewall)?;
    if args.restore {
        return Ok(());
    }
    let client_uid = args
        .client_uid
        .context("--client-uid is required for the service")?;
    let socket = args
        .socket
        .unwrap_or_else(|| pclient_ipc::SERVICE_SOCKET.into());
    let listener = unix::bind_service(&socket, client_uid).await?;
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let (control, manager) = service::start(
        store,
        firewall,
        armed,
        args.config.as_deref(),
        args.dns_ca,
        stopped,
    )?;
    eprintln!("PClient service listening on {}", socket.display());
    let result = tokio::select! {
        result = listen_unix(listener, client_uid, Some(control)) => result,
        result = linux_shutdown() => result,
    };
    let _ = stop.send(());
    manager.await?;
    result
}

#[cfg(target_os = "linux")]
async fn linux_shutdown() -> anyhow::Result<()> {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        _ = term.recv() => Ok(()),
        result = tokio::signal::ctrl_c() => Ok(result?),
    }
}

#[cfg(target_os = "linux")]
async fn listen_unix(
    listener: tokio::net::UnixListener,
    uid: u32,
    control: Option<pclient_daemon::service::Control>,
) -> anyhow::Result<()> {
    let slots = std::sync::Arc::new(tokio::sync::Semaphore::new(16));
    loop {
        let permit = slots.clone().acquire_owned().await?;
        let stream = match pclient_ipc::unix::accept(&listener, uid).await {
            Ok((stream, _)) => stream,
            Err(pclient_ipc::unix::UnixTransportError::Unauthorized { .. }) => continue,
            Err(error) => return Err(error.into()),
        };
        let control = control.clone();
        tokio::spawn(async move {
            let _permit = permit;
            serve_client(stream, control).await;
        });
    }
}

#[cfg(any(target_os = "linux", windows))]
async fn serve_client<S>(stream: S, control: Option<pclient_daemon::service::Control>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let result = pclient_daemon::serve_request(stream, |request| async move {
        match control {
            Some(control) => control.request(request).await,
            None => pclient_daemon::dispatch(request),
        }
    })
    .await;
    if result.is_err() {
        eprintln!("IPC peer closed or sent an invalid request");
    }
}
