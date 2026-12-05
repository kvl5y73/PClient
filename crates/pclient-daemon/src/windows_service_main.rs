use std::ffi::OsString;
use std::time::Duration;

use anyhow::{Context, ensure};
use clap::Parser;
use pclient_daemon::{platform::Firewall, service};
use pclient_ipc::windows::{SYSTEM_SID, SingleUserServer, current_user_sid};
use tokio::sync::oneshot;
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{
    self, ServiceControlHandlerResult, ServiceStatusHandle,
};
use windows_service::{define_windows_service, service_dispatcher};

use crate::{Args, serve_client};

const NAME: &str = "PClient";

define_windows_service!(service_entry, start_service);

pub async fn run(args: Args) -> anyhow::Result<()> {
    if args.service {
        return Ok(
            tokio::task::spawn_blocking(|| service_dispatcher::start(NAME, service_entry))
                .await??,
        );
    }
    if args.restore || args.recover {
        let store = service::StateStore::open(args.state_dir.context("--state-dir is required")?)?;
        let mut firewall = Firewall::new()?;
        if args.recover {
            return service::recover(&store, &mut firewall);
        }
        service::restore(&store, &mut firewall)?;
        return Ok(());
    }

    let pipe = args.pipe.context("the preview requires --pipe")?;
    let listener = SingleUserServer::bind(&pipe)?;
    eprintln!("IPC preview listening on {pipe}; no device protection is provided");
    tokio::select! {
        result = listen(listener, None) => result,
        result = tokio::signal::ctrl_c() => Ok(result?),
    }
}

fn start_service(_: Vec<OsString>) {
    if let Err(error) = report_service() {
        eprintln!("PClient service failed: {error:#}");
    }
}

fn report_service() -> anyhow::Result<()> {
    let (stop, shutdown) = oneshot::channel();
    let stop = std::sync::Mutex::new(Some(stop));
    let handle = service_control_handler::register(NAME, move |event| match event {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            if let Some(stop) = stop.lock().expect("stop channel poisoned").take() {
                let _ = stop.send(());
            }
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })?;
    set_status(&handle, ServiceState::StartPending, 0)?;
    let result = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .and_then(|runtime| {
            runtime
                .block_on(serve_system(Args::parse(), shutdown, &handle))
                .map_err(std::io::Error::other)
        });
    set_status(
        &handle,
        ServiceState::Stopped,
        if result.is_ok() { 0 } else { 1 },
    )?;
    Ok(result?)
}

fn set_status(handle: &ServiceStatusHandle, state: ServiceState, code: u32) -> anyhow::Result<()> {
    let pending = matches!(
        state,
        ServiceState::StartPending | ServiceState::StopPending
    );
    handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: if state == ServiceState::Running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        },
        exit_code: if code == 0 {
            ServiceExitCode::Win32(0)
        } else {
            ServiceExitCode::ServiceSpecific(code)
        },
        checkpoint: u32::from(pending),
        wait_hint: if pending {
            Duration::from_secs(15)
        } else {
            Duration::ZERO
        },
        process_id: None,
    })?;
    Ok(())
}

async fn serve_system(
    args: Args,
    shutdown: oneshot::Receiver<()>,
    handle: &ServiceStatusHandle,
) -> anyhow::Result<()> {
    ensure!(
        args.service && current_user_sid()? == SYSTEM_SID,
        "the Windows service requires LocalSystem"
    );
    let store = service::StateStore::open(args.state_dir.context("--state-dir is required")?)?;
    let mut firewall = Firewall::new()?;
    let armed = service::restore(&store, &mut firewall)?;
    let pipe = args
        .pipe
        .unwrap_or_else(|| pclient_ipc::SERVICE_PIPE.into());
    let sid = args
        .client_sid
        .context("--client-sid is required for the service")?;
    let listener = SingleUserServer::bind_service(&pipe, &sid)?;
    let (stop, stopped) = oneshot::channel();
    let (control, manager) = service::start(
        store,
        firewall,
        armed,
        args.config.as_deref(),
        args.dns_ca,
        stopped,
    )?;
    set_status(handle, ServiceState::Running, 0)?;
    let result = tokio::select! {
        result = listen(listener, Some(control)) => result,
        _ = shutdown => Ok(()),
    };
    let status = set_status(handle, ServiceState::StopPending, 0);
    let _ = stop.send(());
    manager.await?;
    status?;
    result
}

async fn listen(
    mut listener: SingleUserServer,
    control: Option<service::Control>,
) -> anyhow::Result<()> {
    let slots = std::sync::Arc::new(tokio::sync::Semaphore::new(16));
    loop {
        let permit = slots.clone().acquire_owned().await?;
        let pipe = listener.next().await?;
        let Ok(pipe) = listener.authenticate(pipe).await else {
            continue;
        };
        let control = control.clone();
        tokio::spawn(async move {
            let _permit = permit;
            serve_client(pipe, control).await;
        });
    }
}
