//! The unprivileged IPC preview and the privileged PClient service.

use std::future::Future;
use std::time::Duration;

use pclient_ipc::{Envelope, ErrorCode, ProtectionState, Request, Response, Status};
use tokio::io::{AsyncRead, AsyncWrite};

#[cfg(any(target_os = "linux", windows))]
pub mod platform;
#[cfg(any(target_os = "linux", windows))]
mod resolver;
#[cfg(any(target_os = "linux", windows))]
pub mod service;
#[cfg(any(target_os = "linux", windows))]
mod tunnel;

/// Upper bound on reading or writing one IPC message.
pub const FRAME_TIMEOUT: Duration = Duration::from_secs(10);

/// Dispatch one request without representing unimplemented protection as successful.
pub fn dispatch(request: Request) -> Response {
    match request {
        Request::GetStatus => Response::Status(Status {
            state: ProtectionState::Disabled,
            chain_id: None,
            detail: Some(
                "IPC preview only: device protection is not active; use the installed service"
                    .to_owned(),
            ),
        }),
        _ => Response::Error {
            code: ErrorCode::NotImplemented,
            message:
                "This unprivileged preview does not provide device protection; use the installed service"
                    .to_owned(),
        },
    }
}

/// Serve exactly one bounded request. Callers must authenticate the peer first.
pub async fn serve_connection<S>(stream: S) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    serve_request(stream, |request| std::future::ready(dispatch(request))).await
}

pub async fn serve_request<S, F>(
    mut stream: S,
    handle: impl FnOnce(Request) -> F,
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: Future<Output = Response>,
{
    let request: Envelope<Request> =
        tokio::time::timeout(FRAME_TIMEOUT, pclient_ipc::read_frame(&mut stream)).await??;
    let response = Envelope::new(request.request_id, handle(request.body).await);
    tokio::time::timeout(
        FRAME_TIMEOUT,
        pclient_ipc::write_frame(&mut stream, &response),
    )
    .await??;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn replies_to_status_over_framed_transport() {
        let (mut client, server) = duplex(4096);
        let task = tokio::spawn(serve_connection(server));
        pclient_ipc::write_frame(&mut client, &Envelope::new(42, Request::GetStatus))
            .await
            .unwrap();
        let response: Envelope<Response> = pclient_ipc::read_frame(&mut client).await.unwrap();
        assert_eq!(response.request_id, 42);
        assert!(matches!(
            response.body,
            Response::Status(Status {
                state: ProtectionState::Disabled,
                ..
            })
        ));
        task.await.unwrap().unwrap();
    }

    #[test]
    fn never_reports_unimplemented_commands_as_accepted() {
        let requests = [
            Request::Connect { chain_id: None },
            Request::Disconnect,
            Request::DisableProtection,
            Request::ValidateConfig {
                config_path: "pclient.toml".to_owned(),
            },
            Request::Test {
                chain_id: None,
                target: "example.com:443".to_owned(),
            },
        ];
        for request in requests {
            assert!(matches!(
                dispatch(request),
                Response::Error {
                    code: ErrorCode::NotImplemented,
                    ..
                }
            ));
        }
    }
}
