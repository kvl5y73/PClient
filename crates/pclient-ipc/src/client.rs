use std::io;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};

use crate::{Envelope, Request, Response, read_frame, write_frame};

const IO_TIMEOUT: Duration = Duration::from_secs(5);

/// An IPC client for the installed service or an explicitly selected preview.
pub struct Client {
    #[cfg(target_os = "linux")]
    path: std::path::PathBuf,
    #[cfg(windows)]
    pipe: String,
    service: bool,
}

impl Client {
    pub fn service() -> Self {
        #[cfg(target_os = "linux")]
        return Self::unix(crate::SERVICE_SOCKET.into(), true);
        #[cfg(windows)]
        return Self::named_pipe(crate::SERVICE_PIPE.into(), true);
    }

    #[cfg(target_os = "linux")]
    pub fn unix(path: std::path::PathBuf, service: bool) -> Self {
        Self { path, service }
    }

    #[cfg(windows)]
    pub fn named_pipe(pipe: String, service: bool) -> Self {
        Self { pipe, service }
    }

    pub async fn request(&self, body: Request) -> Result<Response, ClientError> {
        // UI commands remain bounded even if a local peer hangs.
        tokio::time::timeout(IO_TIMEOUT, self.exchange(body))
            .await
            .map_err(|_| ClientError::Timeout)?
    }

    async fn exchange(&self, body: Request) -> Result<Response, ClientError> {
        #[cfg(target_os = "linux")]
        let mut stream = {
            let uid = if self.service {
                0
            } else {
                crate::unix::effective_uid()
            };
            crate::unix::connect(&self.path, uid).await?.0
        };
        #[cfg(windows)]
        let mut stream = if self.service {
            crate::windows::connect_service(&self.pipe).await?
        } else {
            let sid = crate::windows::current_user_sid()?;
            crate::windows::connect(&self.pipe, &sid).await?
        };
        exchange(&mut stream, body).await
    }
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    body: Request,
) -> Result<Response, ClientError> {
    let envelope = Envelope::new(1, body);
    write_frame(stream, &envelope).await?;
    drop(envelope);
    let response: Envelope<Response> = read_frame(stream).await?;
    if response.request_id != 1 {
        return Err(ClientError::UnexpectedReply);
    }
    Ok(response.body)
}

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[cfg(target_os = "linux")]
    #[error(transparent)]
    Unix(#[from] crate::unix::UnixTransportError),
    #[cfg(windows)]
    #[error(transparent)]
    Windows(#[from] crate::windows::WindowsTransportError),
    #[error(transparent)]
    Frame(#[from] crate::FrameError),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("IPC request timed out")]
    Timeout,
    #[error("IPC response has an unexpected request ID")]
    UnexpectedReply,
}
