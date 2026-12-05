//! Shared local IPC contract for the PClient daemon and clients.
//!
//! Versioned, bounded messages and authenticated, local transports.

use serde::{Deserialize, Serialize};
use std::fmt;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::{Zeroize, Zeroizing};

#[cfg(any(target_os = "linux", windows))]
mod client;
#[cfg(any(target_os = "linux", windows))]
pub use client::Client;

#[cfg(target_os = "linux")]
pub mod unix;

#[cfg(windows)]
pub mod windows;

pub const PROTOCOL_VERSION: u16 = 1;
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;
pub const SERVICE_SOCKET: &str = "/run/pclient/control.sock";
pub const SERVICE_PIPE: &str = r"\\.\pipe\pclient-control";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Envelope<T> {
    pub version: u16,
    pub request_id: u64,
    pub body: T,
}

impl<T> Envelope<T> {
    pub fn new(request_id: u64, body: T) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            request_id,
            body,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", tag = "type")]
pub enum Request {
    GetStatus,
    ValidateConfig {
        config_path: String,
    },
    Connect {
        chain_id: Option<String>,
    },
    ConnectProfile {
        profile: SessionProfile,
    },
    Disconnect,
    DisableProtection,
    Test {
        chain_id: Option<String>,
        target: String,
    },
}

/// Per-session chain settings and credentials supplied by the authorized desktop user.
/// The service validates the TOML and never loads local files named in this payload.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SessionProfile {
    pub config: String,
    pub chain_id: Option<String>,
    pub credentials: Vec<Option<ProxyCredential>>,
}

impl fmt::Debug for SessionProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionProfile").finish_non_exhaustive()
    }
}

impl Drop for SessionProfile {
    fn drop(&mut self) {
        self.config.zeroize();
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProxyCredential {
    pub username: String,
    pub password: String,
}

impl fmt::Debug for ProxyCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyCredential").finish_non_exhaustive()
    }
}

impl Drop for ProxyCredential {
    fn drop(&mut self) {
        self.username.zeroize();
        self.password.zeroize();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", tag = "type")]
pub enum Response {
    Status(Status),
    Accepted,
    Validation { valid: bool, warnings: Vec<String> },
    TestResult { connected: bool, steps: Vec<Step> },
    Error { code: ErrorCode, message: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    InvalidRequest,
    Unauthorized,
    InvalidConfig,
    Busy,
    ProtectionArmed,
    NotImplemented,
    Internal,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionState {
    Disabled,
    Armed,
    Connecting,
    Connected,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Status {
    pub state: ProtectionState,
    pub chain_id: Option<String>,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Step {
    pub hop: usize,
    pub kind: String,
    pub duration_ms: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("frame I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("frame length {0} exceeds the {MAX_FRAME_BYTES}-byte limit")]
    TooLarge(usize),

    #[error("frame is empty")]
    Empty,

    #[error("invalid JSON frame: {0}")]
    Json(#[from] serde_json::Error),

    #[error("unsupported IPC protocol version {0}")]
    UnsupportedVersion(u16),
}

/// Write one length-prefixed JSON envelope.
///
/// The length prefix is a network-order u32. The bounded framing prevents a peer from
/// allocating memory based on an untrusted length.
pub async fn write_frame<W, T>(writer: &mut W, value: &Envelope<T>) -> Result<(), FrameError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    if value.version != PROTOCOL_VERSION {
        return Err(FrameError::UnsupportedVersion(value.version));
    }
    let body = Zeroizing::new(serde_json::to_vec(value)?);
    if body.is_empty() {
        return Err(FrameError::Empty);
    }
    if body.len() > MAX_FRAME_BYTES {
        return Err(FrameError::TooLarge(body.len()));
    }
    let length = u32::try_from(body.len()).map_err(|_| FrameError::TooLarge(body.len()))?;
    writer.write_all(&length.to_be_bytes()).await?;
    writer.write_all(&body).await?;
    writer.flush().await?;
    Ok(())
}

/// Read one length-prefixed JSON envelope.
pub async fn read_frame<R, T>(reader: &mut R) -> Result<Envelope<T>, FrameError>
where
    R: AsyncRead + Unpin,
    T: for<'de> Deserialize<'de>,
{
    let mut prefix = [0u8; 4];
    reader.read_exact(&mut prefix).await?;
    let length = u32::from_be_bytes(prefix) as usize;
    if length == 0 {
        return Err(FrameError::Empty);
    }
    if length > MAX_FRAME_BYTES {
        return Err(FrameError::TooLarge(length));
    }

    let mut body = Zeroizing::new(vec![0u8; length]);
    reader.read_exact(&mut body).await?;
    let envelope: Envelope<T> = serde_json::from_slice(&body)?;
    if envelope.version != PROTOCOL_VERSION {
        return Err(FrameError::UnsupportedVersion(envelope.version));
    }
    Ok(envelope)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn round_trips_a_request() {
        let (mut left, mut right) = duplex(4096);
        let request = Envelope::new(7, Request::GetStatus);
        write_frame(&mut left, &request).await.unwrap();
        let received: Envelope<Request> = read_frame(&mut right).await.unwrap();
        assert_eq!(received, request);
    }

    #[tokio::test]
    async fn rejects_oversized_frames_before_writing() {
        let (mut left, _right) = duplex(4096);
        let request = Envelope::new(
            1,
            Request::ValidateConfig {
                config_path: "x".repeat(MAX_FRAME_BYTES),
            },
        );
        let error = write_frame(&mut left, &request).await.unwrap_err();
        assert!(matches!(error, FrameError::TooLarge(_)));
    }

    #[tokio::test]
    async fn rejects_unsupported_version() {
        let (mut left, mut right) = duplex(4096);
        let request = Envelope {
            version: PROTOCOL_VERSION + 1,
            request_id: 1,
            body: Request::GetStatus,
        };
        let error = write_frame(&mut left, &request).await.unwrap_err();
        assert!(matches!(error, FrameError::UnsupportedVersion(2)));

        let body = br#"{"version":2,"request_id":1,"body":{"type":"get_status"}}"#;
        left.write_all(&(body.len() as u32).to_be_bytes())
            .await
            .unwrap();
        left.write_all(body).await.unwrap();
        let error = read_frame::<_, Request>(&mut right).await.unwrap_err();
        assert!(matches!(error, FrameError::UnsupportedVersion(2)));
    }
}
