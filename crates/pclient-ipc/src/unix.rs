//! UID-authenticated Unix-domain transport for the preview and root-owned service.
//!
//! The containing directory must be owned by the daemon user and inaccessible to other
//! users; its ancestors must also be trusted. Both client and server check the kernel's
//! peer credentials. This authenticates an OS user, not an individual application.

use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt, chown};
use std::path::Path;

use tokio::net::{UnixListener, UnixStream};

#[derive(Debug, thiserror::Error)]
pub enum UnixTransportError {
    #[error("Unix socket I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("unauthorized Unix IPC peer UID {actual}; expected UID {expected}")]
    Unauthorized { actual: u32, expected: u32 },

    #[error("the Unix IPC socket path has no parent directory")]
    MissingParent,

    #[error(
        "IPC directory must be owned by the current user, a real directory and private (mode 0700 or stricter)"
    )]
    UnsafeDirectory,

    #[error(
        "service IPC requires a root-owned socket directory without group or public write access"
    )]
    UnsafeServiceDirectory,
}

/// The authenticated local peer returned by the kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Peer {
    pub uid: u32,
}

/// Bind a single-user listener with restrictive filesystem permissions.
///
/// The parent must already exist and have no access for group or others. Ancestors must
/// not be writable or replaceable by untrusted users. Existing paths, including stale
/// sockets, are never removed: a second daemon must not displace a running listener.
pub async fn bind(path: impl AsRef<Path>) -> Result<UnixListener, UnixTransportError> {
    let path = path.as_ref();
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or(UnixTransportError::MissingParent)?;
    let metadata = std::fs::symlink_metadata(parent)?;
    if !metadata.file_type().is_dir()
        || metadata.uid() != effective_uid()
        || metadata.mode() & 0o077 != 0
    {
        return Err(UnixTransportError::UnsafeDirectory);
    }
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, PermissionsExt::from_mode(0o600))?;
    Ok(listener)
}

/// Bind the service socket. The caller must hold the service lock for this directory
/// until after the listener is dropped. Only root can replace entries in the parent.
pub async fn bind_service(
    path: &Path,
    client_uid: u32,
) -> Result<UnixListener, UnixTransportError> {
    let parent = path.parent().ok_or(UnixTransportError::MissingParent)?;
    let metadata = std::fs::symlink_metadata(parent)?;
    if effective_uid() != 0
        || !path.is_absolute()
        || !metadata.is_dir()
        || metadata.uid() != 0
        || metadata.mode() & 0o022 != 0
    {
        return Err(UnixTransportError::UnsafeServiceDirectory);
    }
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_socket() => {
            match tokio::time::timeout(std::time::Duration::from_secs(1), UnixStream::connect(path))
                .await
            {
                Ok(Err(error)) if error.kind() == io::ErrorKind::ConnectionRefused => {
                    std::fs::remove_file(path)?;
                }
                _ => return Err(io::Error::from(io::ErrorKind::AddrInUse).into()),
            }
        }
        Ok(_) => return Err(io::Error::from(io::ErrorKind::AlreadyExists).into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let listener = UnixListener::bind(path)?;
    if let Err(error) = std::fs::set_permissions(path, PermissionsExt::from_mode(0o600))
        .and_then(|()| chown(path, Some(client_uid), None))
    {
        let _ = std::fs::remove_file(path);
        return Err(error.into());
    }
    Ok(listener)
}

/// Connect and authenticate the listener's kernel-reported UID before sending a request.
pub async fn connect(
    path: impl AsRef<Path>,
    expected_uid: u32,
) -> Result<(UnixStream, Peer), UnixTransportError> {
    let stream = UnixStream::connect(path).await?;
    let peer = verify_peer(&stream, expected_uid)?;
    Ok((stream, peer))
}

/// Accept one connection only when its kernel-reported UID matches `expected_uid`.
pub async fn accept(
    listener: &UnixListener,
    expected_uid: u32,
) -> Result<(UnixStream, Peer), UnixTransportError> {
    let (stream, _) = listener.accept().await?;
    let peer = verify_peer(&stream, expected_uid)?;
    Ok((stream, peer))
}

fn verify_peer(stream: &UnixStream, expected_uid: u32) -> Result<Peer, UnixTransportError> {
    let peer = Peer {
        uid: stream.peer_cred()?.uid(),
    };
    if peer.uid != expected_uid {
        return Err(UnixTransportError::Unauthorized {
            actual: peer.uid,
            expected: expected_uid,
        });
    }
    Ok(peer)
}

/// Return the current process' effective UID for daemon/client policy setup.
pub fn effective_uid() -> u32 {
    // SAFETY: geteuid has no preconditions and returns the caller's effective UID.
    unsafe { libc::geteuid() as u32 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;

    fn private_dir() -> tempfile::TempDir {
        tempfile::Builder::new()
            .permissions(PermissionsExt::from_mode(0o700))
            .tempdir()
            .unwrap()
    }

    #[tokio::test]
    async fn accepts_a_peer_with_the_expected_uid() {
        let directory = private_dir();
        let path = directory.path().join("pclientd.sock");
        let listener = bind(&path).await.unwrap();
        let expected = effective_uid();

        let client = tokio::spawn({
            let path = path.clone();
            async move {
                for _ in 0..20 {
                    match UnixStream::connect(&path).await {
                        Ok(mut stream) => {
                            stream.write_all(b"hello").await.unwrap();
                            return;
                        }
                        Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
                    }
                }
                panic!("could not connect to test socket");
            }
        });

        let (_stream, peer) = accept(&listener, expected).await.unwrap();
        assert_eq!(peer.uid, expected);
        client.await.unwrap();
    }

    #[tokio::test]
    async fn rejects_a_peer_with_the_wrong_uid() {
        let directory = private_dir();
        let path = directory.path().join("pclientd.sock");
        let listener = bind(&path).await.unwrap();
        let expected = effective_uid().wrapping_add(1);

        let client = tokio::spawn({
            let path = path.clone();
            async move {
                UnixStream::connect(&path).await.unwrap();
            }
        });

        let error = accept(&listener, expected).await.unwrap_err();
        assert!(matches!(error, UnixTransportError::Unauthorized { .. }));
        client.await.unwrap();
    }

    #[tokio::test]
    async fn socket_is_owner_only() {
        let directory = private_dir();
        let path = directory.path().join("pclientd.sock");
        let _listener = bind(&path).await.unwrap();
        let mode = std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[tokio::test]
    async fn does_not_delete_a_non_socket_path() {
        let directory = private_dir();
        let path = directory.path().join("pclientd.sock");
        std::fs::write(&path, b"do not delete").unwrap();
        let error = bind(&path).await.unwrap_err();
        assert!(matches!(error, UnixTransportError::Io(_)));
        assert_eq!(std::fs::read(&path).unwrap(), b"do not delete");
    }

    #[tokio::test]
    async fn does_not_replace_a_running_listener() {
        let directory = private_dir();
        let path = directory.path().join("pclientd.sock");
        let listener = bind(&path).await.unwrap();
        assert!(matches!(bind(&path).await, Err(UnixTransportError::Io(_))));
        let client = connect(&path, effective_uid()).await;
        assert!(client.is_ok());
        assert!(accept(&listener, effective_uid()).await.is_ok());
    }

    #[tokio::test]
    async fn client_rejects_wrong_server_uid() {
        let directory = private_dir();
        let path = directory.path().join("pclientd.sock");
        let _listener = bind(&path).await.unwrap();
        assert!(matches!(
            connect(&path, effective_uid().wrapping_add(1)).await,
            Err(UnixTransportError::Unauthorized { .. })
        ));
    }

    #[tokio::test]
    async fn rejects_public_socket_directory() {
        let directory = private_dir();
        std::fs::set_permissions(directory.path(), PermissionsExt::from_mode(0o755)).unwrap();
        let path = directory.path().join("pclientd.sock");
        assert!(matches!(
            bind(&path).await,
            Err(UnixTransportError::UnsafeDirectory)
        ));
    }
}
