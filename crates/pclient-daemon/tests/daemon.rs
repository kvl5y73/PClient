#![cfg(target_os = "linux")]

use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::process::{Child, Command, Stdio};

use pclient_ipc::{Envelope, ErrorCode, ProtectionState, Request, Response, unix};

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn request(path: &std::path::Path, body: Request) -> Response {
    let (mut stream, _) = unix::connect(path, unix::effective_uid()).await.unwrap();
    pclient_ipc::write_frame(&mut stream, &Envelope::new(9, body))
        .await
        .unwrap();
    let result: Envelope<Response> = pclient_ipc::read_frame(&mut stream).await.unwrap();
    assert_eq!(result.request_id, 9);
    result.body
}

#[tokio::test]
async fn real_daemon_authenticates_and_reports_unavailable_protection() {
    if unix::effective_uid() == 0 {
        // The preview intentionally refuses to run as root.
        return;
    }
    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let socket = dir.path().join("daemon.sock");
    let child = Command::new(env!("CARGO_BIN_EXE_pclientd"))
        .arg("--socket")
        .arg(&socket)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut child = ChildGuard(child);
    let stderr = child.0.stderr.take().unwrap();
    let mut line = String::new();
    BufReader::new(stderr).read_line(&mut line).unwrap();
    assert!(line.contains("no device protection"), "{line}");

    assert!(matches!(
        request(&socket, Request::GetStatus).await,
        Response::Status(status) if status.state == ProtectionState::Disabled
    ));
    assert!(matches!(
        request(&socket, Request::Connect { chain_id: None }).await,
        Response::Error {
            code: ErrorCode::NotImplemented,
            ..
        }
    ));
}
