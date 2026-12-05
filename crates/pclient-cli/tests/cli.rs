use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;

/// A destination that stays open until the client closes it.
fn spawn_echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            thread::spawn(move || {
                let mut buffer = [0u8; 1024];
                loop {
                    match stream.read(&mut buffer) {
                        Ok(0) | Err(_) => break,
                        Ok(count) => {
                            if stream.write_all(&buffer[..count]).is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });

    addr
}

/// A minimal no-auth SOCKS5 proxy that records the requested authorities.
fn spawn_socks5() -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let requested = Arc::new(Mutex::new(Vec::new()));
    let requested_task = requested.clone();

    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let requested = requested_task.clone();
            thread::spawn(move || {
                let _ = handle_socks5(stream, requested);
            });
        }
    });

    (addr, requested)
}

fn handle_socks5(mut client: TcpStream, requested: Arc<Mutex<Vec<String>>>) -> std::io::Result<()> {
    let mut greeting = [0u8; 2];
    client.read_exact(&mut greeting)?;
    if greeting[0] != 5 {
        return Ok(());
    }
    let mut methods = vec![0u8; greeting[1] as usize];
    client.read_exact(&mut methods)?;
    if !methods.contains(&0) {
        client.write_all(&[5, 0xFF])?;
        return Ok(());
    }
    client.write_all(&[5, 0])?;

    let mut header = [0u8; 4];
    client.read_exact(&mut header)?;
    if header[..3] != [5, 1, 0] {
        return Ok(());
    }

    let host = match header[3] {
        1 => {
            let mut address = [0u8; 4];
            client.read_exact(&mut address)?;
            std::net::Ipv4Addr::from(address).to_string()
        }
        4 => {
            let mut address = [0u8; 16];
            client.read_exact(&mut address)?;
            std::net::Ipv6Addr::from(address).to_string()
        }
        3 => {
            let mut length = [0u8; 1];
            client.read_exact(&mut length)?;
            let mut name = vec![0u8; length[0] as usize];
            client.read_exact(&mut name)?;
            String::from_utf8_lossy(&name).into_owned()
        }
        _ => return Ok(()),
    };

    let mut port = [0u8; 2];
    client.read_exact(&mut port)?;
    let authority = format!("{host}:{}", u16::from_be_bytes(port));
    requested.lock().unwrap().push(authority.clone());

    let upstream = TcpStream::connect(&authority)?;
    client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])?;

    // Keep the tunnel open until the CLI closes it.
    let mut buffer = [0u8; 1024];
    while let Ok(count) = client.read(&mut buffer) {
        if count == 0 {
            break;
        }
    }
    let _ = upstream.shutdown(std::net::Shutdown::Both);
    Ok(())
}

fn write_config(directory: &Path, proxy_port: u16) -> PathBuf {
    let path = directory.join("pclient.toml");
    let contents = format!(
        r#"
version = 1
default_chain = "default"

[[chains]]
id = "default"
name = "CLI test"

[[chains.hops]]
protocol = "socks5"
host = "127.0.0.1"
port = {proxy_port}
timeout_ms = 3000
"#
    );
    std::fs::write(&path, contents).unwrap();
    path
}

#[test]
fn test_command_dials_through_the_configured_chain() {
    let echo = spawn_echo();
    let (proxy, requested) = spawn_socks5();
    let directory = tempfile::tempdir().unwrap();
    let config = write_config(directory.path(), proxy.port());
    let target = format!("127.0.0.1:{}", echo.port());

    let output = Command::new(env!("CARGO_BIN_EXE_pclient"))
        .arg("--config")
        .arg(&config)
        .arg("--json")
        .arg("test")
        .arg(&target)
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "pclient failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["chain"], "default");
    assert_eq!(report["target"], target);
    assert_eq!(report["steps"].as_array().unwrap().len(), 2);
    assert_eq!(requested.lock().unwrap().as_slice(), [target].as_slice());
}

#[test]
fn test_command_times_out_stalled_target_tls() {
    let echo = spawn_echo();
    // This test proxy completes CONNECT but deliberately never forwards TLS bytes.
    let (proxy, _) = spawn_socks5();
    let directory = tempfile::tempdir().unwrap();
    let config = write_config(directory.path(), proxy.port());
    let output = Command::new(env!("CARGO_BIN_EXE_pclient"))
        .arg("--config")
        .arg(config)
        .arg("test")
        .arg(echo.to_string())
        .arg("--tls")
        .arg("--timeout-ms")
        .arg("200")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("target TLS handshake timed out"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn validate_command_prints_the_resolved_chain() {
    let directory = tempfile::tempdir().unwrap();
    let config = write_config(directory.path(), 1080);

    let output = Command::new(env!("CARGO_BIN_EXE_pclient"))
        .arg("--config")
        .arg(&config)
        .arg("validate")
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "pclient failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("chain: default (CLI test)"));
    assert!(stdout.contains("socks5"));
    assert!(stdout.contains("configuration is valid"));
}

#[cfg(any(target_os = "linux", windows))]
async fn respond_to_status<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(mut stream: S) {
    use pclient_ipc::{Envelope, ProtectionState, Request, Response, Status};

    let request: Envelope<Request> = pclient_ipc::read_frame(&mut stream).await.unwrap();
    assert!(matches!(request.body, Request::GetStatus));
    let response = Response::Status(Status {
        state: ProtectionState::Disabled,
        chain_id: None,
        detail: Some("Protection unavailable".to_owned()),
    });
    pclient_ipc::write_frame(&mut stream, &Envelope::new(request.request_id, response))
        .await
        .unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_status_command_authenticates_and_prints_json() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let socket = dir.path().join("daemon.sock");
    let listener = pclient_ipc::unix::bind(&socket).await.unwrap();
    let server = tokio::spawn(async move {
        let (stream, _) = pclient_ipc::unix::accept(&listener, pclient_ipc::unix::effective_uid())
            .await
            .unwrap();
        respond_to_status(stream).await;
    });
    let output = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_pclient"))
            .arg("--json")
            .arg("daemon-status")
            .arg("--socket")
            .arg(socket)
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(response["state"], "disabled");
    server.await.unwrap();
}

#[cfg(windows)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_status_command_authenticates_and_prints_json() {
    let pipe = format!(r"\\.\pipe\pclient-cli-test-{}", std::process::id());
    let listener = pclient_ipc::windows::SingleUserServer::bind(&pipe).unwrap();
    let server = tokio::spawn(async move {
        let stream = listener.accept().await.unwrap();
        respond_to_status(stream).await;
    });
    let output = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_pclient"))
            .arg("--json")
            .arg("daemon-status")
            .arg("--pipe")
            .arg(pipe)
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(response["state"], "disabled");
    server.await.unwrap();
}
