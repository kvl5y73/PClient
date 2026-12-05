mod common;

use std::time::Duration;

use pclient_core::dns::{DnsError, DnsOverTls};
use pclient_core::protocols::socks5::ReplyCode;
use pclient_core::{Chain, ChainDialer, Credentials, Error, Hop, Host, Protocol, Target};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

use common::{
    make_tls_fixture, spawn_echo, spawn_http, spawn_http_failing, spawn_https, spawn_socks5,
    spawn_socks5_tls, timeout, write_ca_file,
};

fn hop(protocol: Protocol, addr: std::net::SocketAddr) -> Hop {
    Hop {
        protocol,
        host: Host::Ip(addr.ip()),
        port: addr.port(),
        auth: None,
        tls_server_name: None,
        tls_ca_file: None,
        timeout: timeout(),
    }
}

fn chain(hops: Vec<Hop>) -> Chain {
    Chain {
        id: "test".to_owned(),
        name: "Test chain".to_owned(),
        hops,
    }
}

fn dialer(chain: Chain) -> ChainDialer {
    ChainDialer::new(chain).expect("valid chain")
}

async fn round_trip(dialer: &ChainDialer, target: &Target, payload: &[u8]) {
    let mut outcome = dialer.dial(target).await.expect("dial through chain");
    outcome.stream.write_all(payload).await.unwrap();
    outcome.stream.flush().await.unwrap();

    let mut received = vec![0u8; payload.len()];
    outcome.stream.read_exact(&mut received).await.unwrap();
    assert_eq!(received, payload);
}

/// Accept connections but never speak a proxy protocol, to exercise timeouts.
async fn silent_proxy() -> (
    std::net::SocketAddr,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = oneshot::channel::<()>();

    let handle = tokio::spawn(async move {
        let mut stop_rx = stop_rx;
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    if let Ok((stream, _)) = accepted {
                        tokio::spawn(async move {
                            let _stream = stream;
                            tokio::time::sleep(Duration::from_secs(60)).await;
                        });
                    }
                }
            }
        }
    });

    (addr, stop_tx, handle)
}

#[tokio::test]
async fn chains_two_socks5_proxies_and_round_trips() {
    let echo = spawn_echo().await;
    let second = spawn_socks5(None).await;
    let first = spawn_socks5(None).await;

    let dialer = dialer(chain(vec![
        hop(Protocol::Socks5, first.addr),
        hop(Protocol::Socks5, second.addr),
    ]));
    let target = Target::parse(&echo.addr.to_string()).unwrap();
    round_trip(&dialer, &target, b"through two hops").await;

    // The first hop must only know the second proxy, and the second hop must see the
    // final destination. If the client resolved or connected directly, this fails.
    assert_eq!(first.requested(), vec![second.addr.to_string()]);
    assert_eq!(second.requested(), vec![echo.addr.to_string()]);
}

#[tokio::test]
async fn chains_http_connect_then_socks5() {
    let echo = spawn_echo().await;
    let second = spawn_socks5(None).await;
    let first = spawn_http(None).await;

    let dialer = dialer(chain(vec![
        hop(Protocol::HttpConnect, first.addr),
        hop(Protocol::Socks5, second.addr),
    ]));
    let target = Target::parse(&echo.addr.to_string()).unwrap();
    round_trip(&dialer, &target, b"mixed protocols").await;

    assert_eq!(first.requested(), vec![second.addr.to_string()]);
    assert_eq!(second.requested(), vec![echo.addr.to_string()]);
}

#[tokio::test]
async fn preserves_hostname_for_the_final_hop() {
    let echo = spawn_echo().await;
    let proxy = spawn_http(None).await;

    let dialer = dialer(chain(vec![hop(Protocol::HttpConnect, proxy.addr)]));
    let target = Target::parse(&format!("localhost:{}", echo.addr.port())).unwrap();
    round_trip(&dialer, &target, b"no local DNS").await;

    assert_eq!(
        proxy.requested(),
        vec![format!("localhost:{}", echo.addr.port())]
    );
}

#[tokio::test]
async fn preserves_hostname_through_socks5() {
    let echo = spawn_echo().await;
    let proxy = spawn_socks5(None).await;

    let dialer = dialer(chain(vec![hop(Protocol::Socks5, proxy.addr)]));
    let target = Target::parse(&format!("localhost:{}", echo.addr.port())).unwrap();
    round_trip(&dialer, &target, b"domain name in request").await;

    assert_eq!(
        proxy.requested(),
        vec![format!("localhost:{}", echo.addr.port())]
    );
}

#[tokio::test]
async fn authenticates_to_socks5_with_resolved_credentials() {
    let echo = spawn_echo().await;
    let proxy = spawn_socks5(Some(("alice".to_owned(), "hunter2".to_owned()))).await;

    let credentials = Credentials::new("alice", "hunter2").unwrap();
    let dialer = ChainDialer::with_credentials(
        chain(vec![hop(Protocol::Socks5, proxy.addr)]),
        vec![Some(credentials)],
    )
    .unwrap();

    let target = Target::parse(&echo.addr.to_string()).unwrap();
    round_trip(&dialer, &target, b"authenticated").await;
}

#[tokio::test]
async fn authenticates_to_http_connect_with_resolved_credentials() {
    let echo = spawn_echo().await;
    let proxy = spawn_http(Some(("alice".to_owned(), "hunter2".to_owned()))).await;

    let credentials = Credentials::new("alice", "hunter2").unwrap();
    let dialer = ChainDialer::with_credentials(
        chain(vec![hop(Protocol::HttpConnect, proxy.addr)]),
        vec![Some(credentials)],
    )
    .unwrap();

    let target = Target::parse(&echo.addr.to_string()).unwrap();
    round_trip(&dialer, &target, b"authenticated").await;
}

#[tokio::test]
async fn wrong_socks5_password_is_rejected() {
    let echo = spawn_echo().await;
    let proxy = spawn_socks5(Some(("alice".to_owned(), "hunter2".to_owned()))).await;

    let credentials = Credentials::new("alice", "wrong").unwrap();
    let dialer = ChainDialer::with_credentials(
        chain(vec![hop(Protocol::Socks5, proxy.addr)]),
        vec![Some(credentials)],
    )
    .unwrap();

    let target = Target::parse(&echo.addr.to_string()).unwrap();
    let error = dialer.dial(&target).await.err().expect("dial should fail");
    assert!(
        matches!(
            error,
            Error::Socks5 {
                hop: 1,
                source: pclient_core::protocols::socks5::Socks5Error::AuthRejected
            }
        ),
        "unexpected error: {error}"
    );
}

#[tokio::test]
async fn fails_when_a_later_hop_is_unreachable() {
    let echo = spawn_echo().await;
    let first = spawn_socks5(None).await;

    // Bind then drop to get a port that is (almost certainly) closed.
    let closed = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap()
    };

    let dialer = dialer(chain(vec![
        hop(Protocol::Socks5, first.addr),
        hop(Protocol::Socks5, closed),
    ]));
    let target = Target::parse(&echo.addr.to_string()).unwrap();
    let error = dialer.dial(&target).await.err().expect("dial should fail");

    assert!(
        matches!(
            error,
            Error::Socks5 {
                hop: 1,
                source: pclient_core::protocols::socks5::Socks5Error::Reply(
                    ReplyCode::ConnectionRefused
                )
            }
        ),
        "unexpected error: {error}"
    );
}

#[tokio::test]
async fn propagates_http_connect_failure_status() {
    let echo = spawn_echo().await;
    let proxy = spawn_http_failing(403).await;

    let dialer = dialer(chain(vec![hop(Protocol::HttpConnect, proxy.addr)]));
    let target = Target::parse(&echo.addr.to_string()).unwrap();
    let error = dialer.dial(&target).await.err().expect("dial should fail");
    assert!(
        matches!(
            error,
            Error::HttpConnect {
                hop: 1,
                source: pclient_core::protocols::http_connect::HttpConnectError::Status(403)
            }
        ),
        "unexpected error: {error}"
    );
}

#[tokio::test]
async fn dials_through_tls_wrapped_socks5_hop() {
    let echo = spawn_echo().await;
    let fixture = make_tls_fixture();
    let proxy = spawn_socks5_tls(None, fixture.server_config).await;

    let directory = tempfile::tempdir().unwrap();
    let ca_file = write_ca_file(directory.path(), &fixture.ca_pem);

    let mut tls_hop = hop(Protocol::Socks5Tls, proxy.addr);
    tls_hop.tls_server_name = Some("localhost".to_owned());
    tls_hop.tls_ca_file = Some(ca_file);

    let dialer = dialer(chain(vec![tls_hop]));
    let target = Target::parse(&echo.addr.to_string()).unwrap();
    round_trip(&dialer, &target, b"tls to hop").await;
}

#[tokio::test]
async fn dials_through_tls_wrapped_https_connect_hop() {
    let echo = spawn_echo().await;
    let fixture = make_tls_fixture();
    let proxy = spawn_https(None, fixture.server_config).await;

    let directory = tempfile::tempdir().unwrap();
    let ca_file = write_ca_file(directory.path(), &fixture.ca_pem);

    let mut tls_hop = hop(Protocol::HttpsConnect, proxy.addr);
    tls_hop.tls_server_name = Some("localhost".to_owned());
    tls_hop.tls_ca_file = Some(ca_file);

    let dialer = dialer(chain(vec![tls_hop]));
    let target = Target::parse(&echo.addr.to_string()).unwrap();
    round_trip(&dialer, &target, b"https connect").await;
}

#[tokio::test]
async fn rejects_untrusted_tls_hop_certificate() {
    let fixture = make_tls_fixture();
    let proxy = spawn_socks5_tls(None, fixture.server_config).await;

    let mut tls_hop = hop(Protocol::Socks5Tls, proxy.addr);
    tls_hop.tls_server_name = Some("localhost".to_owned());
    // Deliberately no CA file: the self-signed test CA must not be trusted.
    let dialer = dialer(chain(vec![tls_hop]));

    let target = Target::parse("127.0.0.1:9").unwrap();
    let error = dialer.dial(&target).await.err().expect("dial should fail");
    assert!(
        matches!(error, Error::Tls { hop: 1, .. }),
        "unexpected error: {error}"
    );
}

#[tokio::test]
async fn enforces_the_overall_timeout() {
    let (addr, stop_tx, handle) = silent_proxy().await;

    let dialer =
        dialer(chain(vec![hop(Protocol::Socks5, addr)])).with_timeout(Duration::from_millis(200));
    let target = Target::parse("example.com:443").unwrap();
    let error = dialer.dial(&target).await.err().expect("dial should fail");
    assert!(
        matches!(error, Error::Timeout(_)),
        "unexpected error: {error}"
    );

    let _ = stop_tx.send(());
    handle.await.unwrap();
}

#[tokio::test]
async fn enforces_a_per_hop_timeout() {
    let (addr, stop_tx, handle) = silent_proxy().await;

    let mut slow_hop = hop(Protocol::Socks5, addr);
    slow_hop.timeout = Duration::from_millis(100);

    // The overall timeout is clamped to at least ten seconds, so this can only fail on
    // the per-hop timeout.
    let dialer = dialer(chain(vec![slow_hop]));
    let target = Target::parse("example.com:443").unwrap();
    let error = dialer.dial(&target).await.err().expect("dial should fail");
    assert!(
        matches!(error, Error::HopTimeout { hop: 1, .. }),
        "unexpected error: {error}"
    );

    let _ = stop_tx.send(());
    handle.await.unwrap();
}

#[tokio::test]
async fn validates_credentials_count_against_hops() {
    let proxy = spawn_socks5(None).await;
    let error = ChainDialer::with_credentials(
        chain(vec![
            hop(Protocol::Socks5, proxy.addr),
            hop(Protocol::Socks5, proxy.addr),
        ]),
        vec![None],
    )
    .err()
    .expect("mismatched credentials should fail");
    assert!(matches!(error, Error::InvalidChain(_)));
}

fn dns_query() -> Vec<u8> {
    vec![
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 7, b'e', b'x', b'a', b'm', b'p',
        b'l', b'e', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1,
    ]
}

async fn spawn_dot_server(
    config: std::sync::Arc<rustls::ServerConfig>,
    wrong_id: bool,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let mut stream = tokio_rustls::TlsAcceptor::from(config)
            .accept(socket)
            .await
            .unwrap();
        let mut prefix = [0u8; 2];
        stream.read_exact(&mut prefix).await.unwrap();
        let mut query = vec![0; u16::from_be_bytes(prefix) as usize];
        stream.read_exact(&mut query).await.unwrap();
        let mut response = query.clone();
        response[2] |= 0x80;
        if wrong_id {
            response[0] ^= 1;
        }
        stream
            .write_all(&(response.len() as u16).to_be_bytes())
            .await
            .unwrap();
        stream.write_all(&response).await.unwrap();
        stream.flush().await.unwrap();
        query
    });
    (address, task)
}

#[tokio::test]
async fn dns_over_tls_uses_the_proxy_chain() {
    let fixture = make_tls_fixture();
    let (resolver, task) = spawn_dot_server(fixture.server_config, false).await;
    let proxy = spawn_socks5(None).await;
    let directory = tempfile::tempdir().unwrap();
    let ca_file = write_ca_file(directory.path(), &fixture.ca_pem);
    let transport = DnsOverTls::new(
        dialer(chain(vec![hop(Protocol::Socks5, proxy.addr)])),
        Target::parse(&resolver.to_string()).unwrap(),
        "localhost",
        Some(&ca_file),
        Duration::from_secs(5),
    )
    .unwrap();
    let query = dns_query();
    let response = transport.query(&query).await.unwrap();
    assert_eq!(&response[..2], &query[..2]);
    assert_ne!(response[2] & 0x80, 0);
    assert_eq!(task.await.unwrap(), query);
    assert_eq!(proxy.requested(), vec![resolver.to_string()]);
}

#[tokio::test]
async fn dns_over_tls_rejects_mismatched_response_id() {
    let fixture = make_tls_fixture();
    let (resolver, task) = spawn_dot_server(fixture.server_config, true).await;
    let proxy = spawn_socks5(None).await;
    let directory = tempfile::tempdir().unwrap();
    let ca_file = write_ca_file(directory.path(), &fixture.ca_pem);
    let transport = DnsOverTls::new(
        dialer(chain(vec![hop(Protocol::Socks5, proxy.addr)])),
        Target::parse(&resolver.to_string()).unwrap(),
        "localhost",
        Some(&ca_file),
        Duration::from_secs(5),
    )
    .unwrap();
    assert!(matches!(
        transport.query(&dns_query()).await,
        Err(DnsError::InvalidResponse("transaction ID does not match"))
    ));
    task.await.unwrap();
}

#[tokio::test]
async fn dns_over_tls_times_out_when_proxy_stalls() {
    let (addr, stop_tx, handle) = silent_proxy().await;
    let transport = DnsOverTls::new(
        dialer(chain(vec![hop(Protocol::Socks5, addr)])),
        Target::parse("203.0.113.1:853").unwrap(),
        "resolver.example",
        None,
        Duration::from_millis(100),
    )
    .unwrap();
    assert!(matches!(
        transport.query(&dns_query()).await,
        Err(DnsError::Timeout(_))
    ));
    let _ = stop_tx.send(());
    handle.await.unwrap();
}

#[tokio::test]
async fn dns_over_tls_rejects_untrusted_resolver_certificate() {
    let fixture = make_tls_fixture();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let resolver = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        tokio_rustls::TlsAcceptor::from(fixture.server_config)
            .accept(socket)
            .await
            .is_err()
    });
    let proxy = spawn_socks5(None).await;
    let transport = DnsOverTls::new(
        dialer(chain(vec![hop(Protocol::Socks5, proxy.addr)])),
        Target::parse(&resolver.to_string()).unwrap(),
        "localhost",
        None,
        Duration::from_secs(5),
    )
    .unwrap();
    assert!(matches!(
        transport.query(&dns_query()).await,
        Err(DnsError::Tls(_))
    ));
    assert!(server.await.unwrap());
    assert_eq!(proxy.requested(), vec![resolver.to_string()]);
}
