use std::fmt;
use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

use crate::auth::Credentials;
use crate::target::{Host, Target, TargetError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyCode {
    Succeeded,
    GeneralFailure,
    NotAllowed,
    NetworkUnreachable,
    HostUnreachable,
    ConnectionRefused,
    TtlExpired,
    CommandNotSupported,
    AddressTypeNotSupported,
    Unknown(u8),
}

impl From<u8> for ReplyCode {
    fn from(code: u8) -> Self {
        match code {
            0 => Self::Succeeded,
            1 => Self::GeneralFailure,
            2 => Self::NotAllowed,
            3 => Self::NetworkUnreachable,
            4 => Self::HostUnreachable,
            5 => Self::ConnectionRefused,
            6 => Self::TtlExpired,
            7 => Self::CommandNotSupported,
            8 => Self::AddressTypeNotSupported,
            other => Self::Unknown(other),
        }
    }
}

impl fmt::Display for ReplyCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Succeeded => f.write_str("succeeded"),
            Self::GeneralFailure => f.write_str("general server failure"),
            Self::NotAllowed => f.write_str("connection not allowed by ruleset"),
            Self::NetworkUnreachable => f.write_str("network unreachable"),
            Self::HostUnreachable => f.write_str("host unreachable"),
            Self::ConnectionRefused => f.write_str("connection refused"),
            Self::TtlExpired => f.write_str("TTL expired"),
            Self::CommandNotSupported => f.write_str("command not supported"),
            Self::AddressTypeNotSupported => f.write_str("address type not supported"),
            Self::Unknown(code) => write!(f, "unknown reply code {code}"),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Socks5Error {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("invalid target: {0}")]
    Target(#[from] TargetError),

    #[error("server replied with SOCKS version {0}, expected 5")]
    UnexpectedVersion(u8),

    #[error("server selected authentication method {0:#04x}, which was not offered")]
    UnexpectedMethod(u8),

    #[error("server rejected all offered authentication methods")]
    NoAcceptableAuth,

    #[error("username/password authentication was rejected")]
    AuthRejected,

    #[error("authentication reply had version {0}, expected 1")]
    BadAuthVersion(u8),

    #[error("CONNECT reply had reserved byte {0}, expected 0")]
    BadReserved(u8),

    #[error("CONNECT failed: {0}")]
    Reply(ReplyCode),

    #[error("server returned unsupported address type {0}")]
    UnsupportedAddressType(u8),

    #[error("domain name is too long for SOCKS5 ({0} bytes, maximum 255)")]
    DomainTooLong(usize),
}

/// Perform a SOCKS5 `CONNECT` handshake over an existing byte stream.
pub async fn connect<S>(
    stream: &mut S,
    target: &Target,
    credentials: Option<&Credentials>,
) -> Result<(), Socks5Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    target.validate()?;
    let method = if credentials.is_some() { 0x02 } else { 0x00 };

    // Greeting: version 5, one method.
    stream.write_all(&[0x05, 0x01, method]).await?;
    stream.flush().await?;

    let mut selection = [0u8; 2];
    stream.read_exact(&mut selection).await?;
    if selection[0] != 0x05 {
        return Err(Socks5Error::UnexpectedVersion(selection[0]));
    }

    match (selection[1], credentials) {
        (0x00, None) => {}
        (0x02, Some(credentials)) => authenticate(stream, credentials).await?,
        (0xFF, _) => return Err(Socks5Error::NoAcceptableAuth),
        (method, _) => return Err(Socks5Error::UnexpectedMethod(method)),
    }

    connect_request(stream, target).await
}

async fn authenticate<S>(stream: &mut S, credentials: &Credentials) -> Result<(), Socks5Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let username = credentials.username().as_bytes();
    let password = credentials.password().as_bytes();

    // The buffer contains the password; wipe it when it is dropped.
    let mut request = Zeroizing::new(Vec::with_capacity(3 + username.len() + password.len()));
    request.push(0x01);
    request.push(username.len() as u8);
    request.extend_from_slice(username);
    request.push(password.len() as u8);
    request.extend_from_slice(password);

    stream.write_all(request.as_slice()).await?;
    stream.flush().await?;

    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).await?;
    if reply[0] != 0x01 {
        return Err(Socks5Error::BadAuthVersion(reply[0]));
    }
    if reply[1] != 0x00 {
        return Err(Socks5Error::AuthRejected);
    }
    Ok(())
}

async fn connect_request<S>(stream: &mut S, target: &Target) -> Result<(), Socks5Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut request = Vec::with_capacity(262);
    request.extend_from_slice(&[0x05, 0x01, 0x00]);

    match &target.host {
        Host::Ip(std::net::IpAddr::V4(address)) => {
            request.push(0x01);
            request.extend_from_slice(&address.octets());
        }
        Host::Ip(std::net::IpAddr::V6(address)) => {
            request.push(0x04);
            request.extend_from_slice(&address.octets());
        }
        Host::Domain(name) => {
            let bytes = name.as_bytes();
            if bytes.len() > 255 {
                return Err(Socks5Error::DomainTooLong(bytes.len()));
            }
            request.push(0x03);
            request.push(bytes.len() as u8);
            request.extend_from_slice(bytes);
        }
    }
    request.extend_from_slice(&target.port.to_be_bytes());

    stream.write_all(&request).await?;
    stream.flush().await?;

    let mut header = [0u8; 4];
    stream.read_exact(&mut header).await?;
    if header[0] != 0x05 {
        return Err(Socks5Error::UnexpectedVersion(header[0]));
    }
    if header[2] != 0x00 {
        return Err(Socks5Error::BadReserved(header[2]));
    }

    // Consume the bound address even when the reply is an error, so the stream is left
    // at a message boundary. The caller drops the stream on error anyway.
    match header[3] {
        0x01 => {
            let mut address = [0u8; 4];
            stream.read_exact(&mut address).await?;
        }
        0x04 => {
            let mut address = [0u8; 16];
            stream.read_exact(&mut address).await?;
        }
        0x03 => {
            let mut length = [0u8; 1];
            stream.read_exact(&mut length).await?;
            let mut address = vec![0u8; length[0] as usize];
            stream.read_exact(&mut address).await?;
        }
        other => return Err(Socks5Error::UnsupportedAddressType(other)),
    }

    let mut port = [0u8; 2];
    stream.read_exact(&mut port).await?;

    let reply = ReplyCode::from(header[1]);
    if reply != ReplyCode::Succeeded {
        return Err(Socks5Error::Reply(reply));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::duplex;

    #[tokio::test]
    async fn rejects_invalid_target_before_greeting() {
        let (mut client, mut server) = duplex(1024);
        let target = Target {
            host: Host::Domain("invalid name".to_owned()),
            port: 443,
        };
        assert!(matches!(
            connect(&mut client, &target, None).await,
            Err(Socks5Error::Target(_))
        ));
        drop(client);
        let mut byte = [0u8; 1];
        assert_eq!(server.read(&mut byte).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn connects_with_domain_target() {
        let (mut client, mut server) = duplex(4096);
        let server_task = tokio::spawn(async move {
            let mut greeting = [0u8; 3];
            server.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            server.write_all(&[5, 0]).await.unwrap();

            let mut header = [0u8; 4];
            server.read_exact(&mut header).await.unwrap();
            assert_eq!(header, [5, 1, 0, 3]);

            let mut length = [0u8; 1];
            server.read_exact(&mut length).await.unwrap();
            let mut host = vec![0u8; length[0] as usize];
            server.read_exact(&mut host).await.unwrap();
            assert_eq!(&host, b"example.com");

            let mut port = [0u8; 2];
            server.read_exact(&mut port).await.unwrap();
            assert_eq!(u16::from_be_bytes(port), 443);

            server
                .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        });

        let target = Target::parse("example.com:443").unwrap();
        connect(&mut client, &target, None).await.unwrap();
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn connects_with_ipv4_target() {
        let (mut client, mut server) = duplex(4096);
        let server_task = tokio::spawn(async move {
            let mut greeting = [0u8; 3];
            server.read_exact(&mut greeting).await.unwrap();
            server.write_all(&[5, 0]).await.unwrap();

            let mut header = [0u8; 4];
            server.read_exact(&mut header).await.unwrap();
            assert_eq!(header, [5, 1, 0, 1]);
            let mut address = [0u8; 4];
            server.read_exact(&mut address).await.unwrap();
            assert_eq!(address, [203, 0, 113, 7]);
            let mut port = [0u8; 2];
            server.read_exact(&mut port).await.unwrap();
            assert_eq!(u16::from_be_bytes(port), 80);

            server
                .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        });

        let target = Target::parse("203.0.113.7:80").unwrap();
        connect(&mut client, &target, None).await.unwrap();
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn authenticates_with_username_and_password() {
        let (mut client, mut server) = duplex(4096);
        let server_task = tokio::spawn(async move {
            let mut greeting = [0u8; 3];
            server.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 2]);
            server.write_all(&[5, 2]).await.unwrap();

            let mut auth_header = [0u8; 2];
            server.read_exact(&mut auth_header).await.unwrap();
            assert_eq!(auth_header, [1, 5]);
            let mut username = [0u8; 5];
            server.read_exact(&mut username).await.unwrap();
            assert_eq!(&username, b"alice");
            let mut length = [0u8; 1];
            server.read_exact(&mut length).await.unwrap();
            assert_eq!(length[0], 7);
            let mut password = [0u8; 7];
            server.read_exact(&mut password).await.unwrap();
            assert_eq!(&password, b"hunter2");
            server.write_all(&[1, 0]).await.unwrap();

            let mut request = [0u8; 4];
            server.read_exact(&mut request).await.unwrap();
            server
                .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        });

        let credentials = Credentials::new("alice", "hunter2").unwrap();
        let target = Target::parse("example.com:443").unwrap();
        connect(&mut client, &target, Some(&credentials))
            .await
            .unwrap();
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn reports_auth_rejection() {
        let (mut client, mut server) = duplex(4096);
        let server_task = tokio::spawn(async move {
            let mut greeting = [0u8; 3];
            server.read_exact(&mut greeting).await.unwrap();
            server.write_all(&[5, 2]).await.unwrap();
            let mut auth_header = [0u8; 2];
            server.read_exact(&mut auth_header).await.unwrap();
            let mut username = vec![0u8; auth_header[1] as usize];
            server.read_exact(&mut username).await.unwrap();
            let mut length = [0u8; 1];
            server.read_exact(&mut length).await.unwrap();
            let mut password = vec![0u8; length[0] as usize];
            server.read_exact(&mut password).await.unwrap();
            server.write_all(&[1, 1]).await.unwrap();
        });

        let credentials = Credentials::new("alice", "wrong").unwrap();
        let target = Target::parse("example.com:443").unwrap();
        let error = connect(&mut client, &target, Some(&credentials))
            .await
            .unwrap_err();
        assert!(matches!(error, Socks5Error::AuthRejected));
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn reports_connect_reply_error() {
        let (mut client, mut server) = duplex(4096);
        let server_task = tokio::spawn(async move {
            let mut greeting = [0u8; 3];
            server.read_exact(&mut greeting).await.unwrap();
            server.write_all(&[5, 0]).await.unwrap();
            let mut request = [0u8; 4];
            server.read_exact(&mut request).await.unwrap();
            // IPv4 address plus port.
            let mut rest = [0u8; 6];
            server.read_exact(&mut rest).await.unwrap();
            server
                .write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
        });

        let target = Target::parse("203.0.113.7:80").unwrap();
        let error = connect(&mut client, &target, None).await.unwrap_err();
        assert!(matches!(
            error,
            Socks5Error::Reply(ReplyCode::ConnectionRefused)
        ));
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn rejects_unexpected_version() {
        let (mut client, mut server) = duplex(4096);
        let server_task = tokio::spawn(async move {
            let mut greeting = [0u8; 3];
            server.read_exact(&mut greeting).await.unwrap();
            server.write_all(&[4, 0]).await.unwrap();
        });

        let target = Target::parse("example.com:443").unwrap();
        let error = connect(&mut client, &target, None).await.unwrap_err();
        assert!(matches!(error, Socks5Error::UnexpectedVersion(4)));
        server_task.await.unwrap();
    }

    #[test]
    fn maps_reply_codes() {
        assert_eq!(ReplyCode::from(0), ReplyCode::Succeeded);
        assert_eq!(ReplyCode::from(5), ReplyCode::ConnectionRefused);
        assert_eq!(ReplyCode::from(99), ReplyCode::Unknown(99));
    }
}
