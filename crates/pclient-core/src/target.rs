use std::fmt;
use std::net::IpAddr;

/// A host name or IP address that has passed syntax validation.
///
/// Domain names are kept in their original case; DNS is case-insensitive, and preserving
/// the input makes CLI output easier to match with the user's configuration.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Host {
    Domain(String),
    Ip(IpAddr),
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HostError {
    #[error("host is empty")]
    Empty,

    #[error("host contains a colon; bracket IPv6 addresses as [addr]:port")]
    BareIpv6,

    #[error("host contains non-ASCII characters; use its punycode form")]
    NonAscii,

    #[error("invalid host name '{host}': {reason}")]
    InvalidDomain { host: String, reason: String },
}

impl Host {
    /// Parse an IP literal or a DNS host name.
    ///
    /// Brackets around an IP literal are accepted for convenience in configuration files.
    /// A single trailing dot is stripped.
    pub fn parse(input: &str) -> Result<Self, HostError> {
        let input = input.trim();
        if input.is_empty() {
            return Err(HostError::Empty);
        }

        if let Some(inner) = input
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
        {
            if let Ok(ip) = inner.parse::<IpAddr>() {
                return Ok(Host::Ip(ip));
            }
            return Err(HostError::InvalidDomain {
                host: input.to_owned(),
                reason: "unexpected brackets around a non-IP host".to_owned(),
            });
        }

        if let Ok(ip) = input.parse::<IpAddr>() {
            return Ok(Host::Ip(ip));
        }

        if input.contains(':') {
            return Err(HostError::BareIpv6);
        }

        validate_domain(input)
    }

    /// Re-check a host that was constructed directly rather than parsed.
    pub fn validate(&self) -> Result<(), HostError> {
        match self {
            Host::Domain(name) => validate_domain(name).map(|_| ()),
            Host::Ip(_) => Ok(()),
        }
    }

    /// The host without brackets. Suitable for DNS names and TLS server names.
    pub fn to_host_string(&self) -> String {
        match self {
            Host::Domain(name) => name.clone(),
            Host::Ip(ip) => ip.to_string(),
        }
    }

    /// `host:port`, with IPv6 literals bracketed.
    pub fn authority(&self, port: u16) -> String {
        match self {
            Host::Domain(name) => format!("{name}:{port}"),
            Host::Ip(IpAddr::V4(ip)) => format!("{ip}:{port}"),
            Host::Ip(IpAddr::V6(ip)) => format!("[{ip}]:{port}"),
        }
    }

    pub fn is_loopback(&self) -> bool {
        match self {
            Host::Ip(ip) => ip.is_loopback(),
            Host::Domain(name) => {
                name.eq_ignore_ascii_case("localhost")
                    || name.to_ascii_lowercase().ends_with(".localhost")
            }
        }
    }

    pub fn is_private(&self) -> bool {
        match self {
            Host::Ip(IpAddr::V4(ip)) => ip.is_private(),
            Host::Ip(IpAddr::V6(ip)) => ip.is_unique_local() || ip.is_unicast_link_local(),
            Host::Domain(_) => false,
        }
    }

    pub fn is_unspecified(&self) -> bool {
        matches!(self, Host::Ip(ip) if ip.is_unspecified())
    }

    pub fn is_multicast(&self) -> bool {
        matches!(self, Host::Ip(ip) if ip.is_multicast())
    }

    pub fn is_broadcast(&self) -> bool {
        matches!(self, Host::Ip(IpAddr::V4(ip)) if *ip == std::net::Ipv4Addr::BROADCAST)
    }

    /// Reject endpoints that cannot be a real proxy server destination.
    pub fn is_invalid_endpoint(&self) -> bool {
        self.is_unspecified() || self.is_multicast() || self.is_broadcast()
    }
}

impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Host::Domain(name) => f.write_str(name),
            Host::Ip(ip) => write!(f, "{ip}"),
        }
    }
}

fn validate_domain(input: &str) -> Result<Host, HostError> {
    if !input.is_ascii() {
        return Err(HostError::NonAscii);
    }

    let name = input.strip_suffix('.').unwrap_or(input);
    if name.is_empty() {
        return Err(HostError::Empty);
    }
    if name.len() > 253 {
        return Err(HostError::InvalidDomain {
            host: input.to_owned(),
            reason: format!("name is {} bytes, maximum is 253", name.len()),
        });
    }

    for label in name.split('.') {
        if label.is_empty() {
            return Err(HostError::InvalidDomain {
                host: input.to_owned(),
                reason: "empty label".to_owned(),
            });
        }
        if label.len() > 63 {
            return Err(HostError::InvalidDomain {
                host: input.to_owned(),
                reason: format!("label '{label}' is longer than 63 bytes"),
            });
        }
        let bytes = label.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return Err(HostError::InvalidDomain {
                host: input.to_owned(),
                reason: format!("label '{label}' must start and end with a letter or digit"),
            });
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return Err(HostError::InvalidDomain {
                host: input.to_owned(),
                reason: format!("label '{label}' contains an unsupported character"),
            });
        }
    }

    Ok(Host::Domain(name.to_owned()))
}

/// A destination in `host:port` form. The hostname is preserved so that the final proxy
/// can resolve it, rather than leaking the name to the local resolver.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Target {
    pub host: Host,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TargetError {
    #[error("target is empty")]
    Empty,

    #[error("target '{0}' is missing a port; use host:port or [v6]:port")]
    MissingPort(String),

    #[error("target '{0}' has an invalid port (must be 1-65535)")]
    InvalidPort(String),

    #[error("target '{0}' has an unclosed '['")]
    UnclosedBracket(String),

    #[error("target '{0}' is missing a port after ']'")]
    MissingBracketPort(String),

    #[error(transparent)]
    Host(#[from] HostError),
}

impl Target {
    pub fn parse(input: &str) -> Result<Self, TargetError> {
        let input = input.trim();
        if input.is_empty() {
            return Err(TargetError::Empty);
        }

        if let Some(rest) = input.strip_prefix('[') {
            let (host, after) = rest
                .split_once(']')
                .ok_or_else(|| TargetError::UnclosedBracket(input.to_owned()))?;
            let port = after
                .strip_prefix(':')
                .ok_or_else(|| TargetError::MissingBracketPort(input.to_owned()))?;
            let host = Host::parse(host)?;
            let port = parse_port(port, input)?;
            return Ok(Self { host, port });
        }

        let (host, port) = input
            .rsplit_once(':')
            .ok_or_else(|| TargetError::MissingPort(input.to_owned()))?;

        if host.contains(':') {
            return Err(TargetError::Host(HostError::BareIpv6));
        }

        let host = Host::parse(host)?;
        let port = parse_port(port, input)?;
        Ok(Self { host, port })
    }

    pub fn new(host: Host, port: u16) -> Result<Self, TargetError> {
        let target = Self { host, port };
        target.validate()?;
        Ok(target)
    }

    /// Validate even targets constructed directly through the public fields.
    pub fn validate(&self) -> Result<(), TargetError> {
        if self.port == 0 {
            return Err(TargetError::InvalidPort(self.host.authority(self.port)));
        }
        self.host.validate()?;
        Ok(())
    }

    /// `host:port`, with IPv6 literals bracketed. Used in HTTP `CONNECT` requests.
    pub fn authority(&self) -> String {
        self.host.authority(self.port)
    }

    pub fn host_string(&self) -> String {
        self.host.to_host_string()
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.authority())
    }
}

fn parse_port(input: &str, whole: &str) -> Result<u16, TargetError> {
    match input.parse::<u16>() {
        Ok(0) | Err(_) => Err(TargetError::InvalidPort(whole.to_owned())),
        Ok(port) => Ok(port),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn parses_ipv4_target() {
        let target = Target::parse("203.0.113.7:443").unwrap();
        assert_eq!(
            target.host,
            Host::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)))
        );
        assert_eq!(target.port, 443);
        assert_eq!(target.authority(), "203.0.113.7:443");
    }

    #[test]
    fn parses_domain_target_and_preserves_name() {
        let target = Target::parse("Example.COM:8443").unwrap();
        assert_eq!(target.host, Host::Domain("Example.COM".to_owned()));
        assert_eq!(target.authority(), "Example.COM:8443");
    }

    #[test]
    fn parses_bracketed_ipv6_target() {
        let target = Target::parse("[2001:db8::1]:1080").unwrap();
        assert_eq!(
            target.host,
            Host::Ip(IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap()))
        );
        assert_eq!(target.authority(), "[2001:db8::1]:1080");
    }

    #[test]
    fn rejects_bare_ipv6() {
        assert!(matches!(
            Target::parse("2001:db8::1"),
            Err(TargetError::Host(HostError::BareIpv6))
        ));
    }

    #[test]
    fn rejects_missing_or_zero_port() {
        assert!(matches!(
            Target::parse("example.com"),
            Err(TargetError::MissingPort(_))
        ));
        assert!(matches!(
            Target::parse("example.com:0"),
            Err(TargetError::InvalidPort(_))
        ));
        assert!(matches!(
            Target::parse("example.com:70000"),
            Err(TargetError::InvalidPort(_))
        ));
    }

    #[test]
    fn rejects_bad_domains() {
        assert!(matches!(
            Host::parse("-bad.example"),
            Err(HostError::InvalidDomain { .. })
        ));
        assert!(matches!(
            Host::parse("bad..example"),
            Err(HostError::InvalidDomain { .. })
        ));
        assert!(matches!(
            Host::parse("bad_host.example"),
            Err(HostError::InvalidDomain { .. })
        ));
        assert!(matches!(
            Host::parse("exämple.com"),
            Err(HostError::NonAscii)
        ));
    }

    #[test]
    fn strips_single_trailing_dot() {
        assert_eq!(
            Host::parse("example.com.").unwrap(),
            Host::Domain("example.com".to_owned())
        );
    }

    #[test]
    fn classifies_special_addresses() {
        assert!(Host::parse("127.0.0.1").unwrap().is_loopback());
        assert!(Host::parse("::1").unwrap().is_loopback());
        assert!(Host::parse("localhost").unwrap().is_loopback());
        assert!(Host::parse("0.0.0.0").unwrap().is_invalid_endpoint());
        assert!(Host::parse("224.0.0.1").unwrap().is_invalid_endpoint());
    }
}
