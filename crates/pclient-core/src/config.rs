use std::collections::HashSet;
use std::fmt;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::auth::{AuthRef, CredentialError};
use crate::chain::{Chain, Hop};
use crate::target::{Host, Target};

pub const MAX_HOPS: usize = 8;
pub const DEFAULT_HOP_TIMEOUT_MS: u64 = 10_000;
pub const MAX_HOP_TIMEOUT_MS: u64 = 300_000;

/// Proxy protocol spoken to a single hop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Protocol {
    Socks5,
    Socks5Tls,
    HttpConnect,
    HttpsConnect,
}

impl Protocol {
    /// True when the transport to this hop is wrapped in TLS.
    pub fn requires_tls(self) -> bool {
        matches!(self, Self::Socks5Tls | Self::HttpsConnect)
    }

    /// True when the handshake is HTTP `CONNECT` rather than SOCKS5.
    pub fn is_http(self) -> bool {
        matches!(self, Self::HttpConnect | Self::HttpsConnect)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Socks5 => "socks5",
            Self::Socks5Tls => "socks5-tls",
            Self::HttpConnect => "http-connect",
            Self::HttpsConnect => "https-connect",
        }
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    #[default]
    LocalProxy,
    Tun,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Ipv6Mode {
    #[default]
    Tunnel,
    Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DnsMode {
    #[default]
    Dot,
    Doh,
    PlainTcp,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub version: u32,

    #[serde(default)]
    pub mode: Mode,

    #[serde(default)]
    pub auto_connect: bool,

    #[serde(default = "default_chain_id")]
    pub default_chain: String,

    #[serde(default)]
    pub protection: ProtectionConfig,

    #[serde(default)]
    pub dns: DnsConfig,

    #[serde(default)]
    pub chains: Vec<ChainConfig>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProtectionConfig {
    pub kill_switch: bool,
    pub allow_lan: bool,
    pub ipv6: Ipv6Mode,
    pub reconnect_initial_ms: u64,
    pub reconnect_max_ms: u64,
    pub reconnect_jitter: bool,
}

impl Default for ProtectionConfig {
    fn default() -> Self {
        Self {
            kill_switch: true,
            allow_lan: false,
            ipv6: Ipv6Mode::Tunnel,
            reconnect_initial_ms: 500,
            reconnect_max_ms: 30_000,
            reconnect_jitter: true,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct DnsConfig {
    pub mode: DnsMode,
    pub server: String,
    pub server_name: String,
    pub bootstrap: Vec<IpAddr>,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            mode: DnsMode::Dot,
            server: "1.1.1.1:853".to_owned(),
            server_name: "one.one.one.one".to_owned(),
            bootstrap: vec![
                "1.1.1.1".parse().expect("valid IPv4 literal"),
                "1.0.0.1".parse().expect("valid IPv4 literal"),
            ],
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ChainConfig {
    pub id: String,

    #[serde(default)]
    pub name: String,

    #[serde(default)]
    pub hops: Vec<HopConfig>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HopConfig {
    pub protocol: Protocol,
    pub host: String,
    pub port: u16,

    /// `env:NAME` or `keyring:ACCOUNT`. Never a password.
    #[serde(default)]
    pub auth_ref: Option<String>,

    #[serde(default)]
    pub tls_server_name: Option<String>,

    #[serde(default)]
    pub tls_ca_file: Option<PathBuf>,

    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("failed to read configuration: {0}")]
    Io(String),

    #[error("failed to parse configuration: {0}")]
    Parse(String),

    #[error("unsupported config version {0}; expected 1")]
    UnsupportedVersion(u32),

    #[error("no chains are defined")]
    NoChains,

    #[error("chain id '{0}' is invalid; use 1-64 characters from [A-Za-z0-9_-]")]
    InvalidChainId(String),

    #[error("duplicate chain id '{0}'")]
    DuplicateChainId(String),

    #[error("chain '{0}' does not exist")]
    ChainMissing(String),

    #[error("default chain '{0}' does not exist")]
    DefaultChainMissing(String),

    #[error("chain '{chain}' has no hops")]
    NoHops { chain: String },

    #[error("chain '{chain}' has {count} hops; the maximum is {max}")]
    TooManyHops {
        chain: String,
        count: usize,
        max: usize,
    },

    #[error("chain '{chain}' hop {hop}: {reason}")]
    Hop {
        chain: String,
        hop: usize,
        reason: String,
    },

    #[error("invalid protection settings: {0}")]
    Protection(String),

    #[error("invalid DNS settings: {0}")]
    Dns(String),
}

impl Config {
    pub fn load(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        let text = std::fs::read_to_string(path)
            .map_err(|error| ConfigError::Io(format!("{}: {error}", path.display())))?;
        let mut config = Self::parse(&text)?;

        // Paths in the config are relative to the file, not to the caller's working
        // directory. This matters when the desktop app launches the daemon elsewhere.
        let base = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        for chain in &mut config.chains {
            for hop in &mut chain.hops {
                if let Some(ca_file) = hop.tls_ca_file.take() {
                    hop.tls_ca_file = Some(if ca_file.is_absolute() {
                        ca_file
                    } else {
                        base.join(ca_file)
                    });
                }
            }
        }

        Ok(config)
    }

    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let config: Self =
            toml::from_str(text).map_err(|error| ConfigError::Parse(error.to_string()))?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.version != 1 {
            return Err(ConfigError::UnsupportedVersion(self.version));
        }
        if self.chains.is_empty() {
            return Err(ConfigError::NoChains);
        }

        let mut seen = HashSet::new();
        for chain in &self.chains {
            validate_chain_id(&chain.id)?;
            if !seen.insert(chain.id.as_str()) {
                return Err(ConfigError::DuplicateChainId(chain.id.clone()));
            }
        }

        if !self.chains.iter().any(|c| c.id == self.default_chain) {
            return Err(ConfigError::DefaultChainMissing(self.default_chain.clone()));
        }

        for chain in &self.chains {
            Chain::from_config(chain)?;
        }

        self.protection.validate()?;
        self.dns.validate()?;
        Ok(())
    }

    pub fn chain(&self, id: Option<&str>) -> Result<Chain, ConfigError> {
        let id = id.unwrap_or(&self.default_chain);
        let config = self
            .chains
            .iter()
            .find(|chain| chain.id == id)
            .ok_or_else(|| ConfigError::ChainMissing(id.to_owned()))?;
        Chain::from_config(config)
    }

    /// Non-fatal observations for the user. These never include credentials.
    pub fn warnings(&self) -> Vec<String> {
        let mut warnings = Vec::new();

        for chain in &self.chains {
            for (index, hop) in chain.hops.iter().enumerate() {
                let hop_number = index + 1;
                if hop.auth_ref.is_some() && !hop.protocol.requires_tls() {
                    warnings.push(format!(
                        "chain '{}' hop {hop_number} ({}): plaintext proxy authentication is not protected by TLS to this hop; intermediate proxies or network observers may see credentials",
                        chain.id, hop.protocol
                    ));
                }
                if index == 0 && matches!(Host::parse(&hop.host), Ok(Host::Domain(_))) {
                    warnings.push(format!(
                        "chain '{}' hop {hop_number}: '{}' is resolved by the local system resolver to reach the first proxy",
                        chain.id, hop.host
                    ));
                }
                if let Ok(host) = Host::parse(&hop.host) {
                    if host.is_loopback() {
                        let detail = if index == 0 {
                            "endpoint is loopback; only explicitly proxied connections use it"
                        } else {
                            "endpoint is loopback relative to the previous proxy, not this device"
                        };
                        warnings.push(format!("chain '{}' hop {hop_number}: {detail}", chain.id));
                    } else if host.is_private() {
                        warnings.push(format!(
                            "chain '{}' hop {hop_number}: endpoint is a private address",
                            chain.id
                        ));
                    }
                }
            }
        }

        if !self.protection.kill_switch {
            warnings.push(
                "kill switch is disabled in this configuration; traffic will not be blocked if the chain fails"
                    .to_owned(),
            );
        }
        if self.protection.allow_lan {
            warnings.push(
                "local network access is enabled; local hostnames and devices may be exposed"
                    .to_owned(),
            );
        }
        if self.dns.mode == DnsMode::PlainTcp {
            warnings.push(
                "plain DNS through the chain protects queries from the ISP but not from the exit proxy"
                    .to_owned(),
            );
        }
        if self.mode == Mode::LocalProxy {
            warnings.push(
                "mode = \"local-proxy\" is for CLI diagnostics; the installed service requires mode = \"tun\""
                    .to_owned(),
            );
        }
        if self.auto_connect {
            warnings.push(
                "auto_connect is reserved for a later release; the service connects only after an explicit request"
                    .to_owned(),
            );
        }

        warnings
    }
}

impl ProtectionConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if self.reconnect_initial_ms == 0 || self.reconnect_initial_ms > 600_000 {
            return Err(ConfigError::Protection(
                "reconnect_initial_ms must be between 1 and 600000".to_owned(),
            ));
        }
        if self.reconnect_max_ms < self.reconnect_initial_ms || self.reconnect_max_ms > 3_600_000 {
            return Err(ConfigError::Protection(
                "reconnect_max_ms must be at least reconnect_initial_ms and at most 3600000"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

impl DnsConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        Target::parse(&self.server)
            .map_err(|error| ConfigError::Dns(format!("server: {error}")))?;
        Host::parse(&self.server_name)
            .map_err(|error| ConfigError::Dns(format!("server_name: {error}")))?;

        if self.bootstrap.is_empty() {
            return Err(ConfigError::Dns(
                "at least one bootstrap resolver IP is required".to_owned(),
            ));
        }
        for address in &self.bootstrap {
            if address.is_unspecified() || address.is_multicast() {
                return Err(ConfigError::Dns(format!(
                    "bootstrap address {address} is not a unicast address"
                )));
            }
        }

        if self.mode != DnsMode::PlainTcp && self.server_name.is_empty() {
            return Err(ConfigError::Dns(
                "server_name is required for encrypted DNS".to_owned(),
            ));
        }
        Ok(())
    }
}

fn validate_chain_id(id: &str) -> Result<(), ConfigError> {
    if id.is_empty()
        || id.len() > 64
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err(ConfigError::InvalidChainId(id.to_owned()));
    }
    Ok(())
}

fn default_chain_id() -> String {
    "default".to_owned()
}

impl Chain {
    /// Validate and convert a configuration chain into the engine representation.
    pub fn from_config(config: &ChainConfig) -> Result<Self, ConfigError> {
        validate_chain_id(&config.id)?;

        if config.hops.is_empty() {
            return Err(ConfigError::NoHops {
                chain: config.id.clone(),
            });
        }
        if config.hops.len() > MAX_HOPS {
            return Err(ConfigError::TooManyHops {
                chain: config.id.clone(),
                count: config.hops.len(),
                max: MAX_HOPS,
            });
        }

        let mut hops = Vec::with_capacity(config.hops.len());
        for (index, hop) in config.hops.iter().enumerate() {
            hops.push(convert_hop(&config.id, index + 1, hop)?);
        }

        let chain = Self {
            id: config.id.clone(),
            name: if config.name.trim().is_empty() {
                config.id.clone()
            } else {
                config.name.clone()
            },
            hops,
        };
        chain.validate()?;
        Ok(chain)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.hops.is_empty() {
            return Err(ConfigError::NoHops {
                chain: self.id.clone(),
            });
        }
        if self.hops.len() > MAX_HOPS {
            return Err(ConfigError::TooManyHops {
                chain: self.id.clone(),
                count: self.hops.len(),
                max: MAX_HOPS,
            });
        }

        for (index, hop) in self.hops.iter().enumerate() {
            let hop_number = index + 1;
            hop.host
                .validate()
                .map_err(|error| hop_error(&self.id, hop_number, error.to_string()))?;
            if hop.port == 0 {
                return Err(hop_error(&self.id, hop_number, "port must be 1-65535"));
            }
            if hop.host.is_invalid_endpoint() {
                return Err(hop_error(
                    &self.id,
                    hop_number,
                    "endpoint is an unspecified, multicast or broadcast address",
                ));
            }
            if hop.timeout.is_zero() {
                return Err(hop_error(
                    &self.id,
                    hop_number,
                    "timeout must be greater than zero",
                ));
            }
            if hop.protocol.requires_tls() {
                if let Some(name) = &hop.tls_server_name {
                    Host::parse(name).map_err(|error| {
                        hop_error(
                            &self.id,
                            hop_number,
                            format!("invalid TLS server name '{name}': {error}"),
                        )
                    })?;
                }
            } else if hop.tls_server_name.is_some() || hop.tls_ca_file.is_some() {
                return Err(hop_error(
                    &self.id,
                    hop_number,
                    "TLS options are only valid for socks5-tls and https-connect hops",
                ));
            }
        }
        Ok(())
    }
}

fn convert_hop(chain: &str, number: usize, hop: &HopConfig) -> Result<Hop, ConfigError> {
    let host = Host::parse(&hop.host)
        .map_err(|error| hop_error(chain, number, format!("invalid host: {error}")))?;

    if hop.port == 0 {
        return Err(hop_error(chain, number, "port must be 1-65535"));
    }
    if host.is_invalid_endpoint() {
        return Err(hop_error(
            chain,
            number,
            "endpoint is an unspecified, multicast or broadcast address",
        ));
    }

    let auth = hop
        .auth_ref
        .as_deref()
        .map(AuthRef::parse)
        .transpose()
        .map_err(|error: CredentialError| hop_error(chain, number, error.to_string()))?;

    if hop.protocol.requires_tls() {
        let server_name = hop
            .tls_server_name
            .clone()
            .unwrap_or_else(|| host.to_host_string());
        Host::parse(&server_name).map_err(|error| {
            hop_error(
                chain,
                number,
                format!("invalid TLS server name '{server_name}': {error}"),
            )
        })?;
        if hop
            .tls_ca_file
            .as_ref()
            .is_some_and(|path| path.as_os_str().is_empty())
        {
            return Err(hop_error(chain, number, "tls_ca_file is empty"));
        }
    } else if hop.tls_server_name.is_some() || hop.tls_ca_file.is_some() {
        return Err(hop_error(
            chain,
            number,
            "TLS options are only valid for socks5-tls and https-connect hops",
        ));
    }

    let timeout_ms = hop.timeout_ms.unwrap_or(DEFAULT_HOP_TIMEOUT_MS);
    if timeout_ms == 0 || timeout_ms > MAX_HOP_TIMEOUT_MS {
        return Err(hop_error(
            chain,
            number,
            format!("timeout_ms must be 1-{MAX_HOP_TIMEOUT_MS}"),
        ));
    }

    Ok(Hop {
        protocol: hop.protocol,
        host,
        port: hop.port,
        auth,
        tls_server_name: hop.tls_server_name.clone(),
        tls_ca_file: hop.tls_ca_file.clone(),
        timeout: std::time::Duration::from_millis(timeout_ms),
    })
}

fn hop_error(chain: &str, hop: usize, reason: impl Into<String>) -> ConfigError {
    ConfigError::Hop {
        chain: chain.to_owned(),
        hop,
        reason: reason.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_config(hops: &str) -> String {
        format!(
            r#"
version = 1
default_chain = "default"

[[chains]]
id = "default"
name = "Default"

{hops}
"#
        )
    }

    #[test]
    fn parses_minimal_config() {
        let config = Config::parse(&minimal_config(
            r#"
[[chains.hops]]
protocol = "socks5"
host = "203.0.113.10"
port = 1080
"#,
        ))
        .unwrap();

        assert_eq!(config.version, 1);
        let chain = config.chain(None).unwrap();
        assert_eq!(chain.id, "default");
        assert_eq!(chain.hops.len(), 1);
        assert_eq!(chain.hops[0].protocol, Protocol::Socks5);
        assert_eq!(chain.hops[0].port, 1080);
        assert!(chain.hops[0].timeout > std::time::Duration::ZERO);
    }

    #[test]
    fn rejects_plaintext_password_field() {
        let error = Config::parse(&minimal_config(
            r#"
[[chains.hops]]
protocol = "socks5"
host = "203.0.113.10"
port = 1080
password = "hunter2"
"#,
        ))
        .unwrap_err();
        assert!(matches!(error, ConfigError::Parse(_)));
    }

    #[test]
    fn rejects_unknown_fields() {
        let error = Config::parse(
            r#"
version = 1
default_chain = "default"
surprise = true

[[chains]]
id = "default"
"#,
        )
        .unwrap_err();
        assert!(matches!(error, ConfigError::Parse(_)));
    }

    #[test]
    fn rejects_too_many_hops() {
        let mut hops = String::new();
        for _ in 0..9 {
            hops.push_str(
                r#"
[[chains.hops]]
protocol = "socks5"
host = "203.0.113.10"
port = 1080
"#,
            );
        }
        let error = Config::parse(&minimal_config(&hops)).unwrap_err();
        assert!(matches!(error, ConfigError::TooManyHops { .. }));
    }

    #[test]
    fn rejects_tls_options_on_plain_hop() {
        let error = Config::parse(&minimal_config(
            r#"
[[chains.hops]]
protocol = "socks5"
host = "203.0.113.10"
port = 1080
tls_server_name = "proxy.example"
"#,
        ))
        .unwrap_err();
        assert!(matches!(error, ConfigError::Hop { .. }));
    }

    #[test]
    fn rejects_unspecified_endpoint() {
        let error = Config::parse(&minimal_config(
            r#"
[[chains.hops]]
protocol = "socks5"
host = "0.0.0.0"
port = 1080
"#,
        ))
        .unwrap_err();
        assert!(matches!(error, ConfigError::Hop { .. }));
    }

    #[test]
    fn rejects_bad_auth_reference() {
        let error = Config::parse(&minimal_config(
            r#"
[[chains.hops]]
protocol = "socks5"
host = "203.0.113.10"
port = 1080
auth_ref = "hunter2"
"#,
        ))
        .unwrap_err();
        assert!(matches!(error, ConfigError::Hop { .. }));
    }

    #[test]
    fn accepts_keyring_reference() {
        let config = Config::parse(&minimal_config(
            r#"
[[chains.hops]]
protocol = "https-connect"
host = "proxy.example"
port = 443
auth_ref = "keyring:pclient/default/hop0"
"#,
        ))
        .unwrap();
        let chain = config.chain(None).unwrap();
        assert_eq!(
            chain.hops[0].auth,
            Some(AuthRef::Keyring("pclient/default/hop0".to_owned()))
        );
    }

    #[test]
    fn validates_default_chain_exists() {
        let error = Config::parse(
            r#"
version = 1
default_chain = "missing"

[[chains]]
id = "default"
[[chains.hops]]
protocol = "socks5"
host = "203.0.113.10"
port = 1080
"#,
        )
        .unwrap_err();
        assert!(matches!(error, ConfigError::DefaultChainMissing(_)));
    }

    #[test]
    fn resolves_relative_ca_paths_against_config_directory() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("pclient.toml");
        std::fs::write(
            &path,
            minimal_config(
                r#"
[[chains.hops]]
protocol = "https-connect"
host = "proxy.example"
port = 443
tls_ca_file = "certs/ca.pem"
"#,
            ),
        )
        .unwrap();

        let config = Config::load(&path).unwrap();
        let chain = config.chain(None).unwrap();
        assert_eq!(
            chain.hops[0].tls_ca_file,
            Some(directory.path().join("certs/ca.pem"))
        );
    }

    #[test]
    fn warnings_do_not_include_secrets() {
        let config = Config::parse(&minimal_config(
            r#"
[[chains.hops]]
protocol = "socks5"
host = "203.0.113.10"
port = 1080
auth_ref = "env:MY_SECRET"
"#,
        ))
        .unwrap();
        let warnings = config.warnings().join("\n");
        assert!(warnings.contains("plaintext"));
        assert!(!warnings.contains("MY_SECRET"));
    }

    #[test]
    fn warns_only_first_proxy_hostname_is_resolved_locally() {
        let config = Config::parse(&minimal_config(
            r#"
[[chains.hops]]
protocol = "socks5"
host = "first.example"
port = 1080

[[chains.hops]]
protocol = "socks5"
host = "second.example"
port = 1080
"#,
        ))
        .unwrap();
        let warnings = config.warnings().join("\n");
        assert!(warnings.contains("first.example"));
        assert!(!warnings.contains("second.example"));
    }

    #[test]
    fn warns_about_loopback_in_later_hops() {
        let config = Config::parse(&minimal_config(
            r#"
[[chains.hops]]
protocol = "socks5"
host = "203.0.113.10"
port = 1080

[[chains.hops]]
protocol = "socks5"
host = "127.0.0.1"
port = 9050
"#,
        ))
        .unwrap();
        assert!(
            config
                .warnings()
                .join("\n")
                .contains("relative to the previous proxy")
        );
    }
}
