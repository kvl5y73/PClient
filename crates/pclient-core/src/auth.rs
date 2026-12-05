use std::fmt;

use base64::Engine;
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

/// A reference to a credential, not the credential itself.
///
/// Configuration files never contain passwords. The CLI resolves `env:` references; the
/// desktop app will resolve `keyring:` references in the user session and pass the value
/// to the daemon over authenticated IPC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthRef {
    Env(String),
    Keyring(String),
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CredentialError {
    #[error("authentication reference is empty")]
    Empty,

    #[error("authentication reference must start with 'env:' or 'keyring:'")]
    UnsupportedScheme,

    #[error("invalid environment variable name '{0}'")]
    InvalidEnvName(String),

    #[error("environment variable '{0}' is not set")]
    MissingEnv(String),

    #[error("environment variable '{0}' must contain 'username:password'")]
    InvalidEnvFormat(String),

    #[error("keyring credentials require the desktop app; use an env: reference with the CLI")]
    KeyringUnsupported,

    #[error("username must be 1-255 bytes and must not contain ':'")]
    InvalidUsername,

    #[error("password must be 1-255 bytes")]
    InvalidPassword,
}

impl AuthRef {
    pub fn parse(value: &str) -> Result<Self, CredentialError> {
        if value.is_empty() {
            return Err(CredentialError::Empty);
        }

        if let Some(name) = value.strip_prefix("env:") {
            if name.is_empty() {
                return Err(CredentialError::Empty);
            }
            if !is_valid_env_name(name) {
                return Err(CredentialError::InvalidEnvName(name.to_owned()));
            }
            return Ok(Self::Env(name.to_owned()));
        }

        if let Some(name) = value.strip_prefix("keyring:") {
            if name.is_empty() {
                return Err(CredentialError::Empty);
            }
            return Ok(Self::Keyring(name.to_owned()));
        }

        Err(CredentialError::UnsupportedScheme)
    }

    /// Resolve this reference for the current process.
    ///
    /// `env:` values use the form `username:password`. Since the first colon separates
    /// the fields, usernames may not contain a colon.
    pub fn resolve(&self) -> Result<Option<Credentials>, CredentialError> {
        match self {
            Self::Env(name) => {
                let value = Zeroizing::new(
                    std::env::var(name).map_err(|_| CredentialError::MissingEnv(name.clone()))?,
                );
                let (username, password) = value
                    .split_once(':')
                    .ok_or_else(|| CredentialError::InvalidEnvFormat(name.clone()))?;
                Credentials::new(username, password).map(Some)
            }
            Self::Keyring(_) => Err(CredentialError::KeyringUnsupported),
        }
    }
}

fn is_valid_env_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// A username/password pair held in memory for the lifetime of a connection.
///
/// The password is stored in a `SecretString` and is never included in `Debug` output.
#[derive(Clone)]
pub struct Credentials {
    username: Zeroizing<String>,
    password: SecretString,
}

impl Credentials {
    pub fn new(
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Result<Self, CredentialError> {
        let username = Zeroizing::new(username.into());
        let password = SecretString::from(password.into());

        if username.is_empty() || username.len() > 255 || username.contains(':') {
            return Err(CredentialError::InvalidUsername);
        }
        if password.expose_secret().is_empty() || password.expose_secret().len() > 255 {
            return Err(CredentialError::InvalidPassword);
        }

        Ok(Self { username, password })
    }

    pub fn username(&self) -> &str {
        &self.username
    }

    pub fn password(&self) -> &str {
        self.password.expose_secret()
    }

    /// Base64 of `username:password` for HTTP Basic proxy authentication.
    ///
    /// The intermediate and encoded strings are zeroized when dropped. The caller must
    /// avoid copying the returned value into a long-lived buffer.
    pub(crate) fn basic_token(&self) -> Zeroizing<String> {
        let raw = Zeroizing::new(format!("{}:{}", self.username(), self.password()));
        Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(raw.as_bytes()))
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("username", &"<redacted>")
            .field("password", &"<redacted>")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_env_reference() {
        assert_eq!(
            AuthRef::parse("env:MY_PROXY_SECRET").unwrap(),
            AuthRef::Env("MY_PROXY_SECRET".to_owned())
        );
    }

    #[test]
    fn rejects_bad_references() {
        assert_eq!(AuthRef::parse(""), Err(CredentialError::Empty));
        assert_eq!(
            AuthRef::parse("plaintext:secret"),
            Err(CredentialError::UnsupportedScheme)
        );
        assert_eq!(
            AuthRef::parse("env:1BAD"),
            Err(CredentialError::InvalidEnvName("1BAD".to_owned()))
        );
    }

    #[test]
    fn credentials_are_redacted() {
        let credentials = Credentials::new("alice", "hunter2").unwrap();
        let debug = format!("{credentials:?}");
        assert!(!debug.contains("alice"));
        assert!(!debug.contains("hunter2"));
        assert!(debug.contains("redacted"));
    }

    #[test]
    fn rejects_colon_in_username() {
        assert!(matches!(
            Credentials::new("a:b", "secret"),
            Err(CredentialError::InvalidUsername)
        ));
    }

    #[test]
    fn basic_token_encodes_username_and_password() {
        let credentials = Credentials::new("alice", "hunter2").unwrap();
        assert_eq!(credentials.basic_token().as_str(), "YWxpY2U6aHVudGVyMg==");
    }
}
