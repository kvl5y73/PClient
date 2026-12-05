//! Core proxy-chain engine for PClient.
//!
//! This crate contains the protocols, configuration model and chain dialer. It performs
//! no privileged OS operations: no TUN, no firewall, no route changes. That boundary is
//! deliberate, so the riskiest protocol logic can be tested without privileges and moved
//! into a separate process later if the threat model requires it.

pub mod auth;
pub mod chain;
pub mod config;
pub mod dns;
pub mod error;
pub mod protocols;
pub mod target;

pub use auth::{AuthRef, Credentials};
pub use chain::{Chain, ChainDialer, DialOutcome, DialReport, Hop, Step, StepKind};
pub use config::{
    ChainConfig, Config, DnsConfig, DnsMode, HopConfig, Ipv6Mode, Mode, ProtectionConfig, Protocol,
};
pub use error::Error;
pub use protocols::util::{AsyncStream, BoxStream};
pub use target::{Host, Target};
