use std::fmt::Write as _;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::{Context, bail, ensure};
use pclient_core::Ipv6Mode;
use serde_json::Value;
use tokio::net::TcpSocket;
use tun_rs::{AsyncDevice, DeviceBuilder};

use super::{MTU, TUN_IPV4, TUN_IPV6};

const NFT: &str = "/usr/sbin/nft";
const IP: &str = "/usr/sbin/ip";
const MARK: u32 = 0x5043_4c01;
const TABLE: &str = "33887";
const PRIORITY: &str = "80";
const ROUTE_PROTOCOL: &str = "79";
const GUARD: &str = "pclient_guard";
const FAMILIES: [&str; 2] = ["-4", "-6"];

pub type TunnelId = u32;

pub struct Firewall {
    expected: Option<Value>,
}

impl Firewall {
    pub fn new() -> anyhow::Result<Self> {
        ensure!(
            Path::new(NFT).is_file() && Path::new(IP).is_file(),
            "install nftables and iproute2"
        );
        Ok(Self { expected: None })
    }

    pub fn armed(&self) -> anyhow::Result<bool> {
        let tables = json(NFT, &["-j", "list", "tables"])?;
        Ok(entries(&tables, "nftables")?
            .iter()
            .any(|entry| entry["table"]["family"] == "inet" && entry["table"]["name"] == GUARD))
    }

    /// Replace exactly our own table, in one kernel transaction. No generic
    /// established-connection exception can keep older direct sockets open.
    pub fn apply(
        &mut self,
        endpoint: Option<SocketAddr>,
        tunnel: Option<TunnelId>,
        ipv6: Ipv6Mode,
    ) -> anyhow::Result<()> {
        let mut rules = format!(
            "destroy table inet {GUARD}\n\
             add table inet {GUARD}\n\
             add chain inet {GUARD} output {{ type filter hook output priority 100; policy drop; }}\n\
             add chain inet {GUARD} forward {{ type filter hook forward priority 100; policy drop; }}\n\
             add rule inet {GUARD} output oifname \"lo\" accept\n\
             add rule inet {GUARD} output ip daddr 255.255.255.255 udp sport 68 udp dport 67 accept\n\
             add rule inet {GUARD} output ip6 daddr ff02::1:2 udp sport 546 udp dport 547 accept\n\
             add rule inet {GUARD} output ip6 hoplimit 255 \
                 icmpv6 type {{ nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert }} accept\n"
        );
        if let Some(index) = tunnel {
            let tcp_family = if ipv6 == Ipv6Mode::Block {
                "meta nfproto ipv4 "
            } else {
                ""
            };
            writeln!(
                rules,
                "add rule inet {GUARD} output oif {index} {tcp_family}meta l4proto tcp accept"
            )?;
            writeln!(
                rules,
                "add rule inet {GUARD} output oif {index} udp dport 53 accept"
            )?;
            if ipv6 == Ipv6Mode::Block {
                writeln!(
                    rules,
                    "add rule inet {GUARD} output oif {index} tcp dport 53 accept"
                )?;
            }
        }
        if let Some(address) = endpoint {
            let family = if address.is_ipv4() { "ip" } else { "ip6" };
            writeln!(
                rules,
                "add rule inet {GUARD} output meta mark {MARK:#x} {family} daddr {} tcp dport {} accept",
                address.ip(),
                address.port()
            )?;
        }
        nft_transaction(&rules)?;
        self.expected = Some(inspect_guard()?);
        Ok(())
    }

    pub fn verify(&self) -> anyhow::Result<()> {
        ensure!(
            self.expected.as_ref() == Some(&inspect_guard()?),
            "the installed nftables policy changed"
        );
        Ok(())
    }

    pub fn disarm(&mut self) -> anyhow::Result<()> {
        // Stale policy rules can remain after SIGKILL, but are inert without the TUN.
        // Remove our exact rules before restoring direct connectivity.
        for family in FAMILIES {
            update_rule(family, false)?;
        }
        nft_transaction(&format!("destroy table inet {GUARD}\n"))?;
        self.expected = None;
        Ok(())
    }
}

pub struct Network {
    pub device: AsyncDevice,
    pub id: TunnelId,
}

impl Network {
    pub fn open(_endpoint: SocketAddr) -> anyhow::Result<Self> {
        // Ask the kernel for a fresh interface; never attach to an existing named TUN.
        let device = DeviceBuilder::new()
            .name("pclient%d")
            .mtu(MTU)
            .ipv4(TUN_IPV4, 32, None)
            .ipv6(TUN_IPV6, 128)
            .build_async()
            .context("creating a TUN interface")?;
        let name = device.name()?;
        let id = device.if_index()?;
        for family in FAMILIES {
            let routes: Value = json(IP, &[family, "-j", "route", "show", "table", "all"])?;
            ensure!(
                routes
                    .as_array()
                    .context("invalid route list")?
                    .iter()
                    .all(|route| {
                        route["table"].as_str() != Some(TABLE)
                            && route["table"].as_u64() != TABLE.parse().ok()
                    }),
                "routing table {TABLE} is already in use"
            );
            run(
                IP,
                &[
                    family,
                    "route",
                    "add",
                    "table",
                    TABLE,
                    "default",
                    "dev",
                    &name,
                    "protocol",
                    ROUTE_PROTOCOL,
                ],
            )?;
            update_rule(family, true)?;
        }
        Ok(Self { device, id })
    }

    pub fn proxy_socket_setup(&self) -> fn(&TcpSocket) -> io::Result<()> {
        configure_proxy_socket
    }
}

fn configure_proxy_socket(socket: &TcpSocket) -> io::Result<()> {
    // SAFETY: the fd belongs to a live TCP socket; MARK is a u32 as expected by SO_MARK.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MARK,
            (&MARK as *const u32).cast(),
            std::mem::size_of::<u32>() as libc::socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn update_rule(family: &str, enable: bool) -> anyhow::Result<()> {
    let rules = json(IP, &[family, "-j", "rule", "show"])?;
    let rules = rules
        .as_array()
        .context("invalid policy routing rule list")?;
    let mark = format!("{MARK:#x}");
    let ours = rules.iter().any(|rule| {
        rule["priority"].as_u64() == PRIORITY.parse().ok()
            && rule["table"].as_str() == Some(TABLE)
            && rule["fwmark"].as_str() == Some(mark.as_str())
            && rule["protocol"].as_str() == Some(ROUTE_PROTOCOL)
            && rule.get("not").is_some()
    });
    if enable && !ours {
        ensure!(
            rules
                .iter()
                .all(|rule| rule["priority"].as_u64() != PRIORITY.parse().ok()),
            "policy routing priority {PRIORITY} is already in use"
        );
    }
    if enable != ours {
        run(
            IP,
            &[
                family,
                "rule",
                if enable { "add" } else { "del" },
                "pref",
                PRIORITY,
                "not",
                "fwmark",
                &mark,
                "table",
                TABLE,
                "protocol",
                ROUTE_PROTOCOL,
            ],
        )?;
    }
    Ok(())
}

fn inspect_guard() -> anyhow::Result<Value> {
    json(NFT, &["-j", "list", "table", "inet", GUARD])
}

fn entries<'a>(value: &'a Value, field: &str) -> anyhow::Result<&'a Vec<Value>> {
    value[field].as_array().context("invalid nftables response")
}

fn json(program: &str, args: &[&str]) -> anyhow::Result<Value> {
    Ok(serde_json::from_slice(&run(program, args)?)?)
}

fn run(program: &str, args: &[&str]) -> anyhow::Result<Vec<u8>> {
    let result = Command::new(program)
        .env_clear()
        .args(args)
        .output()
        .with_context(|| format!("running {program}"))?;
    if !result.status.success() {
        bail!(
            "{program} {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&result.stderr).trim()
        );
    }
    Ok(result.stdout)
}

fn nft_transaction(rules: &str) -> anyhow::Result<()> {
    let mut child = Command::new(NFT)
        .env_clear()
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("starting nftables transaction")?;
    let written = child
        .stdin
        .take()
        .context("opening nftables input")?
        .write_all(rules.as_bytes());
    let result = child.wait_with_output()?;
    ensure!(
        result.status.success(),
        "nftables rejected the transaction: {}",
        String::from_utf8_lossy(&result.stderr).trim()
    );
    written?;
    Ok(())
}
