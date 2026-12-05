use std::net::{Ipv4Addr, Ipv6Addr};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "linux")]
pub use linux::*;
#[cfg(windows)]
pub use windows::*;

pub const MTU: u16 = 1500;
const TUN_IPV4: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
const TUN_IPV6: Ipv6Addr = Ipv6Addr::new(0xfd7b, 0x8b6f, 0x22f3, 0, 0, 0, 0, 1);
