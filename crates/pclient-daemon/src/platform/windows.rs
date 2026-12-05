mod wfp;

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::windows::io::AsRawSocket;
use std::ptr::null;

use anyhow::{Context, ensure};
use tokio::net::TcpSocket;
use tun_rs::{AsyncDevice, DeviceBuilder};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceLuidToGuid, CreateIpForwardEntry2, DNS_INTERFACE_SETTINGS,
    DNS_INTERFACE_SETTINGS_VERSION1, DNS_SETTING_IPV6, DNS_SETTING_NAMESERVER,
    DeleteIpForwardEntry2, GetBestRoute2, InitializeIpForwardEntry, SetInterfaceDnsSettings,
};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0, IP_UNICAST_IF, IPPROTO_IP,
    SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_INET, WSAGetLastError, setsockopt,
};

use super::{MTU, TUN_IPV4, TUN_IPV6};
pub use wfp::Firewall;

pub type TunnelId = u64;

pub struct Network {
    // Routes are removed before the adapter closes. They only refer to this Wintun.
    _routes: Routes,
    pub device: AsyncDevice,
    pub id: TunnelId,
    entry_interface: u32,
}

impl Network {
    pub fn open(endpoint: SocketAddr) -> anyhow::Result<Self> {
        let entry = socket_address(endpoint.ip());
        let mut best_route = Default::default();
        let mut best_source = SOCKADDR_INET::default();
        // SAFETY: valid addresses and two initialized output structures, using all interfaces.
        win32(unsafe {
            GetBestRoute2(
                null(),
                0,
                null(),
                &entry,
                0,
                &mut best_route,
                &mut best_source,
            )
        })
        .context("finding the physical route to hop 1")?;
        ensure!(
            best_route.InterfaceIndex != 0,
            "hop 1 has no physical interface"
        );
        let dll = std::env::current_exe()?.with_file_name("wintun.dll");
        ensure!(
            dll.is_file(),
            "install the official wintun.dll next to the service executable"
        );
        let device = DeviceBuilder::new()
            .name(format!("PClient {:08x}", rand::random::<u32>()))
            .wintun_file(
                dll.to_str()
                    .context("Wintun path is not Unicode")?
                    .to_owned(),
            )
            .metric(5)
            .mtu(MTU)
            .ipv4(TUN_IPV4, 32, None)
            .ipv6(TUN_IPV6, 128)
            .build_async()
            .context("creating the Wintun adapter")?;
        let luid = device.if_luid()?;
        // SAFETY: NET_LUID provides a scalar Value view of its bitfield.
        let id = unsafe { luid.Value };
        let dns_v4 = Ipv4Addr::new(198, 18, 0, 53);
        let dns_v6 = Ipv6Addr::new(0xfd7b, 0x8b6f, 0x22f3, 0, 0, 0, 0, 53);
        let mut routes = Routes(Vec::new());
        for (destination, size) in [
            (Ipv4Addr::UNSPECIFIED.into(), 1),
            (Ipv4Addr::new(128, 0, 0, 0).into(), 1),
            (Ipv6Addr::UNSPECIFIED.into(), 1),
            (Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0).into(), 1),
            (dns_v4.into(), 32),
            (dns_v6.into(), 128),
        ] {
            let mut route = Default::default();
            // SAFETY: InitializeIpForwardEntry initializes the supplied route structure.
            unsafe { InitializeIpForwardEntry(&mut route) };
            route.InterfaceLuid = luid;
            route.DestinationPrefix.Prefix = socket_address(destination);
            route.DestinationPrefix.PrefixLength = size;
            route.NextHop = match destination {
                IpAddr::V4(_) => socket_address(Ipv4Addr::UNSPECIFIED.into()),
                IpAddr::V6(_) => socket_address(Ipv6Addr::UNSPECIFIED.into()),
            };
            route.Metric = 0;
            // SAFETY: the row is initialized and describes an on-link Wintun route.
            win32(unsafe { CreateIpForwardEntry2(&route) }).context("creating a Wintun route")?;
            routes.0.push(route);
        }
        let mut guid = windows_sys::core::GUID::default();
        // SAFETY: `luid` came from Wintun and `guid` is writable.
        win32(unsafe { ConvertInterfaceLuidToGuid(&luid, &mut guid) })?;
        set_dns(guid, dns_v4.into())?;
        set_dns(guid, dns_v6.into())?;
        Ok(Self {
            _routes: routes,
            device,
            id,
            entry_interface: best_route.InterfaceIndex,
        })
    }

    pub fn proxy_socket_setup(&self) -> impl Fn(&TcpSocket) -> io::Result<()> + use<> {
        let interface = self.entry_interface.to_be();
        move |socket| {
            // SAFETY: this is a live Winsock TCP socket. IP_UNICAST_IF uses a
            // four-byte IPv4 interface index in network byte order.
            let result = unsafe {
                setsockopt(
                    socket.as_raw_socket() as usize,
                    IPPROTO_IP,
                    IP_UNICAST_IF,
                    (&interface as *const u32).cast(),
                    4,
                )
            };
            if result != 0 {
                // SAFETY: WSAGetLastError reads the calling thread's socket error.
                return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
            }
            Ok(())
        }
    }
}

struct Routes(Vec<windows_sys::Win32::NetworkManagement::IpHelper::MIB_IPFORWARD_ROW2>);

impl Drop for Routes {
    fn drop(&mut self) {
        for row in &self.0 {
            // SAFETY: these are copies of the rows we successfully created.
            unsafe { DeleteIpForwardEntry2(row) };
        }
    }
}

fn set_dns(guid: windows_sys::core::GUID, address: IpAddr) -> anyhow::Result<()> {
    let mut address_text: Vec<u16> = address.to_string().encode_utf16().chain([0]).collect();
    let settings = DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1,
        Flags: u64::from(
            DNS_SETTING_NAMESERVER
                | if address.is_ipv6() {
                    DNS_SETTING_IPV6
                } else {
                    0
                },
        ),
        NameServer: address_text.as_mut_ptr(),
        ..Default::default()
    };
    // SAFETY: the nameserver string and settings live through the call.
    win32(unsafe { SetInterfaceDnsSettings(guid, &settings) }).context("configuring Wintun DNS")
}

fn socket_address(address: IpAddr) -> SOCKADDR_INET {
    match address {
        IpAddr::V4(ip) => SOCKADDR_INET {
            Ipv4: SOCKADDR_IN {
                sin_family: AF_INET,
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(ip.octets()),
                    },
                },
                ..Default::default()
            },
        },
        IpAddr::V6(ip) => SOCKADDR_INET {
            Ipv6: SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 { Byte: ip.octets() },
                },
                ..Default::default()
            },
        },
    }
}

fn win32(result: u32) -> io::Result<()> {
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(result as i32))
    }
}
