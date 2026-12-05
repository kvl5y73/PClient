use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, bail};
use etherparse::{NetSlice, SlicedPacket, TransportSlice};
use futures::{Sink, SinkExt, Stream, StreamExt};
use pclient_core::{ChainDialer, Host, Ipv6Mode, Target};
use tokio::task::JoinSet;
use tun_rs::AsyncDevice;

use crate::platform::{MTU, Network};
use crate::resolver::SharedResolver;

const MAX_TCP: usize = 128;
const MAX_UDP_DNS: usize = 16;
const PORT_DNS: u16 = 53;
const FLOW_LIFETIME: Duration = Duration::from_secs(2 * 60 * 60);

type Flow = (SocketAddr, SocketAddr);
type Flows = Mutex<HashSet<Flow>>;

pub async fn run(
    network: Network,
    dialer: Arc<ChainDialer>,
    dns: SharedResolver,
    ipv6: Ipv6Mode,
) -> anyhow::Result<()> {
    let (stack, runner, udp, tcp) = netstack_smoltcp::StackBuilder::default()
        .enable_tcp(true)
        .enable_udp(true)
        .mtu(usize::from(MTU))
        .stack_buffer_size(128)
        .tcp_buffer_size(128)
        .udp_buffer_size(32)
        .tcp_recv_buffer_size(32 * 1024)
        .tcp_send_buffer_size(32 * 1024)
        .build()?;
    let (sink, source) = stack.split();
    let flows = Flows::default();
    let device = &network.device;
    tokio::select! {
        result = from_tun(device, sink, &flows, ipv6) => result,
        result = to_tun(device, source) => result,
        result = runner.context("TCP stack runner missing")? => {
            result?;
            bail!("TCP stack runner stopped");
        }
        result = tcp_flows(tcp.context("TCP stack listener missing")?, &flows, dialer, dns.clone()) => result,
        result = dns_packets(udp.context("UDP stack listener missing")?, dns) => result,
    }
}

async fn from_tun(
    device: &AsyncDevice,
    mut sink: impl Sink<Vec<u8>, Error = std::io::Error> + Unpin,
    flows: &Flows,
    ipv6: Ipv6Mode,
) -> anyhow::Result<()> {
    let mut buffer = vec![0; usize::from(MTU)];
    loop {
        let count = device.recv(&mut buffer).await?;
        if count == 0 {
            bail!("tunnel device closed");
        }
        let packet = &buffer[..count];
        if accept_packet(packet, flows, ipv6) {
            sink.send(packet.to_vec()).await?;
        }
    }
}

fn accept_packet(packet: &[u8], flows: &Flows, ipv6: Ipv6Mode) -> bool {
    let Ok(sliced) = SlicedPacket::from_ip(packet) else {
        return false;
    };
    let (source, destination) = match sliced.net {
        Some(NetSlice::Ipv4(ip)) if !ip.is_payload_fragmented() => (
            ip.header().source_addr().into(),
            ip.header().destination_addr().into(),
        ),
        Some(NetSlice::Ipv6(ip)) if ip.extensions().is_empty() => (
            ip.header().source_addr().into(),
            ip.header().destination_addr().into(),
        ),
        _ => return false,
    };
    match sliced.transport {
        Some(TransportSlice::Udp(udp)) => udp.destination_port() == PORT_DNS,
        Some(TransportSlice::Tcp(tcp)) => {
            if packet[0] >> 4 == 6 && ipv6 == Ipv6Mode::Block && tcp.destination_port() != PORT_DNS
            {
                return false;
            }
            let flow = (
                SocketAddr::new(source, tcp.source_port()),
                SocketAddr::new(destination, tcp.destination_port()),
            );
            let mut slots = flows.lock().expect("flow table poisoned");
            if tcp.syn() && !tcp.ack() {
                // The netstack allocates on SYN, so cap here, before allocation, and
                // let its own TCP retransmission timers handle duplicate SYNs.
                return slots.len() < MAX_TCP && slots.insert(flow);
            }
            slots.contains(&flow)
        }
        _ => false,
    }
}

async fn to_tun(
    device: &AsyncDevice,
    mut source: impl Stream<Item = std::io::Result<Vec<u8>>> + Unpin,
) -> anyhow::Result<()> {
    while let Some(packet) = source.next().await {
        let packet = packet?;
        if device.send(&packet).await? != packet.len() {
            bail!("short tunnel packet write");
        }
    }
    bail!("tunnel packet stream closed")
}

async fn tcp_flows(
    mut tcp: netstack_smoltcp::TcpListener,
    flows: &Flows,
    dialer: Arc<ChainDialer>,
    dns: SharedResolver,
) -> anyhow::Result<()> {
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                let flow = result?;
                flows.lock().expect("flow table poisoned").remove(&flow);
            }
            connection = tcp.next() => {
                let (mut stream, source, destination) = connection.context("TCP listener closed")?;
                let dialer = dialer.clone();
                let dns = dns.clone();
                tasks.spawn(async move {
                    let _ = tokio::time::timeout(FLOW_LIFETIME, async {
                        if destination.port() == PORT_DNS {
                            return dns.tcp(stream).await;
                        }
                        let target = Target::new(Host::Ip(destination.ip()), destination.port())?;
                        let mut outcome = dialer.dial(&target).await?;
                        tokio::io::copy_bidirectional(&mut stream, &mut outcome.stream).await?;
                        Ok(())
                    }).await;
                    (source, destination)
                });
            }
        }
    }
}

async fn dns_packets(
    udp: netstack_smoltcp::UdpSocket,
    resolver: SharedResolver,
) -> anyhow::Result<()> {
    let (mut input, mut output) = udp.split();
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(response) = result? {
                    output.send(response).await?;
                }
            }
            packet = input.next() => {
                let (wire, source, destination) = packet.context("DNS packet stream closed")?;
                if destination.port() == PORT_DNS && tasks.len() < MAX_UDP_DNS {
                    let resolver = resolver.clone();
                    tasks.spawn(async move {
                        resolver.udp(&wire).await.ok().map(|response| (response, destination, source))
                    });
                }
            }
        }
    }
}
