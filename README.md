# PClient

PClient is a Rust desktop proxy-chain client with a fail-closed, system-wide traffic
guard. A privileged background service owns the TUN device, the userspace TCP/IP stack,
encrypted DNS and the kernel firewall. The Tauri desktop app is unprivileged and sends
only narrow, typed requests over an authenticated local channel.

Target platforms are Linux and Windows. macOS is deferred until it can use a proper
Network Extension design.

> **Protection status:** the Linux data path passes an isolated namespace end-to-end test
> covering TCP v4/v6, DNS-over-TLS, UDP blocking, physical-interface bypass attempts,
> existing sockets, disconnect, daemon crash and explicit recovery. The Windows backend
> compiles in a cross-build but has **not been run or leak-tested on Windows hardware**.
> Do not rely on this release for a real privacy requirement until the native leak matrix
> in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) passes on both operating systems.

## What is implemented

- Nested SOCKS5, SOCKS5-over-TLS, HTTP `CONNECT` and HTTPS `CONNECT` proxy chains.
- Hostname preservation for the final destination, per-hop authentication, TLS
  certificate validation, timeouts and redacted errors.
- Full-device TUN routing. TCP is carried through the chain; UDP and QUIC are blocked
  instead of leaking around the tunnel.
- DNS-over-TLS through the same chain. There is no system-resolver fallback.
- A firewall kill switch that is installed before the tunnel and stays armed through
  disconnect, failure, daemon crash and reboot until an explicit **Disable protection**
  action.
- Linux: nftables, policy routing, socket marking, TUN/netstack.
- Windows: Wintun, WFP persistent and boot-time blocks, dynamic permits, service control.
- Authenticated local IPC: Unix peer UID checks on Linux; named-pipe ACL and peer SID
  checks on Windows.
- Tauri 2 + Svelte desktop app with a minimal connect/disconnect/status flow and OS
  keyring storage for proxy credentials.
- systemd and Windows service installers, plus explicit recovery commands.

## Project schemas and important limitations

For a visual explanation of the architecture, trust boundaries, protected traffic
flow, fail-closed lifecycle, configuration model, and repository layout, see
[`docs/SCHEMAS.md`](docs/SCHEMAS.md).

Before using PClient, understand these limitations:

- PClient does not provide proxy servers. You must configure endpoints you trust.
- The current MVP supports TCP and DNS-over-TLS; UDP and QUIC are blocked.
- PClient is not Tor, does not guarantee anonymity, and does not encrypt plain HTTP.
- Linux protection has an isolated namespace regression test. Windows native leak
  testing is still required before making a real privacy claim.
- macOS is not supported.

## Workspace

| Path | Purpose |
|---|---|
| `crates/pclient-core` | Proxy protocols, chain dialer, DoT client, config model |
| `crates/pclient-cli` | `pclient` diagnostic and daemon-control CLI |
| `crates/pclient-ipc` | Versioned, bounded IPC and authenticated local transports |
| `crates/pclient-daemon` | Privileged service, protection state machine, Linux/Windows backends |
| `apps/pclient-ui` | Tauri 2 + Svelte desktop UI |
| `packaging/` | systemd unit template and Windows service scripts |
| `scripts/` | Linux installer, recovery, local test proxy and namespace protection test |

The desktop app is a separate Cargo workspace so the daemon and CLI can be built and
tested on machines without WebKitGTK development headers.

## Build

The pinned toolchain is in `rust-toolchain.toml`.

```sh
cargo build --locked --release
cargo test --locked --workspace
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

Binaries:

- `target/release/pclientd` — service daemon (`pclientd.exe` on Windows)
- `target/release/pclient` — CLI (`pclient.exe` on Windows)

Desktop app:

```sh
cd apps/pclient-ui
npm ci
npm run tauri build
```

Linux UI build prerequisites include `libwebkit2gtk-4.1-dev`, `libgtk-3-dev`,
`librsvg2-dev` and `patchelf`.

## Linux installation

Build the workspace, then run the installer as root from the desktop account:

```sh
sudo scripts/install-linux.sh --user "$USER"
```

This installs `pclientd`, the CLI, documentation, a hardened systemd unit and an
early-boot restore unit. It creates a root-owned private state directory at
`/var/lib/pclient` and authorizes exactly one desktop UID to control the service. The UI
package is produced by Tauri under `apps/pclient-ui/src-tauri/target/release/bundle/`.

`pclient-early.service` runs `pclientd --restore` before `network-pre.target` on every
boot. If the armed marker is present, it reinstalls the blocking firewall before
interfaces are configured; if protection was explicitly disabled, it is a no-op.

If you want administrator-predefined chains, create `/etc/pclient/pclient.toml` and add
`--config /etc/pclient/pclient.toml` to `ExecStart` in
`/etc/systemd/system/pclient.service`. Desktop profile connections do not require a
service-side config; the UI sends a validated session profile over IPC.

Check the service:

```sh
systemctl status pclient.service
journalctl -u pclient.service -b
pclient daemon-status
```

## Windows installation

1. Build the workspace with the MSVC toolchain.
2. Download the official `wintun.dll` from <https://www.wintun.net/> and place it next to
   `pclientd.exe` in `target\release`.
3. Open an elevated PowerShell and run:

```powershell
.\packaging\windows\install-service.ps1
```

The default `-ClientSid` is the current user. The script installs the service as
LocalSystem, protects `%ProgramData%\PClient`, configures restart-on-failure and starts
the service. The WFP block objects are persistent and include boot-time filters, so
stopping the service does not restore direct egress.

Build the UI installer with `npm run tauri build` from `apps/pclient-ui`; install the
resulting NSIS/MSI package on the same machine. The Windows data path still needs native
leak testing before it can be recommended for real use.

## Desktop use

1. Start the PClient service.
2. Launch the desktop app.
3. Choose a profile file. The default is the app config directory's `pclient.toml`;
   `PCLIENT_CONFIG` overrides it.
4. Select a chain. Add usernames/passwords for `keyring:` hops and save them to the OS
   keyring. `env:` references are read from the desktop app's environment.
5. Press **Connect**. The service arms the block, opens the TUN, verifies the chain and
   encrypted DNS, then reports `Connected`.
6. **Disconnect** stops the tunnel but leaves traffic blocked. **Disable protection** is
   the only action that restores direct networking.

The UI intentionally shows no traffic counters, destination logs or latency dashboard.

## Configuration

Start from `pclient.example.toml`:

```toml
version = 1
mode = "tun"
default_chain = "default"

[protection]
kill_switch = true
allow_lan = false
ipv6 = "tunnel"

[dns]
mode = "dot"
server = "1.1.1.1:853"
server_name = "one.one.one.one"
bootstrap = ["1.1.1.1", "1.0.0.1"]

[[chains]]
id = "default"
name = "Two-hop sample"

[[chains.hops]]
protocol = "socks5"
host = "198.51.100.10"
port = 1080

[[chains.hops]]
protocol = "https-connect"
host = "proxy.example.net"
port = 443
auth_ref = "keyring:pclient/default/hop1"
tls_server_name = "proxy.example.net"
```

Rules enforced by the installed service:

- `mode` must be `tun`.
- `kill_switch` must be true and `allow_lan` must be false.
- The first hop must be a remote numeric IP address. Its TLS certificate name can come
  from `tls_server_name`; later hop hostnames are resolved through the chain.
- Desktop session profiles cannot load arbitrary CA files into the privileged process.
- Credentials are references only: `env:NAME` or `keyring:ACCOUNT`. Files never contain
  passwords.

The CLI rejects `keyring:` references by design; the desktop app resolves them in the user
session. `env:` values use `username:password`.

## CLI

```sh
pclient --config pclient.toml validate
pclient --config pclient.toml test example.com:443 --tls
pclient --config pclient.toml --json test example.com:443
pclient daemon-status
pclient daemon-connect --chain default
pclient daemon-connect --system-profile --chain default
pclient daemon-disconnect
pclient daemon-disable-protection
```

`test` is a diagnostic path and does not enable system-wide protection. Use the service
or desktop app when you need the kill switch.

### Local test proxy and Tor

The repository includes a local SOCKS5 proxy for functional testing only:

```sh
# Terminal 1
python3 scripts/local_test_proxy.py

# Terminal 2
cargo run --release -p pclient-cli -- --config pclient.local.toml test example.com:443
```

It connects directly and has no privacy properties. `pclient.tor.toml` points at a local
Tor SOCKS port; Tor carries TCP only and must be the first hop if chained.

## Verification

Linux tests:

```sh
cargo test --locked --workspace
cargo clippy --locked --workspace --all-targets -- -D warnings
python3 scripts/test_linux_protection.py
```

The protection test builds and runs the daemon in isolated user and network namespaces,
starts a local SOCKS5 test proxy, and checks:

- IPv4 and IPv6 TCP traffic reaches the target only through the proxy;
- UDP port 53 is carried as DNS-over-TLS through the proxy chain;
- non-DNS UDP is blocked;
- direct traffic through the physical interface is blocked;
- sockets opened before the switch are re-evaluated and blocked;
- disconnect and daemon death leave the kernel block armed;
- cold restore re-applies blocking before configuration is loaded;
- explicit recovery removes the block.

This is a strong regression test, but it is not a substitute for real-machine testing of
sleep, network changes, captive portals, IPv6 router advertisements and reboot ordering.

Windows code is checked with:

```sh
cargo check --workspace --all-targets --target x86_64-pc-windows-gnu
```

Native Windows CI is configured in `.github/workflows/ci.yml`; it validates service IPC
and compilation. It does not prove WFP boot behaviour, Wintun driver operation, sleep or
crash recovery. Those require a real Windows host and the documented leak matrix.

## Recovery

The kill switch is designed to remain in place. If the service is stopped and you need
direct networking back:

```sh
# Linux, as root
sudo /usr/sbin/pclientd --recover --state-dir /var/lib/pclient

# Windows, elevated
& "$env:ProgramFiles\PClient\pclientd.exe" --recover --state-dir "$env:ProgramData\PClient"
```

Recovery refuses to run while another service or recovery process holds the state lock.
It removes the persistent firewall policy and the armed marker together.

To remove the product completely, use `scripts/uninstall-linux.sh` or
`packaging/windows/uninstall-service.ps1`; both perform recovery before deleting files.

## Known limitations

- **Windows protection is unverified on native hardware.** Do not claim it works until it
  passes the native leak matrix.
- Linux protection has passed namespace testing, not yet the full real-hardware matrix.
- UDP/QUIC proxying is not implemented. UDP other than DNS is deliberately dropped.
- ICMP is not forwarded.
- The first proxy must be reachable by numeric IP. Later hops preserve hostnames.
- Desktop profiles cannot add proxy CA files to the privileged service.
- There is no split tunneling, traffic accounting, destination logging or auto-connect
  before login.
- The UI uses the OS webview. WebView and OS keyring availability vary by distribution.
- No signed release exists yet. CI currently builds and tests, but release signing and
  reproducible packaging still need to be added before public distribution.

## Documentation

- [Architecture, threat model and test plan](docs/ARCHITECTURE.md)

The design rule remains: there must never be a state where the UI says “Disconnected”
while egress is possible, or where traffic leaves the physical interface except to the
configured proxy, loopback and strictly necessary link services.
