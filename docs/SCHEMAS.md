# PClient schemas and project overview

This page gives a visual overview of PClient for users, contributors, and reviewers.
The diagrams use Mermaid and render natively on GitHub.

## 1. What PClient is

PClient is a desktop proxy-chain client with system-wide TUN routing and a
fail-closed firewall. It is **not** a VPN service, an anonymity network, or a
source of proxy servers. Users must provide proxy endpoints they trust.

```mermaid
flowchart LR
    User[User] --> UI[Tauri desktop UI]
    User --> CLI[pclient CLI]
    UI -->|authenticated local IPC| Daemon[pclientd privileged daemon]
    CLI -->|authenticated local IPC| Daemon
    Daemon --> TUN[TUN interface]
    Daemon --> FW[Kill-switch firewall]
    Daemon --> DNS[DNS-over-TLS]
    Daemon --> Chain[Proxy-chain engine]
    Chain --> P1[Entry proxy]
    P1 --> P2[Optional middle proxy]
    P2 --> Exit[Exit proxy]
    Exit --> Internet[Internet destination]
```

## 2. Component and trust boundaries

The UI is intentionally unprivileged. It cannot directly change routes,
firewall rules, or the TUN device. The daemon validates requests and owns the
privileged network operations.

```mermaid
flowchart TB
    subgraph UserSpace["User session"]
        UI["Tauri + Svelte UI\n(unprivileged)"]
        CLI["pclient CLI"]
        Keyring["OS keyring\n(proxy credentials)"]
    end

    subgraph Privileged["Administrator/root service"]
        IPC["Authenticated IPC boundary"]
        Daemon["pclientd"]
        State["Protection state machine"]
        TUN["TUN + userspace TCP/IP stack"]
        DNS["DNS-over-TLS client"]
        Chain["SOCKS5 / HTTP CONNECT chain"]
    end

    subgraph Kernel["Operating-system enforcement"]
        Linux["Linux: nftables + policy routing"]
        Windows["Windows: WFP + Wintun"]
    end

    UI --> Keyring
    UI --> IPC
    CLI --> IPC
    IPC --> Daemon
    Daemon --> State
    Daemon --> TUN
    Daemon --> DNS
    Daemon --> Chain
    State --> Linux
    State --> Windows
```

### Boundary rules

| Boundary | Rule |
|---|---|
| UI → daemon | Versioned, bounded, authenticated requests only |
| UI → credentials | Credentials are references or keyring values, not project files |
| Daemon → firewall | The daemon installs blocking rules before enabling the tunnel |
| Daemon → network | Only the configured proxy endpoint and required link services are allowed |
| Destination DNS | No system-resolver fallback; DNS is sent through the configured chain |

## 3. Protected traffic flow

```mermaid
sequenceDiagram
    participant App as Any application
    participant OS as OS routing/firewall
    participant D as pclientd
    participant DNS as DoT resolver
    participant C as Proxy chain
    participant T as Destination

    App->>OS: TCP/IP packet
    OS->>D: Route packet into TUN
    D->>D: Preserve hostname when available
    D->>C: Nested SOCKS5/HTTP CONNECT
    C->>T: TCP connection
    T-->>C: Response bytes
    C-->>D: Response bytes
    D-->>OS: Packet through TUN
    OS-->>App: Application response

    App->>OS: DNS query
    OS->>D: Intercept DNS in TUN
    D->>DNS: Encrypted DNS-over-TLS through C
    DNS-->>D: DNS answer
    D-->>App: DNS answer
```

### Traffic policy

| Traffic | Behaviour |
|---|---|
| TCP | Routed through the TUN and proxy chain |
| DNS | Intercepted and sent as DNS-over-TLS through the chain |
| UDP and QUIC | Blocked in the current MVP; never silently sent directly |
| Direct physical-interface traffic | Blocked by the kill switch |
| Proxy endpoint traffic | Explicitly permitted so the chain can function |

## 4. Protection lifecycle

The important safety property is fail-closed behaviour: losing the daemon or
proxy must not restore direct internet access.

```mermaid
stateDiagram-v2
    [*] --> Disabled
    Disabled --> Arming: Connect requested
    Arming --> Blocked: Firewall installed
    Blocked --> Connecting: TUN and chain setup
    Connecting --> Connected: Chain + DNS verified
    Connecting --> Blocked: Setup failed
    Connected --> Reconnecting: Hop or network failure
    Reconnecting --> Connected: Chain restored
    Reconnecting --> Blocked: Retry pending or exhausted
    Connected --> Blocked: Disconnect requested
    Blocked --> Disabled: Explicit Disable protection
    Connected --> Blocked: Daemon crash / service loss
    Reconnecting --> Blocked: Daemon crash / service loss
```

**Disconnect is not the same as disabling protection.** Disconnect stops the
tunnel but leaves traffic blocked. Only an explicit **Disable protection**
operation removes the block.

## 5. Configuration schema

The configuration is TOML. Use [`pclient.example.toml`](../pclient.example.toml)
as the starting point; its endpoints are documentation placeholders, not
working public proxies.

```mermaid
classDiagram
    class Config {
        version: integer
        mode: tun
        auto_connect: boolean
        default_chain: string
        protection: Protection
        dns: Dns
        chains: Chain[]
    }
    class Protection {
        kill_switch: true
        allow_lan: false
        ipv6: tunnel
        reconnect_initial_ms: integer
        reconnect_max_ms: integer
    }
    class Dns {
        mode: dot
        server: host:port
        server_name: string
        bootstrap: IP[]
    }
    class Chain {
        id: string
        name: string
        hops: Hop[]
    }
    class Hop {
        protocol: socks5 | http-connect | https-connect
        host: numeric IP for first hop
        port: integer
        auth_ref: env:NAME or keyring:ACCOUNT
        tls_server_name: string
        timeout_ms: integer
    }
    Config *-- Protection
    Config *-- Dns
    Config *-- Chain
    Chain *-- Hop
```

### Configuration rules users must know

- The installed service requires `mode = "tun"`.
- The kill switch must remain enabled and LAN access is disabled by default.
- The first proxy hop must use a remote numeric IP so it can be reached without
  a pre-tunnel DNS lookup.
- Credentials must use `env:` or `keyring:` references. Do not place passwords
  in TOML, source control, screenshots, or issue reports.
- TLS certificate validation is enabled; do not disable it to work around a
  misconfigured proxy.

## 6. Repository schema

```mermaid
flowchart LR
    Core["crates/pclient-core\nprotocols, config, chain, DoT"]
    IPC["crates/pclient-ipc\nframing and local authentication"]
    Daemon["crates/pclient-daemon\nservice and OS protection"]
    CLI["crates/pclient-cli\ndiagnostics and control"]
    UI["apps/pclient-ui\nTauri + Svelte"]
    Packaging["packaging/\nLinux + Windows installers"]
    Scripts["scripts/\ninstall, recovery, tests"]
    Docs["docs/\narchitecture and schemas"]

    Core --> CLI
    Core --> Daemon
    IPC --> CLI
    IPC --> Daemon
    Daemon --> Packaging
    UI --> IPC
    Scripts --> Daemon
```

## 7. Platform and maturity status

| Area | Status |
|---|---|
| Linux proxy/TUN/firewall path | Implemented and covered by an isolated namespace test |
| Linux early-boot kill-switch restoration | Implemented |
| Windows WFP/Wintun backend | Implemented and cross-compilable |
| Native Windows leak testing | Not completed; requires Windows hardware/VM testing |
| UDP/QUIC transport | Intentionally blocked in the MVP |
| macOS | Deferred; no implementation is claimed |
| Proxy provider | Not included; users supply their own endpoints |

## 8. Security and privacy expectations

PClient helps prevent accidental direct egress; it does not make an untrusted
proxy trustworthy. Proxy operators may observe traffic metadata and plain HTTP.
End-to-end HTTPS remains necessary for content confidentiality.

PClient does **not** guarantee:

- anonymity against a global observer;
- protection from colluding proxy operators;
- protection from malware with administrator/root privileges;
- protection from browser WebRTC or application-level leaks;
- privacy when using unknown public proxies;
- native Windows leak protection until the Windows test matrix passes.

For the full threat model and test plan, read
[`docs/ARCHITECTURE.md`](ARCHITECTURE.md).
