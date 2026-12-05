# PClient — Research and Architecture

**Status:** Linux data path implemented and passing an isolated namespace protection test;
Windows data path implemented and cross-compiled but not run on native Windows hardware;
desktop UI and service installers implemented  
**Date:** 2026-12-05  
**Scope:** Linux and Windows desktop (developed together), with macOS explicitly deferred  
**Working name:** PClient (placeholder)

> **Release gate:** the architecture below is implemented, but complete leak protection is
> not claimed. The Linux test covers the important kernel paths in user/network
> namespaces, not every real-hardware condition. Windows WFP boot, Wintun, sleep, network
> change and crash recovery still require a native host and the test matrix in section 11.

---

## 0. Executive summary

The product should not be "a GUI that changes the system proxy setting." That design
cannot protect traffic from applications that ignore proxy settings, cannot carry UDP,
and cannot guarantee fail-closed behaviour when a proxy dies.

The recommended design is:

1. **A privileged local daemon** (`pclientd`) owns the network data plane:
   TUN interface, userspace TCP/IP stack, routing, DNS interception and the OS firewall.
2. **A proxy-chain engine** in that daemon supports nested TCP tunnels through
   SOCKS5 and HTTP `CONNECT` hops, with per-hop authentication and optional TLS to the
   proxy.
3. **A fail-closed kill switch** implemented with **nftables** on Linux and the
   **Windows Filtering Platform (WFP)** on Windows. It is installed *before* the tunnel
   is raised, survives daemon crashes, and is removed only after an explicit user action.
4. **A thin, unprivileged Tauri 2 UI** that talks to the daemon over a local,
   authenticated IPC channel. The webview never receives root/admin privileges and never
   applies firewall rules.
5. **DNS is terminated locally and forwarded through the chain** (DNS-over-TLS first,
   DNS-over-HTTPS later), while all other DNS egress is blocked by the firewall.
6. **The MVP is TCP-only.** UDP is deliberately blocked rather than allowed to leak.
   This is a real limitation and must be visible in the UI. UDP support is a later,
   explicitly designed feature, not a checkbox.

The single most important architectural rule:

> There must be no state in which the UI says "Disconnected" while the kill switch is
> armed, and no state in which traffic can leave the physical interface except to the
> configured proxy endpoint, loopback, and strictly necessary link services.

This document explains the reasoning, the alternatives, the OS mechanisms, the Rust
crate choices, the threat model, and the test plan required before making any claim of
"leak protection."

---

## 1. What proxy chaining is, and how traffic actually flows

### 1.1 Definition

A proxy chain is an ordered set of proxy servers where each hop tunnels the next hop's
protocol inside its own connection. For TCP, this is normally built from nested
`CONNECT` operations:

- SOCKS5 `CONNECT` (RFC 1928)
- HTTP `CONNECT` (RFC 9110)

The client first connects to the **entry** proxy. It asks the entry proxy to open a TCP
connection to the **second** proxy. Once that succeeds, the client speaks the second
proxy's protocol *through* the entry tunnel. It repeats until the last hop, then asks
the last hop to connect to the real destination.

```
Client ──TCP/TLS──▶ Entry A ──TCP──▶ Middle B ──TCP──▶ Exit C ──TCP──▶ Target
        auth+CONNECT B       auth+CONNECT C       CONNECT target
```

The same flow as a sequence:

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant A as Entry proxy
    participant B as Middle proxy
    participant X as Exit proxy
    participant T as Target

    C->>A: TCP (optionally TLS) + auth
    C->>A: CONNECT B:port
    A->>B: TCP connect
    A-->>C: 200 / SOCKS success
    Note over C,A: A relays bytes between C and B
    C->>B: SOCKS5/HTTP auth (inside A tunnel)
    C->>B: CONNECT X:port
    B->>X: TCP connect
    B-->>C: success (inside A tunnel)
    Note over C,B: B relays bytes between C and X
    C->>X: CONNECT target:port
    X->>T: TCP connect
    X-->>C: success
    C->>T: application bytes (TLS, HTTP, etc.)
```

### 1.2 What each hop can see

For a three-hop chain:

| Party | Sees client IP | Sees final destination | Can observe plaintext HTTP/DNS |
|---|---:|---:|---|
| Local ISP / Wi-Fi | Yes | Only the entry proxy, not the final target | Only if the proxy leg is plaintext and the payload is not end-to-end encrypted |
| Entry proxy | Yes | No (only the next hop) | Yes for plain HTTP/plain DNS; no for HTTPS/DoT |
| Middle proxy | No (sees the entry) | No (only the next hop) | Yes for plain HTTP/plain DNS; no for HTTPS/DoT |
| Exit proxy | No (sees the middle) | Yes (IP + TLS SNI) | Yes for plain HTTP/plain DNS; no for HTTPS/DoT |
| Destination | No (sees the exit) | — | Yes, if TLS terminates there |

The important property is: **no single non-colluding hop sees both who you are and
where you are going.** It is not anonymity. The entry always knows your IP; the exit
always knows the destination; traffic correlation, timing, packet sizes and collusion
can deanonymize. A proxy chain is not Tor: there is no onion routing, no fixed three-hop
design, no cover traffic, and no anonymity guarantee.

### 1.3 Protocol composition

For TCP, protocols compose because each hop only needs to provide a reliable byte
stream to the next endpoint:

- SOCKS5 → SOCKS5
- SOCKS5 → HTTP CONNECT
- HTTP CONNECT → SOCKS5
- HTTP CONNECT → HTTP CONNECT
- Any of the above with TLS between the client and a hop

What **does not** compose freely:

- **HTTP CONNECT cannot carry UDP.** It is a TCP tunnel. There is no standard UDP
  `CONNECT` in HTTP.
- **SOCKS5 `UDP ASSOCIATE` is per-hop.** It is defined between a client and one SOCKS5
  server. Tunneling it through an HTTP proxy is impossible without a custom
  encapsulation. Nested SOCKS5 UDP is theoretically possible by double-encapsulating
  SOCKS5 UDP datagrams, but it is not widely deployed, is sensitive to MTU and relay
  address discovery, and many SOCKS5 servers do not implement UDP at all.
- **SOCKS5 `BIND`** is not useful for a client chain and should not be exposed.
- **HTTP forward proxying** (absolute-form `GET http://...`) only handles HTTP, not
  arbitrary TCP. This product should use `CONNECT` for all TCP, even port 80, so that
  TLS and non-HTTP protocols behave uniformly.
- **TLS-wrapped SOCKS5** is not a standard URI scheme. It can be a product feature
  ("SOCKS5 over TLS"), but it must be labelled as such and configured explicitly.

### 1.4 Remote DNS versus local DNS

If the final hop receives a **hostname** in its `CONNECT` request, the exit proxy
resolves it. That is generally what we want: the local resolver never sees the
destination name.

If the client resolves the name first and sends an IP address, the local resolver (and
therefore the ISP) sees the destination. That is a DNS leak even though the TCP traffic
goes through the chain.

The engine must therefore:

- Preserve the destination hostname until the last hop whenever the final proxy
  supports domain-name addressing.
- Use a tunneled DNS resolver for names that must be resolved locally (for example,
  proxy endpoint names or applications that perform their own resolution before
  connecting).
- Never silently fall back to the system resolver.

### 1.5 What happens when a hop fails

TCP has no transparent migration. If a middle or exit hop dies:

- Every TCP flow through that hop breaks.
- The daemon must tear down all affected flows, clear DNS state, enter
  `Reconnecting`, and keep the kill switch armed.
- It must **never** retry the destination directly.
- It may reconnect the chain and let applications retry. Applications with reconnect
  logic recover; long-lived downloads may not.
- The entry hop failing means no new flows at all. The exit failing means no flow can
  reach the internet.
- If only one hop is unhealthy, the chain is unhealthy. There is no "skip the bad hop"
  fallback, because that changes the privacy properties the user selected.

A chain is only as reliable as the product of its hops' reliabilities, and latency is
roughly additive. A three-hop chain is not "three times more private" in a simple sense;
it distributes trust at the cost of latency and failure probability.

### 1.6 Authentication and encryption

- **SOCKS5 authentication:** username/password (RFC 1929), or no authentication.
- **HTTP proxy authentication:** `Proxy-Authorization: Basic ...` for `CONNECT`.
  Digest/NTLM/Kerberos are out of scope initially.
- **Credentials are per-hop.** They must never be forwarded to the destination or to
  later hops.
- **SOCKS5/HTTP proxy protocols do not encrypt by default.** The leg to the entry proxy
  can be plaintext on the local network, and credentials can be observed. The product
  should:
  - Support `https://` proxies (TLS to the proxy, then HTTP CONNECT).
  - Support "SOCKS5 over TLS" as an explicit non-standard transport.
  - Warn clearly when credentials are configured on a plaintext proxy.
  - Use TLS 1.2+ (prefer 1.3), normal certificate validation, and no "ignore certificate"
    switch in the production UI.
- **End-to-end TLS is separate.** If the destination is HTTPS, the exit proxy sees only
  the destination IP and TLS SNI (and traffic metadata); it does not see content unless
  it successfully MITMs the connection with a trusted certificate. If the destination is
  plain HTTP, the exit proxy sees the content. The UI must not imply that a proxy chain
  encrypts plain HTTP.
- **DNS encryption:** DoT or DoH through the chain protects queries from the ISP and
  from the exit proxy (the resolver sees them, by definition). Plain DNS through the
  chain protects them from the ISP but not from the exit. The recommended default is
  DoT through the chain.

### 1.7 What chaining does not provide

- Anonymity against a global adversary.
- Protection from a malicious proxy that colludes with another hop.
- Protection from malware with administrator/root rights on the device.
- Protection from traffic that bypasses the TUN interface, unless the firewall blocks it.
- Protection from browser-level leaks such as WebRTC local candidates.
- Content encryption for plain HTTP.
- A guarantee that a proxy is honest. It is a trust choice.

---

## 2. SOCKS5, HTTP proxies, VPNs, transparent proxying, TUN and system proxy settings

These are often conflated. They operate at different layers and provide different
guarantees.

| Mechanism | Layer | TCP | UDP | DNS handling | Encryption | Who is covered | Kill switch feasible |
|---|---|---:|---:|---|---|---|---|
| **SOCKS5** | Session / L5 | Yes (`CONNECT`) | Optional `UDP ASSOCIATE` | Remote if hostname is sent | None by default | Apps configured to use it | Firewall needed |
| **HTTP CONNECT** | Application / L7 | Yes | No | Proxy resolves `CONNECT` host | TLS only if proxy is HTTPS | Apps configured to use it | Firewall needed |
| **VPN (WireGuard/OpenVPN)** | Network / L3 | Yes | Yes | Inside tunnel | Yes | All traffic routed into tunnel | Routes + firewall |
| **Transparent proxy (TPROXY/NFQUEUE)** | L3/L4 | Yes | Possible (TPROXY) | Intercept 53 | None by itself | Traffic redirected by kernel | Firewall/routing |
| **TUN + userspace stack** | L3 | Yes (terminated in userspace) | Yes (if implemented) | Capture 53 | Depends on upstream | All traffic routed into TUN | Firewall + TUN |
| **System proxy setting** | App config | App-dependent | Usually no | App-dependent | Depends | Only cooperative apps | Not by itself |

Key conclusions:

- **A system proxy setting is a request, not an enforcement mechanism.** Applications
  can ignore it, use their own network stack, use UDP/QUIC, resolve DNS themselves, or
  bind to a physical interface.
- **A VPN is not a synonym for privacy.** A VPN moves the trust to the VPN operator. A
  proxy chain distributes trust across hops but does not encrypt plain traffic.
- **TUN is the right cross-platform enforcement point** if we want all applications,
  including those that do not support proxies, to go through the chain. It captures IP
  packets before the kernel routes them to the physical interface.
- **Transparent proxying via TPROXY** can keep the kernel TCP stack and perform better on
  Linux, but it is Linux-only, requires careful NAT/routing, and does not solve Windows.
  It is a possible future fast path, not the primary architecture.
- **"Transparent" does not mean "secure."** It means applications do not need to know
  about the proxy. It still needs a kill switch and DNS handling.

### 2.1 Why not just set the system proxy?

Because the following all bypass it:

- Applications with their own proxy implementation or no proxy support.
- UDP traffic, including QUIC (HTTP/3), DNS, WebRTC, games, VoIP.
- Applications that resolve DNS locally before connecting.
- Applications that connect to IP literals.
- Traffic from services, updaters, and background daemons.
- Any application that reads proxy settings once at startup and does not reload them.
- A crash that leaves the setting in a half-applied state.

The system proxy can be a **compatibility mode**, but it must not be advertised as
leak protection. The default must be TUN.

---

## 3. DNS leakage: how it happens and how to stop it

DNS is the most common leak because it is often handled outside the proxy path.

### 3.1 Leak paths

1. The OS sends queries to the DHCP-provided or ISP resolver on the physical interface.
2. The application uses its own resolver (browser DoH, Java, Go, etc.).
3. The application hardcodes a resolver such as `8.8.8.8`.
4. IPv6 router advertisements provide a second set of DNS servers.
5. mDNS/LLMNR/NBNS broadcasts leak hostnames on the LAN.
6. The proxy endpoint's own hostname is resolved before the tunnel exists.
7. A cached answer is reused after disconnect, or the resolver falls back to the system
   resolver on timeout.
8. Split DNS/search domains send some queries outside the tunnel.
9. Captive portal detection bypasses the tunnel.
10. WebRTC/STUN reveals local or public IPs (not DNS, but an IP leak).

### 3.2 Design

- **Terminate DNS locally.** The TUN interface owns a DNS address (for example
  `10.64.0.1`). All UDP and TCP port 53 packets that enter the TUN are intercepted by the
  daemon, not forwarded blindly.
- **Forward through the chain.** The local DNS proxy sends queries to a chosen resolver
  using DoT (TCP 853) or DoH (TCP 443) through the proxy chain. DoT is simpler and is the
  MVP default. Plain DNS over TCP through the chain is a fallback, with a clear warning
  that the exit proxy can see queries.
- **Block all other DNS egress.** The kill switch default-drops port 53 outside the TUN
  and loopback. If an application tries `8.8.8.8:53`, it is dropped. If it tries DoH to an
  external IP, that traffic is routed into the TUN and through the chain; it is not a
  local leak, though the destination sees a TLS connection to a DoH provider.
- **Do not fall back.** A resolver timeout must produce an error, not a query to the
  system resolver. "Strict DNS" is the default.
- **Handle IPv6.** Either route IPv6 into the TUN and support AAAA, or block IPv6
  globally for the duration of the connection. Do not leave global IPv6 on the physical
  interface. The MVP can support IPv6 in the TUN; a "block IPv6" mode is a safety valve.
- **Protect the proxy endpoint name.** Prefer IP-literal proxy endpoints. If a hostname
  is required, resolve it once using a pinned bootstrap resolver, cache the IP, and
  allow only that IP/port through the firewall. Document that resolving the proxy
  hostname can reveal that you use that proxy, even if not your destinations.
- **Clear caches on state changes.** On disconnect, reconnect, network change or sleep,
  clear the in-memory DNS cache and revalidate.
- **Block legacy local discovery by default.** mDNS (5353), LLMNR (5355), NBNS (137) and
  SSDP can leak names to the LAN. Allow them only if the user enables "Allow local
  network," and explain the trade-off.
- **Do not claim browser WebRTC protection.** The app can block non-tunnel egress, but
  browsers can still expose local candidates. Document this as a browser-level concern,
  not something the proxy client can fully solve.

### 3.3 DNS resolver options

| Option | Path | ISP sees | Exit proxy sees | Complexity | Recommendation |
|---|---|---|---|---|---|
| System DNS | Physical interface | Queries | No | None | Never |
| Plain DNS over TCP via chain | Through chain to resolver:53 | No | Queries | Low | Fallback only |
| DoT via chain | TLS to resolver:853 | No | Destination only | Low/medium | **MVP default** |
| DoH via chain | HTTPS to resolver:443 | No | Destination only | Medium | Later |
| Local recursive resolver | Through chain | No | Queries/destinations | High | Out of scope |

DoT needs a bootstrap IP for the resolver (for example `1.1.1.1` and `1.0.0.1`) and a
certificate name (`one.one.one.one`). These are pinned in configuration. The resolver is
contacted through the chain, so even the TLS connection to the resolver goes through the
exit proxy; the exit sees an encrypted connection to a known resolver, not the queries.

---

## 4. The kill switch and leak protection

### 4.1 Definition

A kill switch is an **OS-level default-deny egress policy** that permits only:

- loopback;
- the tunnel interface (when it exists and is healthy);
- the configured proxy endpoint IP(s) and port(s), from the daemon's identity;
- strictly necessary link services (DHCP, IPv6 neighbor discovery), if enabled;
- optionally, explicitly allowed local subnets.

It is not a detector that reacts after a leak. It is installed **before** the tunnel is
raised and remains installed when the tunnel is down, the daemon crashes, the network
changes, or the machine reboots with protection previously armed.

The policy is enforced by the kernel's firewall, not by the application deciding to
"stop sending." That distinction is the whole point.

### 4.2 Fail-closed sequence

Connect:

1. Validate the configuration and resolve/pin proxy endpoint IPs.
2. Install the kill switch in "blocking" mode: permit loopback and the pinned proxy
   endpoint(s) only; no tunnel interface permit yet.
3. Create and configure the TUN interface and routes.
4. Start the local DNS proxy and the chain engine.
5. Dial the chain and verify it end-to-end.
6. Add the tunnel interface to the firewall's permit set.
7. Enter `Connected` and start the monitor.

Disconnect (explicit user action):

1. Stop accepting new flows; drain or terminate existing flows.
2. Remove the TUN interface and routes.
3. Flush DNS caches and restore OS DNS settings.
4. Remove the firewall policy **only if** the user explicitly disabled protection.
5. Enter `Disconnected`.

Failure (any unexpected state):

1. Tear down flows and the TUN if necessary.
2. Keep the firewall policy armed.
3. Enter `Reconnecting` or `KillSwitchOnly`.
4. Retry with backoff; never fall back to direct egress.

There is an intentional asymmetry: **connect is complex and can fail safely; disconnect
is explicit and must not silently remove protection.** A "Disconnect" button can stop the
tunnel but should leave the kill switch on, showing "Blocked." A separate "Disable
protection" action turns the kill switch off, with a confirmation.

### 4.3 Linux: nftables

Use a dedicated `inet` table (for example `inet pclient`) so IPv4 and IPv6 are covered by
one ruleset and other firewall tables are not flushed.

A representative policy (not final code):

```nft
table inet pclient {
    set proxy_v4 { type ipv4_addr; }
    set proxy_v6 { type ipv6_addr; }
    set proxy_ports { type inet_service; }

    chain output {
        type filter hook output priority 0; policy drop;

        oifname "lo" accept;
        oifname "pclient0" accept;

        # Only the daemon's own sockets may reach the proxy endpoint.
        meta skuid "pclient" ip daddr @proxy_v4 tcp dport @proxy_ports accept;
        meta skuid "pclient" ip6 daddr @proxy_v6 tcp dport @proxy_ports accept;

        # DHCP renewal, if enabled. No general DNS exception.
        udp sport 68 udp dport 67 accept;

        # Optional LAN exception is a separate, explicit toggle.
        # ip daddr 192.168.0.0/16 accept;
    }

    chain forward {
        type filter hook forward priority 0; policy drop;
    }
}
```

Important details:

- **Do not add a blanket `ct state established,related accept` on the output chain.**
  That would allow pre-existing direct connections to continue after the kill switch is
  armed. Accept established traffic only on the tunnel interface, or not at all on the
  physical interface.
- **Use a dedicated service UID.** If the daemon runs as root, `meta skuid 0` would allow
  all root traffic. Prefer a `pclient` service user with only `CAP_NET_ADMIN` (and
  `CAP_NET_RAW` only if needed) via systemd ambient capabilities.
- **Keep endpoint exceptions narrow.** Destination IP set + destination port + source
  UID. Do not allow "all TCP from the daemon" to any destination.
- **Update endpoint sets atomically.** When DNS re-resolves a proxy endpoint, replace the
  set in one nftables transaction before reconnecting. Keep the old endpoint only during
  the transition if necessary.
- **Atomic apply.** `nft -f` parses and commits a ruleset as one transaction; a syntax
  error applies nothing. For production, use `nftnl` (libnftnl bindings) or a vetted
  netlink wrapper to avoid shelling out. If using the `nft` binary, use an absolute path,
  a sanitized environment, and a generated ruleset with validated values.
- **Early boot.** A systemd unit that runs before `network-pre.target` should apply a
  minimal "block everything except loopback" table if the armed-state file exists. The
  daemon later replaces it with the precise policy. This closes the boot window.
- **Crash behaviour.** nftables rules live in the kernel and survive a daemon crash. If
  the TUN device disappears, the rules remain and all direct egress is dropped. That is
  correct fail-closed behaviour. The service manager restarts the daemon; the daemon
  reconciles state before removing anything.
- **Lockout risk.** Enabling a default-deny policy over SSH can lock you out. The product
  is desktop-first; still provide a local-console recovery command and document it. Do
  not let a remote UI toggle protection without a warning.
- **Routing loop prevention.** The daemon's proxy connections must use the physical
  interface, not the TUN. Options:
  - mark proxy sockets with `SO_MARK` (requires `CAP_NET_ADMIN`) and add an `ip rule`
    for that mark to use the main table;
  - bind proxy sockets to the physical interface (`SO_BINDTODEVICE`, requires
    `CAP_NET_RAW`);
  - run the daemon under a dedicated UID and use a UID-based `ip rule`.
  The TUN gets `0.0.0.0/1` and `128.0.0.0/1` routes (and IPv6 equivalents) so it wins over
  the physical default route without needing to delete the original default route.
- **DNS.** The TUN address is the only DNS server given to applications. The local DNS
  proxy listens on the TUN and on loopback. External port 53 is dropped. systemd-resolved,
  NetworkManager or `/etc/resolv.conf` must be updated through the appropriate API and
  restored on disconnect; keep a backup of the original state.
- **IPv6.** Prefer native IPv6 in the TUN and firewall coverage. If IPv6 is not
  supported, block all global IPv6 egress and allow only link-local neighbor discovery;
  do not leave a working IPv6 default route on the physical interface.
- **Other firewall managers.** Do not flush the global ruleset. Coexist with firewalld,
  ufw, Docker and NetworkManager by using a dedicated table and testing interactions.
  A drop in any base chain wins; an accept in one table does not cancel a drop in another.

### 4.4 Windows: Windows Filtering Platform (WFP)

Use WFP directly rather than `netsh advfirewall` string rules. WFP is the kernel-level
filtering platform underneath Windows Firewall and gives precise control over interfaces,
addresses, ports and processes.

Design:

- A Windows service runs as `LocalSystem` (or a dedicated service account with the
  required privileges), auto-starts, and owns the WFP provider, sublayer and filters.
- Create a **persistent provider** with a stable GUID and the service name, a
  **persistent sublayer**, and filters at the ALE connect-authorization layers:
  - `FWPM_LAYER_ALE_AUTH_CONNECT_V4`
  - `FWPM_LAYER_ALE_AUTH_CONNECT_V6`
- Default-block filters with a lower weight than the permits (so permits are evaluated
  first). Permit filters:
  - loopback;
  - the Wintun/TUN interface (by LUID);
  - the proxy endpoint IP/port for the daemon process;
  - DHCP, if required;
  - optionally, local subnets (explicit toggle).
- Mark the blocking filters **persistent** and, where the layer supports it,
  **boot-time** (`FWPM_FILTER_FLAG_PERSISTENT | FWPM_FILTER_FLAG_BOOTTIME`). Both flags
  are needed to cover the two boot phases:
  - boot-time filters are enforced by the kernel from TCP/IP start until BFE starts;
  - persistent filters are re-added by BFE after it starts.
  Microsoft documents an atomic handoff when both are configured correctly, but this
  must be verified on real Windows builds. Boot-time filters are only supported on
  kernel-mode layers, so validate the exact layer and flag combination.
- Apply all changes in a WFP transaction (`FwpmTransactionBegin` / `Commit`) so the
  policy is never partially applied.
- On explicit disable, delete the filters, then the sublayer/provider. On service stop or
  crash, **do not** delete them; that is the fail-closed behaviour. The service restarts
  and reconciles.
- Set interface DNS to the tunnel resolver and restore it on disconnect. Add an NRPT
  (Name Resolution Policy Table) rule for `.` if appropriate. Block port 53, 853, 5353,
  5355 and 137 outside the tunnel; DoH to external IPs will be routed through the tunnel,
  not leaked.
- Use Wintun via `tun-rs` or the Wintun API. The driver is a signed kernel driver; the
  installer needs administrator rights once. The service creates the adapter; the UI
  never does.
- Block IPv6 or route it through the tunnel. Do not leave a global IPv6 path on the
  physical adapter.
- Consider inbound filtering separately. The primary goal is outbound leak prevention;
  inbound unsolicited traffic should remain blocked by the normal Windows firewall.

Windows-specific caveats:

- WFP is powerful but easy to get wrong. Filter weights, sublayer ordering, callout
  layers, and the difference between "block" and "permit" arbitration need dedicated
  tests. Use a vetted wrapper (`wfp` crate by Mullvad) and audit the unsafe boundary.
- Do not assume the TUN interface LUID is available as a condition at the chosen ALE
  layer on every Windows build. If it is not, do not fake it: use a tested callout or
  redirect design, or a different layer. Verify on Windows 10/11 and Windows Server if
  supported.
- Persistent filters can be removed by an administrator or malware. The kill switch is
  not a defense against a compromised OS.
- Third-party firewalls/VPNs can conflict. Test with Windows Defender Firewall on/off and
  with a commercial VPN installed.
- Fast Startup, sleep/resume and network profile changes can reset interface state.
  Re-assert the policy and routes on resume and on network-change notifications.
- Driver signing, installer packaging and uninstall behaviour are part of the security
  surface. An uninstall must not leave an unremovable block, and must not silently open
  the network while the user believes protection is on.

### 4.5 Persistent firewall versus temporary application-level blocking

| Property | Persistent OS firewall | Temporary app-level block |
|---|---|---|
| Blocks non-cooperating apps | Yes | No |
| Survives daemon crash | Yes | No |
| Survives reboot | Yes, with boot-time rules/state | No |
| Covers DNS/UDP/IPv6 | Yes, if rules do | Only what the app intercepts |
| Can be bypassed by root/admin | Yes | Yes |
| Risk of lockout | Yes | Low |
| Complexity | High | Low |

**Recommendation:** persistent, OS-level firewall policy is mandatory for the product's
core promise. An application-level "pause sending" state is useful for UI feedback but
is not the kill switch.

### 4.6 Crash, reboot, sleep and network change

| Event | Required behaviour |
|---|---|
| Daemon `SIGKILL` / crash | Firewall remains; TUN may disappear; all egress blocked except endpoint; service restarts and reconciles. |
| Reboot with protection armed | Early-boot block (Linux unit / Windows boot-time filters) before the daemon starts; daemon restores precise rules. |
| Reboot with protection disabled | No blocking rules; normal network. |
| Sleep/resume | Firewall remains; TUN/routes may be invalid; on resume, block first, rebuild TUN/routes, reconnect. |
| Wi-Fi/Ethernet change | Firewall remains; endpoint IP set may change; re-resolve and update atomically; never open a direct window. |
| Proxy failure | Firewall remains; flows drop; `Reconnecting`; no direct fallback. |
| OS firewall service restart | Re-assert policy; verify rules present; if not, fail closed and alert. |
| Unclean shutdown | On next boot, treat "armed" state as armed; block first. |
| Config corruption | Fail closed if previously armed; provide a local recovery path. |

State must be stored atomically (write temp + fsync + rename) in a root-owned directory.
The state file should include a schema version and a checksum. If the state cannot be
read and the last known state was armed, prefer blocking and showing a recovery message
over silently opening the network.

### 4.7 Limitations and honest claims

A kill switch cannot protect against:

- root/admin malware, malicious kernel modules or firmware;
- traffic that occurred before protection was armed;
- a compromised OS firewall or WFP;
- physical access and evil-maid attacks;
- traffic from other devices behind the host, unless forwarding is blocked;
- browser WebRTC local-candidate leaks;
- traffic correlation and timing analysis;
- a malicious or colluding proxy;
- plaintext HTTP content visible to the exit proxy;
- application-level side channels;
- bugs in the userspace TCP/IP stack or proxy protocol parser.

The project must not claim "complete leak protection" until the test matrix in §11 has
been executed on real Linux and Windows machines, including crash, reboot, sleep and
network-change cases.

---

## 5. Architecture options compared

### Option A — System proxy / PAC only

**How:** set OS proxy settings or a PAC file; applications use the proxy.

**Pros:** trivial; no admin; no TUN; works with browsers.

**Cons:** leaks from non-cooperative apps, UDP/QUIC, local DNS, services; no kill switch;
settings can be stale; not a security product.

**Verdict:** compatibility mode at most. Not the core.

### Option B — Local explicit proxy, apps configured manually

**How:** run a local SOCKS5/HTTP proxy that dials the chain; configure apps.

**Pros:** simple; no TUN; useful for CLI/browser testing; good developer mode.

**Cons:** only cooperating apps; no system-wide guarantee; DNS and UDP still leak unless
apps are configured correctly; kill switch would block non-cooperating apps anyway.

**Verdict:** useful as a diagnostic endpoint and a fallback for users who cannot install a
TUN driver, but not the primary protection mode.

### Option C — TUN + userspace TCP/IP stack (recommended)

**How:** create a TUN interface, route all traffic into it, terminate TCP/UDP in a
userspace stack (`smoltcp` via `netstack-smoltcp`), and dial the proxy chain for each
flow. Use the OS firewall as the kill switch.

**Pros:** covers all IP applications; cross-platform (Linux and Windows/Wintun); DNS can
be intercepted; works with apps that know nothing about proxies; fail-closed via
firewall; no kernel module of our own beyond the OS TUN/Wintun driver.

**Cons:** userspace TCP stack performance and maturity; UDP must be implemented or
blocked; ICMP; MTU; complexity; TUN creation requires admin; some applications behave
poorly when their UDP is blocked.

**Verdict:** **recommended primary architecture.** It is the only approach that meets
"system-wide" and "kill switch" on both Linux and Windows without building a VPN.

### Option D — Transparent proxy with TPROXY/NFQUEUE (Linux fast path)

**How:** use policy routing and `TPROXY` to redirect TCP (and optionally UDP) to a local
transparent proxy that dials the chain. The kernel keeps the TCP stack.

**Pros:** high throughput; kernel TCP; no userspace netstack for TCP; good Linux
performance.

**Cons:** Linux-only; complex nftables/ip rules; conflicts with Docker, NetworkManager and
other policy routing; UDP and DNS still need work; not portable to Windows.

**Verdict:** possible Linux performance mode later. Not the cross-platform core.

### Option E — WireGuard/VPN gateway that then chains proxies

**How:** connect to a self-hosted WireGuard endpoint; the gateway performs the proxy
chaining or egresses directly.

**Pros:** best performance and strong encryption; mature tools; simple client.

**Cons:** requires server infrastructure and trust in that server; not a pure proxy
client; ongoing cost; different threat model.

**Verdict:** out of scope for the first product. Could be a "bring your own gateway" mode
later.

### Recommendation

Adopt **Option C** as the primary architecture, with:

- a small **local explicit proxy** endpoint for diagnostics and app-specific use;
- an optional **Linux TPROXY fast path** only after the TUN path is stable and tested;
- no system-proxy-only mode that claims protection.

---

## 6. Proposed Rust architecture

### 6.1 Process and privilege model

```mermaid
flowchart TB
    subgraph UserSession["User session (unprivileged)"]
        UI["Tauri 2 UI\nSvelte/TypeScript\nno secrets cached in webview"]
        CLI["pclientctl\noptional"]
    end

    subgraph Service["Privileged system service"]
        IPC["Local IPC server\nUDS / named pipe"]
        CM["Connection Manager\nstate machine"]
        CE["Proxy Chain Engine\nSOCKS5 / HTTP CONNECT"]
        TR["Traffic Router\nTUN + netstack"]
        DNS["DNS Proxy\nDoT / DoH"]
        KS["Kill Switch\nnftables / WFP"]
        NET["OS Network Backend\nroutes, DNS, interfaces"]
        MON["Connection Monitor\nhealth, network changes"]
    end

    subgraph OS["Operating system"]
        TUN["TUN / Wintun"]
        FW["Kernel firewall"]
        PHYS["Physical interface"]
    end

    UI <-->|"authenticated local IPC"| IPC
    CLI <--> IPC
    IPC --> CM
    CM --> CE
    CM --> TR
    CM --> KS
    CM --> MON
    TR --> DNS
    TR --> CE
    TR <--> TUN
    KS --> FW
    NET --> TUN
    NET --> FW
    CE --> PHYS
    DNS --> CE
```

**Privilege boundary:** the UI process is unprivileged and cannot apply firewall rules,
open raw sockets or create a TUN. The daemon runs as a system service with the minimum
capabilities needed. All UI actions are requests; the daemon validates them.

**Why a daemon rather than putting everything in the Tauri backend?** The Tauri app runs
in the user session and may be replaced/updated frequently; firewall and TUN setup must
survive UI crashes and run at boot. A service is the correct lifecycle owner.

**Why not split the chain engine into a separate unprivileged process initially?**
It adds fd-passing and IPC complexity. The daemon is already the network engine; the
important boundary is UI vs daemon. Keep `pclient-core` free of privileged OS calls so
the engine *can* be moved later. Harden the daemon (dedicated UID, capabilities, seccomp,
no shell, minimal dependencies). For a v2, consider an unprivileged engine process that
receives a TUN fd from the privileged helper via `SCM_RIGHTS` on Linux and a duplicated
handle on Windows.

### 6.2 Modules / crates

| Crate / module | Responsibility | Privileged? |
|---|---|---|
| `pclient-core` | Config types, validation, proxy protocols, chain dialer, DNS client, state machine, errors, metrics. No OS firewall/TUN calls. | No |
| `pclient-ipc` | Versioned request/response types, framing, limits, redaction. | No |
| `pclient-platform` | Traits and OS backends: `TunFactory`, `Firewall`, `Router`, `DnsConfig`, `NetworkMonitor`. Linux: nftables/rtnetlink. Windows: WFP/IP Helper/Wintun. | Backend calls privileged |
| `pclient-daemon` | Service lifecycle, orchestration, TUN/netstack, DNS proxy, IPC server, monitor, state persistence. | Yes |
| `pclient-cli` | `status`, `connect`, `disconnect`, `test`, `killswitch disable --force`, diagnostics. | No (talks to daemon) |
| `desktop` | Tauri 2 app + Svelte UI. | No |
| `xtask` | Build, package, leak-test harness, VM orchestration. | No |

Inside `pclient-core`:

```
chain/        chain definition, validation, dialer
protocols/    socks5, http_connect, tls wrappers
dns/          DoT/DoH client, cache, local proxy
config/       serde types, migrations, secret references
monitor/      health probes, state machine
target/       Target (host or IP), endpoint parsing
```

### 6.3 Proxy chain engine

The chain is an ordered list of hops. Each hop has:

- protocol (`socks5`, `socks5-tls`, `http-connect`, `https-connect`);
- endpoint (host or IP + port);
- optional authentication reference (not the secret itself);
- optional TLS settings (SNI, custom CA, certificate pinning);
- per-hop timeouts.

Dial algorithm for target `T`:

```
stream = connect_transport(hop[0])       # TCP, plus TLS if hop[0] requires it
for i in 0..n:
    authenticate(hop[i], stream)
    next = if i+1 < n { hop[i+1].endpoint } else { T }
    stream = CONNECT(hop[i], next, stream)
    # stream is now a tunnel to next
    if i+1 < n and hop[i+1] requires TLS:
        stream = start_tls(stream, hop[i+1].tls)
    # loop speaks hop[i+1] over that transport

return stream
```

A TLS-wrapped hop is nested inside the previous hop's tunnel: the TLS session is
between the client and that hop, not between the previous hop and the target.

Design requirements:

- **Preserve hostnames.** `Target` is `Host(name, port)` or `Ip(addr)`; the final hop
  receives the hostname when the protocol supports it.
- **Per-hop errors.** An error is tagged with the hop index and endpoint for the UI and
  logs; never include credentials in errors.
- **Strict parsing.** SOCKS5 reply codes, address types, reserved fields, HTTP status
  line and headers. Limit header size (for example 8 KiB), number of headers, and total
  handshake time.
- **No HTTP forwarding.** Use `CONNECT` for all TCP. Reject `101`, redirects and
  non-200 responses.
- **Half-close.** Propagate `shutdown` where the upstream supports it; test with proxies
  that do not.
- **No transparent retry.** If a hop fails, fail the flow and transition the connection
  state; do not dial direct or skip a hop.
- **Flow limits.** Max concurrent flows, per-flow buffers, handshake concurrency limit,
  idle timeout, and global memory budget.
- **Cancellation.** A disconnect must cancel in-flight handshakes and flows promptly.
- **Metrics without content.** Counters, latency, error classes; no destination logging
  by default.

The SOCKS5 and HTTP CONNECT codecs should be implemented in-house (small, testable) or
built on a library that supports handshaking over an *existing* stream. `tokio-socks`
is a good reference and works for a single hop, but chaining requires a handshake over an
arbitrary `AsyncRead + AsyncWrite`, so a small internal codec is likely cleaner. Do not
use a full HTTP server framework for a `CONNECT` request.

### 6.4 TUN and traffic router

- Create a TUN interface (`pclient0` on Linux; a Wintun adapter on Windows) with IPv4 and
  IPv6 addresses, MTU 1500 (or 1420 if UDP is added later).
- Set routes so all traffic uses the TUN:
  - IPv4: `0.0.0.0/1` and `128.0.0.0/1` via TUN (more specific than the default route);
  - IPv6: `::/1` and `8000::/1` via TUN;
  - a host route for each proxy endpoint IP via the physical gateway;
  - policy routing / marks so the daemon's own proxy sockets use the physical path.
- Read IP packets from the TUN into `netstack-smoltcp` (smoltcp). The netstack exposes
  TCP streams and UDP sockets.
- For each accepted TCP flow, dial the chain; copy bytes bidirectionally with
  backpressure and idle timeouts.
- For UDP:
  - intercept port 53 and hand it to the DNS proxy;
  - MVP: drop all other UDP and return ICMP port-unreachable where possible, so
    applications can fall back to TCP;
  - later: implement UDP through a single SOCKS5 hop, or a custom UDP-over-TCP/QUIC
    tunnel for multi-hop chains.
- ICMP: optionally answer echo requests locally for diagnostics; do not forward
  arbitrary ICMP through the chain.
- Resource limits: max flows, max pending handshakes, buffer caps, per-flow timeouts.
- Monitor the TUN fd and route state; if the interface disappears, transition to
  `Reconnecting` / `KillSwitchOnly`, never direct.

System-wide versus selected traffic:

- **MVP:** system-wide. All traffic is routed into the TUN by the OS routes.
- **Later:** selected traffic can be implemented with Linux cgroup v2/UID matching or
  Windows WFP application-ID conditions, or with destination CIDR split tunneling. This
  is a separate feature because it interacts with DNS and the kill switch: traffic that
  is "not selected" must either be explicitly allowed outside the tunnel or blocked.
  Do not add split tunneling until the system-wide path is leak-tested.

Performance note: a single userspace netstack can be a throughput bottleneck. `tun-rs`
supports Linux GSO/GRO and multi-queue; `netstack-smoltcp` has a single stack runner.
For the MVP, measure and cap expectations. A Linux TPROXY fast path can be added later
without changing the chain engine.

### 6.5 Connection manager and state machine

States:

```
Disconnected
  └─ connect ─▶ Arming ─▶ Connecting ─▶ Connected
                    │           │
                    │           └─ failure ─▶ Reconnecting / KillSwitchOnly
                    └─ failure ─▶ KillSwitchOnly
Connected ─ failure ─▶ Reconnecting ─ success ─▶ Connected
Connected / Reconnecting ─ stop tunnel ─▶ KillSwitchOnly (firewall armed)
Any ─ disable protection (explicit) ─▶ Disarming ─▶ Disconnected (firewall off)
KillSwitchOnly ─ connect ─▶ Connecting
```

Invariants, enforced by types and tests:

- `Connected` implies kill switch armed, TUN up, DNS proxy running, chain verified.
- `Disconnected` implies kill switch off **only if** the user explicitly disabled it.
- No transition from a failure state to `Disconnected` without an explicit user action.
- The UI's "Disconnect" stops the tunnel but leaves the kill switch armed; the UI shows
  "Blocked." "Disable protection" is a separate action.
- State changes are persisted before/after OS changes in the right order, so a crash
  leaves the safer state.

The manager owns:

- config snapshot and secret references;
- firewall lifecycle;
- TUN/routes/DNS lifecycle;
- chain engine and DNS proxy;
- monitor and reconnect policy;
- IPC commands and event broadcasting.

### 6.6 DNS proxy

- Listen on the TUN DNS address and on loopback (for local apps).
- UDP and TCP port 53.
- Parse with `hickory-proto`; enforce one question, EDNS limits, response size, timeouts.
- Resolve through DoT/DoH over the chain using `hickory-resolver` with a custom
  `ConnectionProvider` (it is generic over the transport) or a small DoT client.
- Cache in memory only; clear on network change, disconnect, reconnect and explicit
  flush.
- If the chain is down, return `SERVFAIL`; do not query the system resolver.
- Log query metadata only if the user enables diagnostics; default off.

### 6.7 Kill switch abstraction

```rust
trait Firewall {
    fn arm(&mut self, policy: &EgressPolicy) -> Result<()>;
    fn set_tunnel(&mut self, iface: Option<&Interface>) -> Result<()>;
    fn update_proxy_endpoints(&mut self, endpoints: &[SocketAddr]) -> Result<()>;
    fn disarm(&mut self) -> Result<()>;
    fn verify(&self) -> Result<FirewallStatus>;
}
```

- `arm` must be idempotent and atomic.
- `verify` checks that the rules/filters are actually present, not just that the last call
  returned success.
- The daemon calls `arm` before creating the TUN; `set_tunnel(Some)` only after the
  chain is verified; `set_tunnel(None)` on tunnel loss.
- `disarm` is only reachable from an explicit user command.
- The policy is generated from validated data; no user-controlled rule strings.

### 6.8 IPC and privilege separation

- **Linux:** Unix domain socket at `/run/pclient/control.sock`, root-owned, non-listable
  parent directory mode `0711`, socket mode `0600` and owned by exactly one authorized
  desktop UID; verify both ends with kernel peer credentials (`SO_PEERCRED`). The daemon
  does not accept arbitrary commands; only typed requests.
- **Windows:** named pipe `\\.\pipe\pclient-control` with a protected DACL for LocalSystem
  and one authorized desktop SID; verify the connecting peer SID. Do not expose a network
  TCP port or a same-user preview pipe as the service endpoint.
- **Framing:** length-prefixed, versioned, bounded messages (for example 1 MiB max);
  JSON or a compact binary format. Reject unknown versions and oversized frames.
- **Secrets:** credentials are sent from the UI to the daemon only when needed; the
  daemon keeps them in `SecretString`/`Zeroizing` memory and never logs them. The UI
  reads from the OS keyring in the user session and does not write secrets to disk.
- **Tauri:** minimal capabilities; no shell plugin; strict CSP; local assets only; no
  remote navigation; no generic "execute" command; one narrow command per action.
- **Updates:** signed updater manifests; verify signatures; never auto-update the
  privileged service without preserving the kill switch state.

### 6.9 Secrets and configuration storage

- Config files contain **references** to credentials, not passwords.
- Linux: optional service config under `/etc/pclient`, root-owned, mode `0600`; state and
  the durable armed marker under `/var/lib/pclient` (root-owned, mode `0700`).
- Windows: optional service config under `%ProgramData%\PClient`, ACL SYSTEM +
  Administrators; the StateStore refuses an unprotected directory.
- Credentials: OS keyring via `keyring` (Secret Service/KWallet on Linux, Credential
  Manager on Windows). The UI reads them in the user session and passes them to the
  daemon over IPC for the session only.
- Auto-connect before login cannot use the user's login keyring. Either do not support
  it in the MVP, or use a machine-scoped secret protected by the OS (TPM/DPAPI) with a
  clear trade-off. Do not silently store plaintext.
- If the daemon crashes while the UI is closed, it may not be able to re-read the user's
  keyring. It should stay in `KillSwitchOnly` and wait for the UI to supply credentials,
  rather than opening the network. Auto-reconnect after a daemon crash is a reason to
  consider an opt-in machine-scoped secret later.
- Disable core dumps for the daemon, or ensure secrets are not in crash reports; use
  `zeroize`, avoid `Debug` on secret types, redact `tracing` fields.
- Config validation: schema version, max hops, valid ports, no unspecified/multicast
  endpoints, valid TLS names, no duplicate/cyclic chain definitions, allowed protocols
  per mode, and explicit rejection of UDP settings in TCP-only mode.

### 6.10 Configuration sketch

```toml
version = 1
mode = "tun"                 # tun | local-proxy (diagnostic)
auto_connect = false

[protection]
kill_switch = true
allow_lan = false
ipv6 = "tunnel"              # tunnel | block
reconnect_initial_ms = 500
reconnect_max_ms = 30_000
reconnect_jitter = true

[dns]
mode = "dot"                 # dot | doh | plain-tcp
server = "1.1.1.1:853"
server_name = "one.one.one.one"
bootstrap = ["1.1.1.1", "1.0.0.1"]

[[chains]]
id = "default"
name = "Default chain"

[[chains.hops]]
protocol = "socks5"
host = "198.51.100.10"
port = 1080
auth_ref = "keyring:pclient/default/hop0"
timeout_ms = 10_000

[[chains.hops]]
protocol = "https-connect"
host = "proxy2.example.net"
port = 443
tls_server_name = "proxy2.example.net"
timeout_ms = 10_000
```

No password appears in this file. `auth_ref` is resolved by the UI from the keyring and
sent to the daemon only for the session.

---

## 7. Rust library evaluation

Versions below were checked on 2026-12-05. Pin exact versions in `Cargo.lock`; re-check
maintenance and advisories before release.

| Crate | Version | Role | Assessment |
|---|---:|---|---|
| `tokio` | 1.x | Async runtime, TCP/UDP, timers, signals | De facto standard; mature; use multi-thread runtime in daemon, current-thread for UI bridge if needed. |
| `rustls` | 0.23.48 | TLS | Memory-safe, no OpenSSL; choose `ring` or `aws-lc-rs` provider deliberately; support TLS 1.2/1.3; no insecure bypass. |
| `tokio-rustls` | 0.26.6 | Async TLS | Standard pairing with tokio/rustls. |
| `rustls-platform-verifier` | 0.7.1 | OS trust store | Uses platform roots; good for proxy TLS. For DNS resolvers, pin known roots if desired. |
| `webpki-roots` | 1.0.12 | Bundled roots | Alternative for deterministic roots; choose one strategy and document it. |
| `tokio-socks` | 0.5.3 | SOCKS5 client reference | Mature and widely used, but chaining needs handshakes over an existing stream; likely implement a small internal codec or adapt. Do not use for UDP in MVP. |
| `httparse` | 1.10.1 | HTTP CONNECT response parsing | Tiny, fast, no_std-friendly; ideal for strict CONNECT parsing. |
| `hyper` | 1.13.0 | HTTP | Overkill for CONNECT; may be useful for DoH later. Avoid adding a full server stack. |
| `hickory-proto` | 0.26.4 | DNS wire format, DoT/DoH messages | Mature; use for parsing and message construction. |
| `hickory-resolver` | 0.26.4 | DNS resolver/cache | Generic over `ConnectionProvider`, so it can be pointed at a DoT-over-chain transport. Verify API stability. |
| `hickory-server` | 0.26.4 | Local DNS server | Useful for the UDP/TCP DNS proxy; or implement a small listener on top of `hickory-proto`. |
| `tun-rs` | 2.8.20 | TUN/TAP, Linux GSO/GRO, Wintun | Cross-platform, actively maintained, production-oriented; use `wintun-embed` on Windows, offload on Linux. Review its unsafe/platform code. |
| `tun` | 0.8.16 | Alternative TUN | Widely used; fewer Windows/performance features than `tun-rs`. |
| `netstack-smoltcp` | 0.2.5 | TUN packets ↔ TCP streams/UDP | Small (≈1.5k SLoC) and focused; built on `smoltcp`. Young, so audit and add extensive tests; fallback is to integrate `smoltcp` directly. |
| `smoltcp` | 0.14.0 | Userspace TCP/IP | Mature for embedded/Userspace; understand its limitations (no full Linux feature parity). |
| `socket2` | 0.6.5 | Socket options, marks, bind-to-device | Needed for routing-loop prevention and socket tuning. |
| `rtnetlink` | 0.24.0 | Linux routes/links | Async netlink; avoids shelling out to `ip`. Pair with `netlink-packet-route`. |
| `nftnl` | 0.9.4 | Linux nftables via libnftnl | Maintained by Mullvad; low-level and somewhat rough. Production candidate. Requires system `libnftnl`. |
| `rustables` | 0.9.0 | nftables abstraction | Pure-ish alternative; smaller ecosystem; evaluate before choosing. |
| `nftables` | 0.6.3 | nftables JSON API | Requires `nft` binary/libnftables JSON; less ideal for a security-critical daemon. |
| `wfp` | 0.3.0 | Windows WFP wrappers | Maintained by Mullvad; supports persistent providers/sublayers/filters and boot-time flags. Still must audit unsafe and test on target Windows builds. |
| `windows` | 0.101.0 | Windows APIs (service, IP Helper, Wintun, DNS) | Official Microsoft bindings; large but standard. |
| `windows-service` | 0.8.1 | Windows service lifecycle | Maintained by Mullvad; good fit. |
| `keyring` | 3.6.3 | OS credential storage | Cross-platform; Linux needs a Secret Service/KWallet session. Call from the UI, not a system daemon. |
| `secrecy` | 0.10.3 | Secret wrappers | Prevents accidental logging/copying; pair with `zeroize`. |
| `zeroize` | 1.9.2 | Memory wiping | Standard; use for credentials and keys. |
| `interprocess` | 2.4.11 | Local IPC (UDS/named pipes) | Convenient cross-platform abstraction; verify Windows ACL support. Otherwise use `tokio::net::UnixListener` + `tokio::net::windows::named_pipe`. |
| `tokio-util` | 0.7.20 | Framed codecs | Length-delimited IPC framing. |
| `serde` / `toml` | 1.0.229 / 1.2.3 | Config | Standard; deny unknown fields; version the schema. |
| `tracing` / `tracing-subscriber` | 0.1.44 / 0.3.23 | Logging | Structured logs with redaction; no secrets/destinations by default. |
| `clap` | 4.6.10 | CLI | Standard. |
| `proptest` | 1.12.0 | Property tests | Protocol/state-machine invariants. |
| `tauri` | 2.13.0 | Desktop UI shell | Lightweight, capability-based permissions, native installers. Webview is a security boundary; keep it unprivileged. |
| `iced` | 0.14.0 | Native Rust UI alternative | Lower webview attack surface, but more work to achieve the polished 1.1.1.1-style UI. Consider if the webview is unacceptable. |
| `tauri-plugin-single-instance` | 2.5.5 | One UI instance | Useful; ensure a second launch focuses the existing window. |
| `tauri-plugin-autostart` | 2.7.0 | Launch at login | UI autostart is separate from the system service; the service must start at boot. |
| `tauri-plugin-updater` | 2.14.1 | Signed updates | Sign manifests; do not auto-update the privileged service without state checks. |

### 7.1 Rejected or deferred

- **OpenSSL bindings:** larger attack surface and packaging burden; rustls is preferred.
- **Electron:** too heavy for a lightweight privacy app; Tauri is a better fit.
- **Slint:** GPL/commercial licensing complexity for a product; not chosen.
- **`egui`:** excellent for tools, less suitable for a polished consumer UI; immediate-mode
  styling and accessibility are weaker for this use case.
- **Full HTTP proxy server frameworks:** unnecessary for `CONNECT`; increase surface.
- **Custom crypto:** never. Use rustls, OS keyring and standard primitives.
- **Libraries that shell out to `iptables`/`netsh` with string interpolation:** rejected
  for the security-critical path.

### 7.2 UI framework decision

**Tauri 2 + Svelte/TypeScript** is recommended because:

- The UI is small and mostly static; a webview gives precise control over the circular
  button, animations and responsive layout.
- Tauri produces small binaries and uses the OS webview, unlike Electron.
- Tauri 2's capability model denies native access by default; the UI can be restricted to
  a handful of IPC commands.
- The UI is unprivileged; the daemon is the security boundary.

Trade-offs:

- WebView security and platform differences (WebKitGTK on Linux, WebView2 on Windows).
- A webview adds dependencies and potential CVEs; keep it updated and apply a strict CSP.
- If the threat model requires no web engine at all, `iced` is the fallback. That would
  significantly increase UI development time.

---

## 8. Proxy chain configuration and limitations

### 8.1 User flow

1. Add a hop: choose protocol, host, port, optional auth, optional TLS.
2. Reorder hops by drag and drop.
3. Test a hop: tests the prefix up to that hop (because a later hop cannot be reached
   without the earlier ones).
4. Test the chain: dials through all hops to a canary target and performs a TLS
   handshake if configured.
5. Save: validate and store; secrets go to the OS keyring.
6. Connect: the daemon revalidates and applies.

### 8.2 Supported combinations (MVP)

- SOCKS5 over TCP, with or without username/password.
- HTTP `CONNECT` over TCP, with or without Basic auth.
- HTTPS proxy: TLS to the proxy, then HTTP `CONNECT`.
- SOCKS5 over TLS (explicit, non-standard transport).
- Any sequence of the above for **TCP**.

### 8.3 Unsupported / limited

- **UDP:** blocked in the MVP. SOCKS5 `UDP ASSOCIATE` is not chainable through HTTP; even
  all-SOCKS5 multi-hop UDP requires custom encapsulation and is not widely supported.
- **ICMP:** not forwarded; optional local echo reply.
- **HTTP forward proxy:** not used; only `CONNECT`.
- **Proxy protocols:** Shadowsocks, Trojan, VMess, etc. are out of scope for the MVP.
  They could be added as separate transports later; do not pretend they are SOCKS5.
- **Authentication schemes:** Basic and SOCKS5 user/pass only; no NTLM/Kerberos/Digest
  initially.
- **Transparent proxy auto-discovery (WPAD/PAC):** not a security mechanism; ignore.
- **IPv6 proxy endpoints:** support if the OS and hop support it; otherwise show a clear
  error. Do not silently fall back to IPv4 direct.

### 8.4 Validation rules

- 1–8 hops (UI can allow fewer; hard cap in the daemon).
- Host must be a valid DNS name or IP; ports 1–65535; reject unspecified/multicast
  addresses for proxy endpoints (allow loopback/private with a warning for local proxies).
- TLS server name must be a valid DNS name; no IP SAN mismatch.
- Auth is required/allowed per protocol; never send credentials over a plaintext proxy
  without a warning.
- No chain may include the target itself as a proxy endpoint in a way that creates a
  loop; detect obvious cycles in the hop list.
- Max handshake time, max total chain time, max header size.
- A chain with a hop that does not support the chosen target address family must be
  rejected at test time, not at first user traffic.
- UDP/QUIC features cannot be enabled with a chain containing an HTTP hop.

---

## 9. User interface

> The shipped desktop app is deliberately narrower than this design sketch. It shows the
> service state, lets the user choose a profile and chain, stores proxy credentials in the
> OS keyring, and offers Connect, Disconnect and Disable protection. Latency, exit IP,
> traffic counters, manual chain editing, tray integration and start-at-login are not in
> this release. The design below remains the target for later versions.

### 9.1 Main window

Minimal, centered, approximately 380 × 560 px (resizable with a compact minimum).

```
┌──────────────────────────────────────┐
│  ◈  PClient                    ⚙  —  × │
│                                      │
│                                      │
│              ╭──────────╮            │
│              │          │            │
│              │    ⏻     │            │
│              │          │            │
│              ╰──────────╯            │
│                                      │
│               Protected              │
│         Connected through 3 hops     │
│                                      │
│      Entry ──▶ Middle ──▶ Exit       │
│       12 ms     34 ms     58 ms      │
│                                      │
│   Exit IP       203.0.113.7          │
│   DNS           Encrypted (DoT)      │
│   On drop       Traffic blocked ✓    │
│                                      │
│   ┌──────────────────────────────┐   │
│   │ Connection details        ▸  │   │
│   └──────────────────────────────┘   │
└──────────────────────────────────────┘
```

- Logo: simple shield/ring mark; no stock VPN clichés.
- Large circular button: 160–180 px; click to connect/disconnect; clear hover/focus;
  keyboard accessible.
- Status ring colors:
  - gray: disconnected, unprotected;
  - amber/pulsing: arming/connecting/reconnecting;
  - green/blue: connected/protected;
  - red: error;
  - shield: kill-switch-only (blocked).
- Status text exactly: `Connecting`, `Connected`, `Disconnected`, `Reconnecting`,
  `Blocked`, `Error`.
- A short secondary line: "Traffic is blocked if the tunnel drops" when kill switch is on.
- Connection details expandable: chain path, protocol per hop, latency, exit IP, DNS mode,
  bytes up/down (optional), not a dashboard.
- No fake "speed" gauges, no world map, no excessive statistics.

### 9.2 Settings panel

A compact slide-over or second screen:

```
Protection
  [x] Kill switch
      Blocks all traffic if the chain fails
  [ ] Allow local network
      May expose local hostnames; off by default
  IPv6:  (•) Tunnel   ( ) Block
  DNS:   (•) Encrypted (DoT)   ( ) Plain (not recommended)

Proxy chain: Default
  ┌──────────────────────────────────┐
  │ ≡  SOCKS5   proxy1.example:1080  │
  │    ● 12 ms                  ⋮    │
  ├──────────────────────────────────┤
  │ ≡  HTTPS    proxy2.example:443   │
  │    ● 34 ms                  ⋮    │
  └──────────────────────────────────┘
  [+ Add hop]   [Test chain]

Startup
  [ ] Launch at login
  [ ] Connect automatically
```

- Reorder with drag handles; keyboard alternative (move up/down).
- "Test" shows the prefix being tested, not a false per-hop result.
- Saving a chain with plaintext auth shows a warning and a link to "Use TLS."
- Disabling the kill switch while connected requires disconnect + confirmation; explain
  that traffic will no longer be protected.
- "Quit" does not disable the kill switch; it leaves the daemon/service running and the
  tunnel state intact (or blocked). This must be explicit.

### 9.3 Accessibility and polish

- Full keyboard navigation and visible focus rings.
- Screen-reader labels for the connect button and status.
- `prefers-reduced-motion` disables the pulse/spin animations.
- Contrast ratio at least 4.5:1; do not rely on color alone for status.
- No dark patterns; no "secure" claim unless the state machine says protected.
- Window close minimizes to tray by default (optional); tray menu has Connect,
  Disconnect, status text, and Quit.
- First-run onboarding: explain what a chain is, that more hops cost latency, and that
  the kill switch is fail-closed.

### 9.4 Visual direction

- Neutral background (near-white / near-black), one accent color.
- Cloudflare-inspired but not a clone: warm orange accent or calm blue, soft ring,
  generous whitespace, medium-weight typography.
- Rounded cards (12–16 px), subtle borders, no glassmorphism overload.
- Typography: Inter/Geist or system UI; monospace only for IPs/ports.
- Motion: one 300–600 ms ring transition; no continuous distracting animation when
  connected.

---

## 10. Security and threat model

### 10.1 Assets

- User's public IP and location.
- DNS queries and destination names.
- Traffic content and metadata.
- Proxy credentials.
- Integrity of the kill switch, routes, DNS settings and daemon configuration.
- Availability of the user's network (avoid locking them out).

### 10.2 Adversaries

- Local network / Wi-Fi operator / ISP.
- Destination server and third parties.
- Proxy operators (honest-but-curious, malicious, or colluding).
- Malware on the host (user-level and admin-level).
- Other local users/processes.
- Network attackers (MITM, downgrade, injection).
- Supply-chain attackers (crates, build, installer, update channel).

### 10.3 Threat table

| Threat | Impact | Mitigation | Residual risk |
|---|---|---|---|
| Direct traffic before/after connect | IP leak | Arm firewall before TUN; remove only explicit; early-boot rules | Pre-install/first-run window; admin malware |
| DNS query outside tunnel | Browsing history leak | Intercept 53; DoT/DoH via chain; block external 53; no fallback | App-level DoH to tunneled IP; resolver trust |
| IPv6 bypass | IP leak | Route IPv6 into TUN or block global IPv6; firewall covers inet6 | Broken IPv6-only networks if blocked |
| Proxy hop dies, app retries direct | IP leak | Kill switch default-deny; no direct fallback; state machine | App may fail, not leak |
| Daemon crash | Leak | Kernel firewall persists; TUN loss blocks; service restart | Rule removal by admin/other firewall |
| Reboot/sleep/network change | Leak window | Early boot rules; re-arm before reconnect; network monitor | Firmware/driver behavior |
| Proxy credentials stolen | Account compromise | TLS to proxy; OS keyring; no logs; zeroize; warn on plaintext | Compromised endpoint or host |
| Malicious proxy responses | Crash/RCE | Strict parsers, bounds, fuzzing, timeouts; no unsafe in parsers | Implementation bugs |
| Malicious exit sees plaintext HTTP | Content leak | UI warning; recommend HTTPS; no claim of encryption | User chooses HTTP |
| Chain correlation | Deanonymization | Multiple independent hops; no logs; timing padding not in MVP | Global adversary/collusion |
| TLS MITM | Content/credentials | rustls validation; no insecure toggle; optional pinning | Compromised CA/OS trust store |
| IPC spoofing/abuse | Unauthorized control | UDS peer creds / named pipe ACL; typed commands; no generic exec | Same-user malware |
| Config tampering | Weakened protection | Root-owned config; daemon validation; signatures optional | Admin malware |
| Supply chain | RCE/backdoor | Lockfile, `cargo-deny`, `cargo-audit`, SBOM, signed releases, minimal deps | Upstream compromise |
| Lockout | Loss of connectivity | Desktop-first; explicit warning; local recovery CLI; allow DHCP; don't block loopback | User enables strict mode remotely |

### 10.4 Out of scope

- Anonymity against a global passive adversary.
- Protecting a machine with a compromised kernel/firmware.
- Protecting traffic from other devices behind the host (unless forwarding is blocked).
- DRM/captive portal bypass.
- Hiding the fact that the user connects to a proxy (traffic analysis).
- Full WebRTC/browser fingerprinting protection.
- Malicious proxy operators beyond the trust distribution described.
- macOS until a NetworkExtension design is done.

---

## 11. Testing strategy

No leak-protection claim is valid without executed tests on real hardware.

### 11.1 Unit tests

- SOCKS5 greeting, method selection, auth, CONNECT request/reply, IPv4/IPv6/domain
  address types, error codes, truncated messages.
- HTTP CONNECT request formatting, response parsing, status codes, header limits,
  proxy auth, malformed responses.
- TLS configuration: SNI, certificate validation, custom CA, no insecure bypass.
- Chain dialer: nesting order, per-hop auth, hostname preservation, timeout/cancel,
  error attribution.
- Config validation and migrations.
- State machine: property tests for invariants (no `Disconnected` while armed; no
  `Connected` without firewall/TUN; explicit disable only).
- DNS message parsing, cache behavior, truncation/TCP fallback, no system fallback.
- Firewall policy generation: golden tests for nftables/WFP policies; no user string
  injection.
- IPC framing: bounds, versioning, malformed input.

### 11.2 Protocol integration tests

Run local test proxies in Docker/VMs:

- SOCKS5: Dante, gost, 3proxy, or a small test server.
- HTTP CONNECT: Squid, Tinyproxy, or a test server.
- Auth success/failure, unsupported command, slow response, connection reset, malformed
  reply, half-close, large headers.
- Mixed chains: SOCKS5→HTTP, HTTP→SOCKS5, three hops, TLS-wrapped.
- Failure injection: kill a middle hop, drop packets with `tc netem`, add latency,
  reorder, reset.
- Verify the target sees only the exit IP; verify each hop's logs (in the test lab) see
  only the expected next hop.

### 11.3 Leak tests (manual + automated where possible)

Use a VM with a second network interface and `tcpdump` on the physical interface.

- Connect/disconnect 100 times; assert no packets to non-proxy destinations while armed.
- `curl` through the proxy; `dig @8.8.8.8`; `dig` via the system resolver; DNS-over-HTTPS
  from a browser; IPv6 test; WebRTC test page.
- Kill the daemon with `SIGKILL`; assert no direct egress and DNS fails.
- Reboot with armed state; capture packets before the daemon starts.
- Sleep/resume; change Wi-Fi/Ethernet; unplug cable; assert re-arm before reconnect.
- Kill a middle proxy; assert `Reconnecting`, no direct fallback.
- Exhaust file descriptors / memory; assert fail-closed, no panic-induced open state.
- Check firewall rules with `nft list ruleset` / WFP enumeration after each state.
- Verify DNS resolver egress IP via a resolver echo service; verify no query to the ISP
  resolver.
- Verify IPv6 global traffic is absent on the physical interface.
- Verify local LAN exception (if enabled) does not allow internet egress.

### 11.4 Crash and recovery tests

- `SIGKILL` daemon; power-loss VM snapshot; reboot; service restart loop.
- Corrupt state file; missing TUN; missing firewall table; stale routes.
- Uninstall/reinstall; upgrade while connected; downgrade.
- Windows BFE restart; Windows Fast Startup; Linux `systemctl restart nftables`.
- Recovery command from a local console; confirm it requires explicit confirmation and
  restores connectivity.

### 11.5 Security and quality gates

- `cargo fmt --check`, `cargo clippy -- -D warnings`.
- `cargo test` on Linux and Windows.
- `cargo audit`, `cargo deny` (licenses, advisories, duplicate versions, sources).
- `cargo fuzz` for SOCKS5, HTTP CONNECT, DNS, IPC and config parsers.
- `cargo miri` for unsafe-free crates where feasible; audit all `unsafe` in platform
  crates (WFP, nftnl, Wintun, TUN).
- SBOM and reproducible-ish builds; signed installers and updater manifests.
- Threat-model review of every new dependency; avoid GPL-incompatible licenses if the
  product is closed-source.
- Penetration test of the IPC boundary and the privileged daemon.

### 11.6 Performance

- `iperf3` through 1/2/3 hops; compare direct, single-hop, chain.
- Latency per hop and end-to-end; DNS latency; connection setup time.
- CPU/memory at idle and under load; battery impact.
- Thousands of concurrent flows; FD limits; handshake storms.
- MTU/path MTU; large downloads; video; failure recovery time.

### 11.7 Acceptance criteria for "protected"

A build may call itself "protected" only when:

1. Firewall rules are verified present and default-deny.
2. TUN is up and routes point into it.
3. DNS proxy is the only resolver and external 53 is blocked.
4. IPv6 is tunneled or blocked.
5. Chain is verified end-to-end.
6. The monitor is running.
7. The leak test matrix passes on the target OS build.
8. Crash/reboot tests pass.
9. No credentials appear in logs or core dumps.

Until then, the UI should say "Connecting" or "Limited protection," not "Protected."

---

## 12. MVP and roadmap

### MVP definition (Linux and Windows together)

- One chain, 1–8 hops, SOCKS5 and HTTP CONNECT, user/pass auth, optional TLS.
- TCP only; UDP blocked (documented).
- TUN system-wide routing with userspace netstack (Linux TUN, Windows Wintun).
- DNS proxy with DoT through the chain; external DNS blocked.
- nftables kill switch (Linux) and WFP kill switch (Windows), both with early-boot
  persistence, crash persistence and explicit disable.
- Tauri UI: profile/chain selection, minimal status, connect/disconnect, explicit disable,
  keyring credentials for `keyring:` hops.
- CLI for status/connect/disconnect/test, explicit protection disable and recovery.
- Logs redacted; config root-owned; secrets in keyring.
- Test matrix for Linux and Windows in VMs and on real hardware.

### Phase plan

| Phase | Deliverable | Est. | Exit criteria |
|---|---|---:|---|
| 0 | This architecture document, ADRs, threat model | 2–3 days | Design reviewed; decisions accepted |
| 1 | `pclient-core`: chain engine, SOCKS5/HTTP CONNECT, config, CLI test | 2 weeks | Interop tests with local proxies; fuzz clean; no OS privileges |
| 2a | Linux daemon: TUN, netstack, router, DNS DoT, nftables kill switch | 3–4 weeks | Leak tests pass on Linux VM; crash/reboot tests; no direct egress |
| 2b | Windows daemon: Wintun, WFP, service, DNS, routing | 3–4 weeks | Leak tests pass on Windows VM/real hardware; boot-time WFP verified |
| 3 | Tauri UI + IPC + keyring + profiles | 2–3 weeks | Full connect/disconnect flow; accessibility; no UI privileges |
| 4 | Packaging, signed installers, recovery tooling, docs | 2–3 weeks | Signed installers; SBOM; test report; known limitations documented |

**Total:** roughly 13–17 weeks for one experienced engineer, with phases 2a and 2b
developed in parallel where possible. Windows is not a one-week port; WFP and Wintun
need their own test lab. Do not silently ship a Linux-only build and call it the MVP.

### What is deliberately not in MVP

- UDP/QUIC proxying.
- Split tunneling by app or destination.
- macOS.
- Shadowsocks/Trojan/WireGuard transports.
- Load balancing or automatic proxy selection.
- Anonymity-network features.
- Auto-connect before login using a machine secret.
- Advanced obfuscation/DPI evasion.

### Risk register

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| Userspace netstack performance/quality | Medium | Medium | Benchmark early; cap flows; TPROXY fast path later |
| WFP complexity/boot gap | Medium | High | Use `wfp` crate; test real reboots; boot-time + persistent; Windows VM lab |
| nftables conflicts | Medium | Medium | Dedicated table; test with ufw/firewalld/Docker; no global flush |
| UDP expectations | High | Medium | Clear UI/docs; block safely; plan UDP design |
| Keyring unavailable in service | Medium | Medium | UI reads secrets, daemon holds session-only; no auto-connect before login |
| Tauri webview CVEs | Medium | Medium | Strict CSP/capabilities; update; unprivileged UI; consider `iced` fallback |
| Lockout | Low/Medium | High | Local recovery CLI; warnings; allow loopback/DHCP; test in VM |
| Supply chain | Medium | High | Lockfile, audit/deny, SBOM, signed releases, minimal deps |

---

## 13. Project folder structure

Implemented layout:

```
pclient/
├── Cargo.toml                     # daemon/CLI workspace (UI excluded)
├── Cargo.lock
├── rust-toolchain.toml
├── deny.toml
├── README.md
├── pclient.example.toml
├── pclient.local.toml             # CLI-only local test
├── pclient.tor.toml               # CLI-only Tor test
├── docs/
│   └── ARCHITECTURE.md
├── crates/
│   ├── pclient-core/
│   │   ├── src/
│   │   │   ├── protocols/         # SOCKS5, HTTP CONNECT, TLS
│   │   │   ├── auth.rs
│   │   │   ├── chain.rs
│   │   │   ├── config.rs
│   │   │   ├── dns.rs
│   │   │   └── target.rs
│   │   └── tests/
│   ├── pclient-ipc/
│   │   └── src/
│   │       ├── client.rs
│   │       ├── unix.rs            # UID-authenticated Unix socket
│   │       └── windows.rs         # SID-authenticated named pipe
│   ├── pclient-daemon/
│   │   └── src/
│   │       ├── main.rs
│   │       ├── service.rs         # state machine, lock, marker, recovery
│   │       ├── tunnel.rs          # netstack, TCP relay, DNS relay
│   │       ├── resolver.rs        # DoT service
│   │       ├── platform/linux.rs  # nftables, routing, TUN
│   │       ├── platform/windows.rs
│   │       ├── platform/windows/wfp.rs
│   │       └── windows_service_main.rs
│   └── pclient-cli/
├── apps/
│   └── pclient-ui/
│       ├── src/                   # Svelte 5 UI
│       ├── src-tauri/             # Tauri commands and keyring access
│       └── package.json
├── packaging/
│   ├── linux/
│   │   ├── pclient.service.in
│   │   └── pclient-early.service
│   └── windows/
│       ├── install-service.ps1
│       └── uninstall-service.ps1
├── scripts/
│   ├── install-linux.sh
│   ├── uninstall-linux.sh
│   ├── local_test_proxy.py
│   └── test_linux_protection.py
└── .github/workflows/ci.yml
```

---

## 14. Build, install and packaging

### Linux

Prerequisites:

- Rust stable (MSRV pinned in `rust-toolchain.toml`).
- `nftables` and `iproute2` (`nft` is invoked by absolute path).
- Kernel with TUN and nf_tables; `/dev/net/tun` available.
- For the UI only: `libwebkit2gtk-4.1-dev`, `libgtk-3-dev`, `librsvg2-dev`,
  `patchelf`, Node.js and npm.

Build and install:

```bash
cargo build --locked --release
sudo scripts/install-linux.sh --user "$USER"
cd apps/pclient-ui && npm ci && npm run tauri build
sudo apt install ./src-tauri/target/release/bundle/deb/*.deb
```

The installed service runs as root because it must create a TUN device, program
nftables, install policy routes and mark sockets. It drops into a hardened systemd unit
with a private runtime/state directory and a single authorized client UID. The service
does not run the UI, and the UI never receives root or firewall privileges.

The durable armed marker and nftables policy are independent of service lifetime.
`pclient-early.service` runs `pclientd --restore` before `network-pre.target`, so a
protected machine is blocked before interfaces are configured, even if the main service
has not started yet. The main service also restores before it loads an optional service
config. Use `pclientd --recover --state-dir /var/lib/pclient` for explicit administrator
recovery.

### Windows

- Rust MSVC toolchain; WebView2 runtime; WiX/NSIS for the UI installer.
- Put the official `wintun.dll` next to `pclientd.exe`. The service refuses to start the
  network backend without it.
- `packaging/windows/install-service.ps1` installs `pclientd` as an auto-start LocalSystem
  service, protects `%ProgramData%\PClient` with an explicit ACL, authorizes one desktop
  SID and configures restart-on-failure.
- WFP persistent filters and boot-time filters are independent of the service process.
  Dynamic tunnel and proxy permits are recreated by the service after restart.
- The uninstaller first stops the service, runs explicit recovery to remove the WFP
  objects, and only then deletes the binaries and state.
- Code-signing and signed updater manifests are required before public distribution;
  they are not part of this repository yet.

### macOS (deferred)

A proper macOS client needs `NSSystemExtension`/NetworkExtension entitlements, not just
root + `utun`. PF is not a complete substitute. Do not promise macOS until that design is
done and notarized.

---

## 15. Resolved decisions and remaining questions

Resolved on 2026-12-05:

1. **Platforms:** Linux and Windows are developed together. Both must pass the leak matrix
   before the MVP is declared complete; neither is a follow-up port.
2. **UI:** Tauri 2 with a Svelte/TypeScript frontend. The webview stays unprivileged and
   gets one narrow command per action, strict capabilities and a strict CSP.
3. **Routing:** full-device TUN with a userspace netstack. TCP is proxied in the MVP;
   UDP and QUIC are explicitly blocked, not silently leaked or claimed as supported.
4. **Kill switch:** installed before the tunnel and kept armed through disconnect, daemon
   crash, sleep and network changes. It is removed only by an explicit "Disable
   protection" action, and the UI must never describe an untested state as "protected".
5. **First implementation step:** a CLI-only chain engine, `pclient-core` plus
   `pclient-cli`, before any TUN, firewall or UI code. This is implemented in
   `crates/` (see section 17).
6. **Process model:** a privileged daemon owns TUN, netstack, DNS and firewall. The UI
   talks to it over authenticated local IPC and never applies firewall rules.
7. **DNS:** DoT through the chain for the MVP; DoH can be added later. Plain DNS to the
   local system resolver is not a fallback.
8. **Credentials:** no auto-connect before login. The UI reads the OS keyring and passes
   credentials to the daemon for the session only; config files contain references, not
   passwords.
9. **Proxy protocols:** SOCKS5 and HTTP CONNECT, including TLS-wrapped variants.
   Shadowsocks, Trojan and WireGuard are later transports.

Remaining questions:

1. **UDP roadmap.** Block UDP in the MVP; design a separate UDP transport (single-hop
   SOCKS5 or a custom tunnel) only after TCP is leak-tested. Do not claim "full traffic"
   without it.
2. **IPv6 default.** Route it through the TUN if the netstack path is solid; otherwise
   offer "Block IPv6" with a clear warning. Never leave IPv6 on the physical interface.
3. **Tauri fallback.** Keep the UI replaceable (iced or another native toolkit) if the
   webview threat or maintenance burden becomes unacceptable.

---

## 16. References

- RFC 1928 — SOCKS Protocol Version 5.
- RFC 1929 — Username/Password Authentication for SOCKS V5.
- RFC 9110 — HTTP Semantics (`CONNECT`).
- RFC 7858 — DNS over TLS.
- RFC 8484 — DNS Queries over HTTPS (DoH).
- Microsoft, *Windows Filtering Platform* documentation, including object management,
  filter flags, ALE layers, and BFE operation:
  <https://learn.microsoft.com/en-us/windows/win32/fwp/>
- Microsoft, *Windows Filtering Platform: Object Management* (persistent and boot-time
  filters).
- nftables wiki, *Atomic Rule Replacement*:
  <https://wiki.nftables.org/wiki-nftables/index.php/Atomic_rule_replacement>
- Mullvad VPN, firewall and kill-switch architecture (Linux nftables, Windows WFP,
  boot-time protection):
  <https://github.com/mullvad/mullvadvpn-app>
- Tauri 2 security and capabilities:
  <https://v2.tauri.app/security/>
- Crate documentation (checked 2026-12-05):
  - `tun-rs`: <https://crates.io/crates/tun-rs>
  - `netstack-smoltcp`: <https://crates.io/crates/netstack-smoltcp>
  - `hickory-resolver`: <https://crates.io/crates/hickory-resolver>
  - `wfp`: <https://crates.io/crates/wfp>
  - `nftnl`: <https://crates.io/crates/nftnl>
  - `keyring`: <https://crates.io/crates/keyring>
  - `rustls`: <https://crates.io/crates/rustls>
  - `tauri`: <https://crates.io/crates/tauri>
- WireGuard for Windows, WFP-based tunnel firewall integration:
  <https://github.com/WireGuard/wireguard-windows>
- Wintun: <https://www.wintun.net/>

---

## 17. Implementation status and next verification work

The design gate is closed: the platform, UI, routing, kill-switch and first-step decisions
are recorded in section 15.

Implemented:

- `crates/pclient-core`: target parsing, `env:`/`keyring:` auth references, TOML config,
  SOCKS5 and HTTP CONNECT clients, TLS-wrapped hops, nested chain dialer, per-hop timings,
  redacted errors and a DNS-over-TLS upstream.
- `crates/pclient-cli`: `validate`, `test` and service control commands.
- `crates/pclient-ipc`: bounded, versioned JSON IPC and authenticated Linux/Windows local
  transports. Service endpoints use a root-owned private directory and one authorized
  client UID on Linux, or a protected named-pipe DACL and one authorized SID on Windows.
- `crates/pclient-daemon`: durable armed marker and state lock, restore-before-config,
  protected state machine, reconnect/backoff, health checks, TUN/netstack TCP relay, UDP
  DNS interception and blocking, encrypted DNS, and explicit recovery.
- Linux platform: nftables table replacement, policy routing, `SO_MARK`, TUN creation,
  route and DNS integration.
- Windows platform: Wintun adapter, interface pinning, routes, `SetInterfaceDnsSettings`,
  persistent and boot-time WFP blocks, dynamic permits, service lifecycle.
- `apps/pclient-ui`: Tauri 2 + Svelte 5, narrow commands, local profile parsing, OS
  keyring credentials, minimal connect/disconnect/disable flow.
- Service installers, systemd unit, Windows PowerShell install/uninstall and recovery
  commands.

Verification completed:

- Core/protocol/config/DNS/CLI/IPC tests and the Linux daemon tests pass in this
  environment.
- `python3 scripts/test_linux_protection.py` passes in isolated user and network
  namespaces. It covers TCP v4/v6 through the chain, DoT DNS, UDP blocking, physical
  bypass attempts, pre-existing sockets, disconnect, crash persistence, cold restore and
  explicit disable.
- The Windows workspace cross-checks with `cargo check --target x86_64-pc-windows-gnu`.
- The frontend builds with Vite and the Tauri backend type-checks against a local
  development sysroot.

Not yet verified:

1. Real-hardware Linux leak tests: sleep/resume, Wi-Fi/Ethernet changes, captive portals,
   IPv6 router advertisements, Docker/ufw/firewalld coexistence and reboot ordering.
2. Native Windows: WFP boot/persistent behaviour, Wintun driver operation, service
   restart, crash, sleep and network changes.
3. Native keyring flows on GNOME/KDE and Windows Credential Manager.
4. Signed installers and reproducible release artifacts.

Until those pass, the product must not claim complete leak protection. The next work is
verification, fuzzing, an interop matrix and release signing — not new transport features.
