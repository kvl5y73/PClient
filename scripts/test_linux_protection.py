#!/usr/bin/env python3
"""Exercise the real Linux service in disposable user/network namespaces."""

import contextlib
import ipaddress
import json
import os
from pathlib import Path
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
IP = "/usr/sbin/ip"
NFT = "/usr/sbin/nft"
PEER4 = "192.0.2.1"
PEER6 = "fd42::1"
PROXY = 11080
APP = 18080
DOT = 18853
QUERY = bytes.fromhex("123401000001000000000000076578616d706c6504746573740000010001")


def run(*args, **options):
    return subprocess.run(args, check=True, text=True, timeout=15, **options)


def read(stream, length):
    result = bytearray()
    while len(result) < length:
        data = stream.recv(length - len(result))
        if not data:
            raise EOFError
        result.extend(data)
    return bytes(result)


def log(directory, kind):
    with (directory / "observed").open("a") as output:
        print(kind, file=output)


def peer(directory):
    # The parent moves the test veth into this namespace before we bind any sockets.
    if sys.stdin.buffer.read(1) != b"1":
        return
    run(IP, "link", "set", "lo", "up")
    run(IP, "addr", "add", f"{PEER4}/24", "dev", "peer0")
    run(IP, "-6", "addr", "add", f"{PEER6}/64", "dev", "peer0", "nodad")
    run(IP, "link", "set", "peer0", "up")

    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(directory / "resolver.pem", directory / "resolver.key")

    class Tcp(socketserver.ThreadingTCPServer):
        daemon_threads = True
        allow_reuse_address = True

    class Udp(socketserver.ThreadingUDPServer):
        daemon_threads = True

    class Tcp6(Tcp):
        address_family = socket.AF_INET6

    class Udp6(Udp):
        address_family = socket.AF_INET6

    class Proxy(socketserver.BaseRequestHandler):
        def handle(self):
            stream = self.request
            stream.settimeout(10)
            version, count = read(stream, 2)
            assert version == 5 and 0 in read(stream, count)
            stream.sendall(bytes([5, 0]))
            version, command, _, address_type = read(stream, 4)
            assert version == 5 and command == 1
            address = ipaddress.ip_address(read(stream, {1: 4, 4: 16}[address_type]))
            port = int.from_bytes(read(stream, 2), "big")
            assert str(address) in (PEER4, PEER6) and port in (APP, DOT)
            stream.sendall(bytes([5, 0, 0, 1, 0, 0, 0, 0, 0, 0]))
            if port == APP:
                log(directory, "proxied-tcp")
                stream.sendall(b"proxied:" + stream.recv(1024))
                return
            with tls.wrap_socket(stream, server_side=True) as encrypted:
                (size,) = struct.unpack("!H", read(encrypted, 2))
                query = read(encrypted, size)
                log(directory, "encrypted-dns")
                reply = query[:2] + b"\x81\x80" + query[4:]
                encrypted.sendall(struct.pack("!H", len(reply)) + reply)

    class Direct(socketserver.BaseRequestHandler):
        def handle(self):
            while data := self.request.recv(1024):
                log(directory, "direct-tcp")
                self.request.sendall(b"direct:" + data)

    class Plain(socketserver.BaseRequestHandler):
        def handle(self):
            data, sock = self.request
            log(directory, f"direct-udp:{self.server.server_address[1]}")
            sock.sendto(b"direct:" + data, self.client_address)

    with contextlib.ExitStack() as stack:
        servers = [
            Tcp((PEER4, PROXY), Proxy),
            Tcp((PEER4, APP), Direct),
            Tcp6((PEER6, APP), Direct),
            Udp((PEER4, 53), Plain),
            Udp6((PEER6, 53), Plain),
            Udp((PEER4, 443), Plain),
            Udp6((PEER6, 443), Plain),
        ]
        for server in servers:
            stack.enter_context(server)
            threading.Thread(target=server.serve_forever, daemon=True).start()
        print("peer ready", flush=True)
        sys.stdin.buffer.read()


def connect(address, port, *, udp=False, physical=False, timeout=2):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        if physical:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"client0\0")
        sock.connect((address, port))
        return sock
    except BaseException:
        sock.close()
        raise


def exchange(address, port, data, **options):
    with connect(address, port, **options) as sock:
        sock.sendall(data)
        return sock.recv(4096)


def blocked(address, port, *, udp=False, physical=False):
    try:
        answer = exchange(
            address, port, b"leak-check", udp=udp, physical=physical, timeout=0.3
        )
    except (TimeoutError, OSError):
        return
    raise AssertionError(f"direct traffic unexpectedly answered on {address}:{port}: {answer!r}")


def wait_for_state(cli, expected):
    deadline = time.monotonic() + 12
    while time.monotonic() < deadline:
        status = json.loads(cli("daemon-status", "--json"))
        if status["state"] == expected:
            return
        time.sleep(0.1)
    raise AssertionError(f"expected {expected!r}, got {status}")


def certificates(directory):
    cert = directory / "resolver.pem"
    key = directory / "resolver.key"
    run(
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-noenc",
        "-subj", "/CN=resolver.pclient.test", "-days", "1",
        "-addext", "subjectAltName=DNS:resolver.pclient.test",
        "-addext", "basicConstraints=critical,CA:FALSE",
        "-keyout", str(key), "-out", str(cert), capture_output=True,
    )
    return cert


@contextlib.contextmanager
def process(*args, **options):
    with subprocess.Popen(args, text=True, **options) as child:
        try:
            yield child
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=5)


def test(directory, binary_dir):
    ca = certificates(directory)
    config = directory / "service.toml"
    config.write_text(
        f"""version = 1
mode = "tun"
[protection]
reconnect_initial_ms = 100
reconnect_max_ms = 500
[dns]
server = "{PEER4}:{DOT}"
server_name = "resolver.pclient.test"
[[chains]]
id = "default"
[[chains.hops]]
protocol = "socks5"
host = "{PEER4}"
port = {PROXY}
timeout_ms = 2000
"""
    )
    daemon = binary_dir / "pclientd"
    socket_path = directory / "service.sock"

    def cli(command, *args):
        return run(
            str(binary_dir / "pclient"), command, "--socket", str(socket_path),
            "--service", *args, capture_output=True,
        ).stdout

    service_args = (
        str(daemon), "--service", "--client-uid", "0", "--socket", str(socket_path),
        "--state-dir", str(directory), "--config", str(config), "--dns-ca", str(ca),
    )
    with process(
        "unshare", "--net", sys.executable, __file__, "--peer", str(directory),
        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
    ) as outside:
        run(IP, "link", "set", "lo", "up")
        run(IP, "link", "add", "client0", "type", "veth", "peer", "name", "peer0")
        run(IP, "link", "set", "peer0", "netns", str(outside.pid))
        run(IP, "addr", "add", "192.0.2.2/24", "dev", "client0")
        run(IP, "-6", "addr", "add", "fd42::2/64", "dev", "client0", "nodad")
        run(IP, "link", "set", "client0", "up")
        outside.stdin.write("1")
        outside.stdin.flush()
        assert outside.stdout.readline().strip() == "peer ready"
        before = (directory / "observed")
        assert exchange(PEER4, APP, b"check") == b"direct:check"
        assert exchange(PEER6, APP, b"check") == b"direct:check"
        assert exchange(PEER4, 53, QUERY, udp=True) == b"direct:" + QUERY
        assert exchange(PEER6, 443, b"check", udp=True) == b"direct:check"

        with process(*service_args, stderr=subprocess.PIPE) as child:
            assert "service listening" in child.stderr.readline()
            with connect(PEER4, APP) as established:
                established.sendall(b"old")
                assert established.recv(128) == b"direct:old"
                baseline = before.read_text().splitlines()
                cli("daemon-connect", "--system-profile")
                wait_for_state(cli, "connected")
                established.settimeout(0.3)
                established.sendall(b"must not leave")
                try:
                    assert not established.recv(128), "pre-existing socket leaked"
                except (TimeoutError, ConnectionResetError):
                    pass
            assert exchange(PEER4, APP, b"test") == b"proxied:test"
            assert exchange(PEER6, APP, b"test") == b"proxied:test"
            for address in (PEER4, PEER6):
                answer = exchange(address, 53, QUERY, udp=True)
                assert answer == QUERY[:2] + b"\x81\x80" + QUERY[4:]
                blocked(address, 53, udp=True, physical=True)
                blocked(address, 443, udp=True)
                blocked(address, APP, physical=True)
            with connect(PEER4, 53) as sock:
                sock.sendall(struct.pack("!H", len(QUERY)) + QUERY)
                assert read(sock, int.from_bytes(read(sock, 2), "big"))[:4] == b"\x12\x34\x81\x80"

            cli("daemon-disconnect")
            wait_for_state(cli, "armed")
            blocked(PEER4, APP)
            blocked(PEER6, 53, udp=True)

            cli("daemon-connect", "--system-profile")
            wait_for_state(cli, "connected")
            child.kill()
            child.wait(timeout=5)

        blocked(PEER4, APP)
        blocked(PEER6, APP)
        # Replace the namespace's kernel rules with an empty set by starting a fresh
        # namespace. The durable marker must still reconstruct the block.
        run("unshare", "--net", sys.executable, __file__, "--boot", str(directory), str(daemon))
        with process(*service_args, stderr=subprocess.PIPE) as child:
            assert "service listening" in child.stderr.readline()
            wait_for_state(cli, "armed")
            blocked(PEER4, APP)
            assert [entry for entry in before.read_text().splitlines()[len(baseline):]
                    if entry.startswith("direct-")] == []
            cli("daemon-disable-protection")
            wait_for_state(cli, "disabled")
            assert exchange(PEER4, APP, b"back") == b"direct:back"
            assert exchange(PEER6, APP, b"back") == b"direct:back"
            assert not (directory / "armed").exists()
    print("PASS: Linux TCP (IPv4/IPv6), UDP and TCP DNS over TLS, UDP block, physical bypass block, existing sockets, disconnect, crash, cold restore, and explicit disable")


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--peer":
        peer(Path(sys.argv[2]))
    elif len(sys.argv) > 1 and sys.argv[1] == "--boot":
        run(sys.argv[3], "--restore", "--state-dir", sys.argv[2])
        rules = run(NFT, "list", "table", "inet", "pclient_guard", capture_output=True).stdout
        assert "policy drop" in rules
    elif len(sys.argv) > 1 and sys.argv[1] == "--isolated":
        assert os.geteuid() == 0 and os.readlink("/proc/self/ns/net") != sys.argv[2]
        test(Path(sys.argv[3]), Path(sys.argv[4]))
    else:
        preferred = Path("/tmp/opencode")
        binary_dir = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / "target/debug"
        with tempfile.TemporaryDirectory(prefix="pclient-", dir=preferred if preferred.is_dir() else None) as directory:
            subprocess.run(
                ["unshare", "--user", "--map-root-user", "--net", sys.executable, __file__,
                 "--isolated", os.readlink("/proc/self/ns/net"), directory, str(binary_dir)],
                check=True, timeout=120,
            )


if __name__ == "__main__":
    main()
