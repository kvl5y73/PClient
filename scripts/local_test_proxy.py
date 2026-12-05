#!/usr/bin/env python3
"""Local-only SOCKS5 proxy for exercising pclient without a remote proxy.

TEST ONLY. This proxy has no authentication, no encryption and no privacy
properties. It connects directly from this machine to the requested destination.
It is deliberately bound to 127.0.0.1 by default so it is not exposed to the
network.

Usage:
    python3 scripts/local_test_proxy.py
    python3 scripts/local_test_proxy.py --port 1080
"""

import argparse
import select
import socket
import struct
import sys
import threading

BUFFER_SIZE = 65536


def recv_exact(connection: socket.socket, count: int) -> bytes:
    data = b""
    while len(data) < count:
        chunk = connection.recv(count - len(data))
        if not chunk:
            raise ConnectionError("client closed the connection")
        data += chunk
    return data


def relay(client: socket.socket, upstream: socket.socket) -> None:
    sockets = [client, upstream]
    try:
        while True:
            readable, _, _ = select.select(sockets, [], [], 60)
            for source in readable:
                data = source.recv(BUFFER_SIZE)
                if not data:
                    return
                destination = upstream if source is client else client
                destination.sendall(data)
    except OSError:
        pass


def handle(client: socket.socket, address) -> None:
    upstream = None
    try:
        version, method_count = recv_exact(client, 2)
        if version != 5:
            return
        methods = recv_exact(client, method_count)
        if 0 not in methods:
            client.sendall(b"\x05\xff")
            return
        client.sendall(b"\x05\x00")

        version, command, _reserved, address_type = recv_exact(client, 4)
        if version != 5 or command != 1:
            return

        if address_type == 1:
            host = socket.inet_ntoa(recv_exact(client, 4))
        elif address_type == 4:
            host = socket.inet_ntop(socket.AF_INET6, recv_exact(client, 16))
        elif address_type == 3:
            length = recv_exact(client, 1)[0]
            host = recv_exact(client, length).decode("ascii")
        else:
            client.sendall(b"\x05\x08\x00\x01" + b"\x00" * 6)
            return

        port = struct.unpack("!H", recv_exact(client, 2))[0]
        upstream = socket.create_connection((host, port), timeout=10)
        upstream.settimeout(None)
        client.settimeout(None)

        # Success reply with a placeholder IPv4 bound address.
        client.sendall(b"\x05\x00\x00\x01" + b"\x00" * 6)
        print(f"[proxy] {address[0]}:{address[1]} -> {host}:{port}", file=sys.stderr)
        relay(client, upstream)
    except Exception as error:  # noqa: BLE001 - test server, report and close
        try:
            client.sendall(b"\x05\x01\x00\x01" + b"\x00" * 6)
        except OSError:
            pass
        print(f"[proxy] {address[0]}:{address[1]}: {error}", file=sys.stderr)
    finally:
        try:
            client.close()
        except OSError:
            pass
        if upstream is not None:
            try:
                upstream.close()
            except OSError:
                pass


def main() -> None:
    parser = argparse.ArgumentParser(description="Local-only SOCKS5 test proxy")
    parser.add_argument("--host", default="127.0.0.1", help="bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=1080, help="bind port (default: 1080)")
    args = parser.parse_args()

    if args.host not in ("127.0.0.1", "::1", "localhost"):
        print(
            "warning: this test proxy has no authentication or encryption; "
            "do not expose it to untrusted networks",
            file=sys.stderr,
        )

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((args.host, args.port))
    listener.listen(64)

    print(f"local SOCKS5 test proxy listening on {args.host}:{args.port}", file=sys.stderr)
    print("test only: no auth, no encryption, no privacy", file=sys.stderr)
    print("press Ctrl+C to stop", file=sys.stderr)

    try:
        while True:
            client, address = listener.accept()
            threading.Thread(
                target=handle, args=(client, address), daemon=True
            ).start()
    except KeyboardInterrupt:
        pass
    finally:
        listener.close()


if __name__ == "__main__":
    main()
