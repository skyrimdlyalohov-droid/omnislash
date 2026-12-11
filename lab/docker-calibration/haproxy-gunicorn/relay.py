#!/usr/bin/env python3
"""Lab-only legacy front parser for the HAProxy + Gunicorn CL.TE stand.

The relay is intentionally wrong in the same way legacy front-ends are:
it delimits the body with Content-Length, then removes Content-Length from the
forwarded request while keeping Transfer-Encoding. Gunicorn therefore reads a
chunked body, consumes the empty chunk, and leaves the surplus byte "G" on the
shared upstream socket. The next victim request becomes "GPOST ...".

This file is part of lab/docker-calibration and is never imported by the
production daemon. It uses only the Python standard library.
"""

from __future__ import annotations

import argparse
import select
import socket
import socketserver
import threading
import time
from typing import Tuple


def _read_until(sock: socket.socket, marker: bytes, limit: int = 1 << 20) -> Tuple[bytes, bytes]:
    """Read until marker, returning (head_including_marker, remainder)."""
    data = bytearray()
    while marker not in data:
        chunk = sock.recv(65536)
        if not chunk:
            raise ConnectionError("peer closed before headers")
        data.extend(chunk)
        if len(data) > limit:
            raise ValueError("header block too large")
    index = data.index(marker) + len(marker)
    return bytes(data[:index]), bytes(data[index:])


def _header_value(head: bytes, name: str) -> str:
    lowered = name.lower().encode()
    for line in head.split(b"\r\n")[1:]:
        key, sep, value = line.partition(b":")
        if sep and key.strip().lower() == lowered:
            return value.strip().decode("latin-1")
    return ""


def _strip_header(head: bytes, name: str) -> bytes:
    lowered = name.lower().encode()
    lines = head.split(b"\r\n")
    kept = [lines[0]]
    for line in lines[1:]:
        key = line.partition(b":")[0].strip().lower()
        if key == lowered:
            continue
        kept.append(line)
    return b"\r\n".join(kept)


def _read_exact(sock: socket.socket, have: bytes, count: int) -> bytes:
    body = bytearray(have)
    while len(body) < count:
        chunk = sock.recv(max(1, count - len(body)))
        if not chunk:
            raise ConnectionError("peer closed inside body")
        body.extend(chunk)
    return bytes(body)


def _drain_available(sock: socket.socket, wait: float = 0.02) -> bytes:
    """Collect bytes already queued by the client without waiting for more."""
    out = bytearray()
    deadline = time.monotonic() + wait
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        readable, _, _ = select.select([sock], [], [], remaining)
        if not readable:
            break
        try:
            chunk = sock.recv(65536, socket.MSG_DONTWAIT)
        except BlockingIOError:
            break
        if not chunk:
            break
        out.extend(chunk)
    return bytes(out)


def _read_response(sock: socket.socket) -> bytes:
    head, rest = _read_until(sock, b"\r\n\r\n")
    transfer = _header_value(head, "Transfer-Encoding").lower()
    if "chunked" in transfer:
        body = bytearray(rest)
        while True:
            if b"\r\n" not in body:
                body.extend(sock.recv(65536))
                continue
            line, _, tail = bytes(body).partition(b"\r\n")
            size = int(line.split(b";", 1)[0].strip() or b"0", 16)
            body = bytearray(tail)
            need = size + 2
            while len(body) < need:
                body.extend(sock.recv(65536))
            body = body[need:]
            if size == 0:
                break
        return head + bytes(body)
    length = int(_header_value(head, "Content-Length") or "0")
    body = _read_exact(sock, rest, length)
    return head + body


class Upstream:
    """One shared origin socket: this is what makes cross-connection CL.TE work."""

    def __init__(self, address: Tuple[str, int]) -> None:
        self.address = address
        self.lock = threading.Lock()
        self.sock: socket.socket | None = None

    def _connect(self) -> socket.socket:
        sock = socket.create_connection(self.address, timeout=5.0)
        sock.settimeout(10.0)
        return sock

    def exchange(self, payload: bytes) -> bytes:
        with self.lock:
            for attempt in (1, 2):
                if self.sock is None:
                    self.sock = self._connect()
                try:
                    self.sock.sendall(payload)
                    return _read_response(self.sock)
                except (ConnectionError, OSError, ValueError):
                    try:
                        if self.sock is not None:
                            self.sock.close()
                    except OSError:
                        pass
                    self.sock = None
                    if attempt == 2:
                        raise
            raise ConnectionError("unreachable")


class Handler(socketserver.BaseRequestHandler):
    upstream: Upstream

    def handle(self) -> None:
        client: socket.socket = self.request
        client.settimeout(30.0)
        try:
            while True:
                head, rest = _read_until(client, b"\r\n\r\n")
                length = int(_header_value(head, "Content-Length") or "0")
                body = _read_exact(client, rest, length)
                surplus = body[length:] + _drain_available(client)
                body = body[:length]
                forwarded = _strip_header(head, "Content-Length")
                if b"connection:" not in forwarded.lower():
                    forwarded = forwarded[:-2] + b"Connection: keep-alive\r\n\r\n"
                payload = forwarded + body + surplus
                response = self.upstream.exchange(payload)
                client.sendall(response)
                if _header_value(head, "Connection").lower() == "close":
                    break
        except (ConnectionError, OSError, ValueError):
            return
        finally:
            try:
                client.close()
            except OSError:
                pass


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main() -> int:
    parser = argparse.ArgumentParser(description="lab CL.TE front relay")
    parser.add_argument("--listen", default="0.0.0.0:19090")
    parser.add_argument("--upstream", default="127.0.0.1:19091")
    args = parser.parse_args()

    host, port = args.listen.rsplit(":", 1)
    up_host, up_port = args.upstream.rsplit(":", 1)
    Handler.upstream = Upstream((up_host, int(up_port)))
    server = Server((host, int(port)), Handler)
    print("calibration relay %s -> %s" % (args.listen, args.upstream), flush=True)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
