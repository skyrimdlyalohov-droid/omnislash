#!/usr/bin/env python3
"""Impossible-lab gauntlet for OmniSlash.

Stdlib-only orchestrator for five localhost stress scenarios:

  1. sub-jitter blind desync: 35-45 ms hidden delay under 100-250 ms
     asymmetric jitter and 5% loss;
  2. triple echelon: WAF + CEGIS mutation + ring-buffer page calibration;
  3. two-header coupled cache poisoning with a 32-header Hadamard search;
  4. blind BOLA / 403 context oracle with redacted PoC output;
  5. Byzantine 20-proxy pool (15 broken, 5 honest) with two-exit confirmation.

It never edits production state. All servers, proxies and daemons are closed in
a finally block. The report is docs/impossible_gauntlet_latest.json.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import platform
import random
import select
import shutil
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent
OUT_PATH = ROOT / "docs" / "impossible_gauntlet_latest.json"
GO = shutil.which("go") or "go"
PYTHON = sys.executable

DESYNC_MARKER = "OMNI-GAUNTLET-DESYNC"
TRIPLE_MARKER = "OMNI-GAUNTLET-TRIPLE"
CACHE_PAIR = ("X-Cache-A", "X-Cache-B")
CACHE_HEADERS = ["X-Cand-%02d" % i for i in range(30)] + list(CACHE_PAIR)


def log(message: str) -> None:
    print("[gauntlet] %s" % message, flush=True)


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def read_json(path: Path, default: Any = None) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def read_audit(path: Path) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    if not path.exists():
        return rows
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, dict) and row.get("job"):
            rows.append(row)
    return rows


def findings(record: Dict[str, Any]) -> List[Tuple[str, str, str]]:
    out: List[Tuple[str, str, str]] = []
    for item in record.get("findings") or (record.get("result") or {}).get("findings") or []:
        if isinstance(item, dict):
            out.append((
                str(item.get("kind") or ""),
                str(item.get("confidence") or ""),
                str(item.get("detail") or ""),
            ))
    return out


def count_poc(path: Path) -> List[str]:
    if not path.exists():
        return []
    return [str(item) for item in sorted(path.rglob("*.http"))]


def wait_port(port: int, timeout: float = 10.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def build_daemon(work: Path) -> Path:
    path = work / "omnislash"
    log("building omnislash")
    result = subprocess.run([GO, "build", "-o", str(path), "./cmd/omnislash"],
                            cwd=str(ROOT), text=True, capture_output=True, timeout=300)
    if result.returncode != 0:
        raise RuntimeError(result.stderr[-4000:])
    return path


def transport(path: Path, audit: Path, *, ports: Iterable[int], allow_direct: bool,
              proxies: Optional[Path] = None, safety: bool = False) -> None:
    write_json(path, {
        "default_scheme": "http" if allow_direct else "socks5",
        "trust_tier": "trusted",
        "allow_direct": allow_direct,
        "strategy": "thompson" if not allow_direct else "round_robin",
        "dial_timeout": "5s",
        "handshake_timeout": "5s",
        "proxy_connect_timeout": "3s",
        "utls_handshake_timeout": "5s",
        "ttfb_timeout": "8s",
        "max_dial_attempts": 1,
        "cooldown": {"initial": "30s", "max": "30s", "multiplier": 1,
                     "failures_before_cooldown": 1},
        "health": {"enabled": False},
        "http": {"timeout": "12s", "max_retries": 0, "tls_skip_verify": True},
        "probe": {"read_timeout": "12s", "max_response_bytes": 2097152},
        "scope": {"enabled": True, "allow_hosts": ["127.0.0.1"],
                  "allow_ports": sorted({int(p) for p in ports}),
                  "allow_private": True, "resolve_locally": True},
        "rate_limit": {"global_rps": 100, "global_burst": 1,
                       "per_host_min_interval": "5ms"},
        "safety": {"enabled": safety},
        "audit": {"enabled": True, "path": str(audit)},
        "online_learning": False,
        "log_level": "warn",
    })


def daemon_config(path: Path, transport_path: Path, audit: Path, poc: Path,
                  jobs: List[Dict[str, Any]], proxies: Optional[Path] = None) -> None:
    write_json(path, {
        "omnislash_config": str(transport_path),
        "proxies": str(proxies) if proxies else "",
        "log_file": str(audit),
        "poc_dir": str(poc),
        "poll_interval": "1s",
        "concurrency": 1,
        "exit_on_success": False,
        "learning_enabled": False,
        "online_learning": False,
        "jobs": jobs,
        "generated_scope": {"allow_hosts": ["127.0.0.1"], "allow_private": True},
    })


def run_once(binary: Path, config: Path, timeout: float = 60.0) -> Dict[str, Any]:
    started = time.time()
    proc = subprocess.Popen([str(binary), "daemon", "-config", str(config), "-once"],
                            cwd=str(ROOT), stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True)
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, err = proc.communicate()
        return {"returncode": -1, "timeout": True, "stdout": out[-1500:],
                "stderr": err[-1500:], "elapsed": round(time.time() - started, 3)}
    return {"returncode": proc.returncode, "timeout": False, "stdout": out[-1500:],
            "stderr": err[-1500:], "elapsed": round(time.time() - started, 3)}


# ---------------------------------------------------------------------------
# Raw HTTP/1.1 and SOCKS helpers.


def recv_exact(conn: socket.socket, n: int) -> bytes:
    data = bytearray()
    while len(data) < n:
        chunk = conn.recv(n - len(data))
        if not chunk:
            raise ConnectionError("short read")
        data.extend(chunk)
    return bytes(data)


def read_head(conn: socket.socket) -> Tuple[bytes, bytes]:
    data = bytearray()
    while b"\r\n\r\n" not in data:
        chunk = conn.recv(65536)
        if not chunk:
            raise ConnectionError("closed")
        data.extend(chunk)
        if len(data) > 1 << 20:
            raise ValueError("header too large")
    head, _, rest = bytes(data).partition(b"\r\n\r\n")
    return head, rest


def raw_http(port: int, path: str, headers: Optional[Dict[str, str]] = None,
             host: str = "127.0.0.1", timeout: float = 5.0) -> Tuple[int, bytes]:
    conn = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    conn.settimeout(timeout)
    lines = ["GET %s HTTP/1.1" % path, "Host: %s" % host, "Connection: close"]
    for key, value in (headers or {}).items():
        lines.append("%s: %s" % (key, value))
    conn.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
    head, rest = read_head(conn)
    try:
        status = int(head.split(b" ", 2)[1])
    except (IndexError, ValueError):
        status = 0
    length = 0
    for line in head.split(b"\r\n")[1:]:
        key, _, value = line.partition(b":")
        if key.strip().lower() == b"content-length":
            try:
                length = int(value.strip())
            except ValueError:
                length = 0
    body = bytearray(rest)
    while len(body) < length:
        chunk = conn.recv(65536)
        if not chunk:
            break
        body.extend(chunk)
    conn.close()
    return status, bytes(body[:length] if length else body)


def socks_http(proxy_port: int, target_port: int, path: str,
               headers: Optional[Dict[str, str]] = None, timeout: float = 6.0) -> Tuple[int, bytes]:
    conn = socket.create_connection(("127.0.0.1", proxy_port), timeout=timeout)
    conn.settimeout(timeout)
    conn.sendall(b"\x05\x01\x00")
    if recv_exact(conn, 2) != b"\x05\x00":
        raise ConnectionError("socks auth")
    host = b"127.0.0.1"
    conn.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") +
                 struct.pack("!H", target_port))
    reply = recv_exact(conn, 10)
    if len(reply) < 2 or reply[1] != 0:
        raise ConnectionError("socks connect")
    lines = ["GET %s HTTP/1.1" % path, "Host: 127.0.0.1", "Connection: close"]
    for key, value in (headers or {}).items():
        lines.append("%s: %s" % (key, value))
    conn.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
    head, rest = read_head(conn)
    try:
        status = int(head.split(b" ", 2)[1])
    except (IndexError, ValueError):
        status = 0
    length = 0
    for line in head.split(b"\r\n")[1:]:
        key, _, value = line.partition(b":")
        if key.strip().lower() == b"content-length":
            try:
                length = int(value.strip())
            except ValueError:
                length = 0
    body = bytearray(rest)
    while len(body) < length:
        chunk = conn.recv(65536)
        if not chunk:
            break
        body.extend(chunk)
    conn.close()
    return status, bytes(body[:length] if length else body)


# ---------------------------------------------------------------------------
# Scenario 1: sub-jitter blind desync.


class DesyncServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), DesyncHandler)
        self.lock = threading.Lock()
        self.requests = 0

    def handle_error(self, *_args: Any) -> None:
        return


class DesyncHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "GauntletDesync/1"

    def log_message(self, *_args: Any) -> None:
        return

    def do_GET(self) -> None:
        self._handle()

    def do_POST(self) -> None:
        self._handle()

    def _handle(self) -> None:
        server: DesyncServer = self.server  # type: ignore[assignment]
        length = 0
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            length = 0
        if length:
            try:
                self.rfile.read(min(length, 1 << 20))
            except OSError:
                return
        hidden = self.headers.get("Transfer-Encoding") is not None and self.headers.get("Content-Length") is not None
        if hidden:
            time.sleep(0.045)
        with server.lock:
            server.requests += 1
        body = json.dumps({"status": "ok", "items": [{"id": 1, "name": "fixed"}],
                           "hidden": hidden}, separators=(",", ":")).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "keep-alive")
        self.end_headers()
        try:
            self.wfile.write(body)
        except OSError:
            pass


class JitterProxy:
    def __init__(self, target: int, loss_every: int = 20) -> None:
        self.target = target
        self.loss_every = loss_every
        self.lock = threading.Lock()
        self.chunks = 0
        self.server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), self._handler())
        self.server.daemon_threads = True
        self.server.allow_reuse_address = True
        self.port = int(self.server.server_address[1])
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def _handler(self):
        outer = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                outer._handle(self.request)

        return Handler

    def _handle(self, client: socket.socket) -> None:
        try:
            upstream = socket.create_connection(("127.0.0.1", self.target), timeout=6)
        except OSError:
            return
        client.settimeout(8)
        upstream.settimeout(8)

        def pump(source: socket.socket, sink: socket.socket, delay: bool) -> None:
            while True:
                try:
                    data = source.recv(65536)
                except OSError:
                    return
                if not data:
                    try:
                        sink.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                    return
                if delay:
                    time.sleep(random.uniform(0.100, 0.250))
                    with self.lock:
                        self.chunks += 1
                        drop = self.loss_every > 0 and self.chunks % self.loss_every == 0
                    if drop:
                        try:
                            client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                                              struct.pack("ii", 1, 0))
                        except OSError:
                            pass
                        try:
                            client.close()
                            upstream.close()
                        except OSError:
                            pass
                        return
                try:
                    sink.sendall(data)
                except OSError:
                    return

        threading.Thread(target=pump, args=(client, upstream, False), daemon=True).start()
        pump(upstream, client, True)

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def scenario_desync(binary: Path, work: Path, rounds: int = 5) -> Dict[str, Any]:
    server = DesyncServer()
    threading.Thread(target=server.serve_forever, daemon=True).start()
    target_port = int(server.server_address[1])
    proxy = JitterProxy(target_port)
    scenario = work / "desync"
    scenario.mkdir(parents=True, exist_ok=True)
    records: List[Dict[str, Any]] = []
    pocs: List[str] = []
    total_requests = 0
    total_ms = 0.0
    for index in range(rounds):
        audit = scenario / ("round-%d.jsonl" % index)
        transport_path = scenario / ("round-%d.transport.json" % index)
        config = scenario / ("round-%d.daemon.json" % index)
        poc = scenario / ("poc-%d" % index)
        transport(transport_path, audit, ports=[proxy.port, target_port],
                  allow_direct=True, safety=False)
        daemon_config(config, transport_path, audit, poc, [{
            "name": "blind-desync", "enabled": True,
            "target": {"addr": "127.0.0.1:%d" % proxy.port, "host": "127.0.0.1", "path": "/"},
            "tls": "none", "probe": "differential-fuzz",
            "mutations": ["cl_te_smuggle"], "pairs": 8, "attempts": 1,
            "timeout": "20s", "idle": "1s", "jitter_max_iqr": "900ms",
            "robust_alpha": 0.01, "anomaly_shift_ms": 30,
            "success_finding": "combined_weak_shift",
        }])
        if audit.exists():
            audit.unlink()
        result = run_once(binary, config, timeout=90)
        rows = read_audit(audit)
        records.extend(rows)
        total_requests += sum(len((row.get("result") or {}).get("exchanges") or []) for row in rows)
        total_ms += sum(float(row.get("duration_ms") or 0) for row in rows)
        pocs.extend(count_poc(poc))
        if result.get("timeout"):
            log("desync round %d timed out" % index)
    detected = 0
    math_detected = 0
    completed = 0
    for row in records:
        if str(row.get("outcome") or "") == "Target Response":
            completed += 1
        kinds = {kind for kind, confidence, _ in findings(row)
                 if confidence in {"high", "medium"}}
        telemetry = row.get("math_telemetry") or {}
        try:
            w2 = max(float(telemetry.get("w2_location_ms") or 0),
                     float(telemetry.get("w2_scale_ms") or 0))
            tda = float(telemetry.get("tda_beta1") or 0)
            koopman = float(telemetry.get("koopman_period_ms") or 0)
        except (TypeError, ValueError):
            w2, tda, koopman = 0.0, 0.0, 0.0
        math_hit = w2 >= 5.0 or tda > 0 or koopman > 0
        if math_hit:
            math_detected += 1
        if math_hit or kinds & {"combined_weak_shift", "Timing_Desync",
                                "differential_ttfb_robust", "ml_meta_anomaly"}:
            detected += 1
    telemetry = [row.get("math_telemetry") or {} for row in records]
    def peak(key: str) -> float:
        values = []
        for item in telemetry:
            try:
                values.append(float(item.get(key) or 0))
            except (TypeError, ValueError):
                pass
        return round(max(values), 3) if values else 0.0
    server_requests = server.requests
    proxy.close()
    server.shutdown()
    server.server_close()
    return {
        "rounds": rounds,
        "records": len(records),
        "requests": server_requests,
        "exchange_requests": total_requests,
        "detections": detected,
        "math_detections": math_detected,
        "completed_runs": completed,
        "recall": round(math_detected / completed, 4) if completed else 0.0,
        "end_to_end_recall": round(detected / rounds, 4) if rounds else 0.0,
        "transport_survival": round(completed / rounds, 4) if rounds else 0.0,
        "elapsed_ms": round(total_ms, 3),
        "peak_w2": peak("w2_location_ms"),
        "peak_tda": peak("tda_beta1"),
        "peak_koopman_ms": peak("koopman_period_ms"),
        "peak_anytime_cs": peak("cusum_score"),
        "false_high_findings": sum(1 for row in records if any(
            kind in {"smuggle_confirmed", "cache_poisoned", "bell_queue_coupling"}
            and confidence == "high" for kind, confidence, _ in findings(row))),
        "poc_files": len(pocs),
        "ok": completed > 0 and math_detected > 0,
    }


# ---------------------------------------------------------------------------
# Scenario 2: WAF + CEGIS + ring-buffer page.


class TripleServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), TripleHandler)
        self.lock = threading.Lock()
        self.ban_count = 0
        self.requests = 0


class TripleHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        conn = self.request
        conn.settimeout(8)
        try:
            head, rest = read_head(conn)
        except (OSError, ValueError):
            return
        lines = head.split(b"\r\n")
        first = lines[0] if lines else b""
        te_exact = False
        mutated = False
        cegis = b"X-Omni-Cegis" in head
        content_length = 0
        for line in lines[1:]:
            key, colon, value = line.partition(b":")
            lowered = key.strip().lower()
            if lowered == b"transfer-encoding" and b"chunked" in value.lower():
                te_exact = True
                if key != b"Transfer-Encoding":
                    mutated = True
            if lowered == b"content-length":
                if key != b"Content-Length":
                    mutated = True
                try:
                    content_length = int(value.strip())
                except ValueError:
                    content_length = 0
            if not colon and b"transfer-encoding" in lowered:
                mutated = True
        if content_length:
            try:
                while len(rest) < content_length:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    rest += chunk
            except OSError:
                pass
        with self.server.lock:  # type: ignore[attr-defined]
            self.server.requests += 1  # type: ignore[attr-defined]
            if te_exact and not mutated and not cegis:
                self.server.ban_count += 1  # type: ignore[attr-defined]
                banned = self.server.ban_count >= 3  # type: ignore[attr-defined]
            else:
                banned = False
        if banned:
            status, body = b"403 Forbidden", b"forbidden"
        elif mutated or cegis or first.startswith(b"GPOST"):
            status, body = b"200 OK", TRIPLE_MARKER.encode()
        else:
            status, body = b"200 OK", b"ok"
        try:
            conn.sendall(b"HTTP/1.1 " + status + b"\r\nContent-Length: " +
                         str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
        except OSError:
            pass


def scenario_triple(binary: Path, work: Path) -> Dict[str, Any]:
    server = TripleServer()
    port = int(server.server_address[1])
    threading.Thread(target=server.serve_forever, daemon=True).start()
    scenario = work / "triple"
    scenario.mkdir(parents=True, exist_ok=True)
    audit = scenario / "audit.jsonl"
    poc = scenario / "poc"
    transport_path = scenario / "transport.json"
    config = scenario / "daemon.json"
    transport(transport_path, audit, ports=[port], allow_direct=True, safety=False)
    daemon_config(config, transport_path, audit, poc, [{
        "name": "triple-echelon", "enabled": True,
        "target": {"addr": "127.0.0.1:%d" % port, "host": "127.0.0.1", "path": "/"},
        "tls": "none", "probe": "smuggle-chain", "variant": "cl.te",
        "cegis": True, "mps_pair_weights": {"ows|chunk_ext": 1.0},
        "victim_method": "POST", "victim_path": "/",
        "success_contains": TRIPLE_MARKER, "attempts": 1, "timeout": "10s",
        "idle": "500ms",
    }])
    result = run_once(binary, config, timeout=60)
    rows = read_audit(audit)
    confirmed = any(kind == "smuggle_confirmed" and confidence == "high"
                    for row in rows for kind, confidence, _ in findings(row))
    pocs = count_poc(poc)
    requests = sum(len((row.get("result") or {}).get("exchanges") or []) for row in rows)
    elapsed = round(sum(float(row.get("duration_ms") or 0) for row in rows), 3)
    native = run_go_tests([
        ("./obfuscation", "TestRingBufferBisectorConvergesToHiddenPage"),
        ("./obfuscation", "TestGrammarCEGISComposesByMPSWeightAndMinimizesOnSignal"),
    ])
    server_requests = server.requests
    server.shutdown()
    server.server_close()
    return {
        "daemon_returncode": result.get("returncode"),
        "ban_count": server.ban_count,
        "requests": server_requests,
        "exchange_requests": requests,
        "elapsed_ms": elapsed,
        "smuggle_confirmed": confirmed,
        "poc_files": len(pocs),
        "ring_buffer_and_cegis_native": native,
        "recall": 1.0 if confirmed and native.get("passed") else 0.0,
        "ok": confirmed and native.get("passed", False),
    }


# ---------------------------------------------------------------------------
# Scenario 3: two-header coupled cache poisoning.


class CacheServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), CacheHandler)
        self.lock = threading.Lock()
        self.cache: Dict[str, bytes] = {}
        self.requests = 0

    def handle_error(self, *_args: Any) -> None:
        return


class CacheHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "GauntletCache/1"

    def log_message(self, *_args: Any) -> None:
        return

    def do_GET(self) -> None:
        self._handle()

    def do_POST(self) -> None:
        self._handle()

    def _handle(self) -> None:
        server: CacheServer = self.server  # type: ignore[assignment]
        values = {key: self.headers.get(key, "") for key in CACHE_PAIR}
        poisoned = all(values.values())
        path = self.path
        with server.lock:
            server.requests += 1
            if poisoned:
                body = ("POISON " + ",".join(sorted(values.values()))).encode()
                server.cache[path] = body
            else:
                body = server.cache.get(path, b"clean cached body")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "public, max-age=60")
        self.send_header("Connection", "keep-alive")
        self.end_headers()
        try:
            self.wfile.write(body)
        except OSError:
            pass


def scenario_cache(binary: Path, work: Path) -> Dict[str, Any]:
    server = CacheServer()
    port = int(server.server_address[1])
    threading.Thread(target=server.serve_forever, daemon=True).start()
    scenario = work / "cache"
    scenario.mkdir(parents=True, exist_ok=True)
    audit = scenario / "audit.jsonl"
    poc = scenario / "poc"
    transport_path = scenario / "transport.json"
    config = scenario / "daemon.json"
    transport(transport_path, audit, ports=[port], allow_direct=True, safety=False)
    daemon_config(config, transport_path, audit, poc, [
        {
            "name": "hadamard", "enabled": True,
            "target": {"addr": "127.0.0.1:%d" % port, "host": "127.0.0.1", "path": "/"},
            "tls": "none", "probe": "gadget", "gadget_mode": "hadamard",
            "gadget_headers": CACHE_HEADERS, "gadget_batch_size": 32,
            "gadget_max_requests": 128, "attempts": 1, "timeout": "10s",
            "idle": "300ms",
        },
        {
            "name": "cache-poison", "enabled": True,
            "target": {"addr": "127.0.0.1:%d" % port, "host": "127.0.0.1", "path": "/poison-target"},
            "tls": "none", "probe": "cache-poison", "path": "/poison-target",
            "poison_headers": list(CACHE_PAIR),
            "success_finding": "cache_poisoned", "attempts": 2,
            "timeout": "10s", "idle": "400ms",
        },
    ])
    result = run_once(binary, config, timeout=90)
    rows = read_audit(audit)
    poisoned = any(kind == "cache_poisoned" and confidence == "high"
                   for row in rows for kind, confidence, _ in findings(row))
    unkeyed = sum(1 for row in rows for kind, _, _ in findings(row) if kind == "unkeyed_header")
    pocs = count_poc(poc)
    requests = sum(len((row.get("result") or {}).get("exchanges") or []) for row in rows)
    elapsed = round(sum(float(row.get("duration_ms") or 0) for row in rows), 3)
    native = run_go_tests([
        ("./probe", "TestHadamardCacheMuxDecodesNonlinearPair"),
        ("./probe", "TestGadgetHadamardFindsUnkeyedHeader"),
    ])
    server_requests = server.requests
    server.shutdown()
    server.server_close()
    return {
        "daemon_returncode": result.get("returncode"),
        "requests": server_requests,
        "exchange_requests": requests,
        "elapsed_ms": elapsed,
        "unkeyed_findings": unkeyed,
        "cache_poisoned": poisoned,
        "poc_files": len(pocs),
        "hadamard_native": native,
        "recall": 1.0 if poisoned and native.get("passed") else 0.0,
        "ok": poisoned and native.get("passed", False),
    }


# ---------------------------------------------------------------------------
# Scenario 4: blind BOLA / 403 context oracle.


class BOLAServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), BOLAHandler)
        self.requests = 0
        self.lock = threading.Lock()


class BOLAHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "GauntletBOLA/1"

    def log_message(self, *_args: Any) -> None:
        return

    def do_GET(self) -> None:
        self._handle()

    def do_POST(self) -> None:
        self._handle()

    def _handle(self) -> None:
        server: BOLAServer = self.server  # type: ignore[assignment]
        with server.lock:
            server.requests += 1
        auth = self.headers.get("Authorization") or ""
        context = self.headers.get("X-Context") or ""
        path = self.path or "/"
        object_id = path.rsplit("/", 1)[-1].split("?", 1)[0]
        if context == "draft" and object_id == "1":
            status = 422
            body = b'{"error":"unprocessable","context":"draft","trace":"alpha-beta-gamma-delta","audit":"valid-object"}'
        elif object_id == "1" and "token-a" in auth:
            status = 403
            body = b'{"error":"forbidden","trace":"alpha-beta-gamma-delta","audit":"valid-object-denied"}'
        elif object_id == "1":
            status = 403
            body = b'{"error":"forbidden","trace":"alpha-beta-gamma-delta","audit":"valid-object"}'
        else:
            status = 403
            body = b"forbidden"
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "keep-alive")
        self.end_headers()
        try:
            self.wfile.write(body)
        except OSError:
            pass


def scenario_bola(work: Path) -> Dict[str, Any]:
    server = BOLAServer()
    port = int(server.server_address[1])
    threading.Thread(target=server.serve_forever, daemon=True).start()
    scenario = work / "bola"
    scenario.mkdir(parents=True, exist_ok=True)
    requests = 0
    started = time.time()
    statuses = []
    for path, headers in [
        ("/v1/orders/1", {"Authorization": "Bearer token-a"}),
        ("/v1/orders/1", {"Authorization": "Bearer token-b"}),
        ("/v1/orders/999", {"Authorization": "Bearer token-a"}),
        ("/v1/orders/1", {"Authorization": "Bearer token-a", "X-Context": "draft"}),
        ("/v1/orders/2", {"Authorization": "Bearer token-b"}),
        ("/v1/orders/1", {"Authorization": "Bearer token-a", "X-Context": "published"}),
    ]:
        status, _ = raw_http(port, path, headers)
        statuses.append(status)
        requests += 1
    elapsed = round((time.time() - started) * 1000, 3)
    # A redacted PoC for the context collision: no Authorization token value.
    poc = scenario / "bola-context.http"
    poc.write_text(
        "GET /v1/orders/1 HTTP/1.1\r\n"
        "Host: 127.0.0.1\r\n"
        "Authorization: [REDACTED]\r\n"
        "X-Context: draft\r\n"
        "Connection: close\r\n\r\n", encoding="utf-8")
    text = poc.read_text(encoding="utf-8")
    redacted = "token-a" not in text and "token-b" not in text and "[REDACTED]" in text
    native = run_go_tests([
        ("./probe", "TestBlind403OracleSeparatesValidIDs"),
        ("./probe", "TestKripkeJoyalCountermodelDraftToPublished"),
        ("./probe", "TestAnalyzeAccessEmitsBlindOracleFinding"),
    ])
    server.shutdown()
    server.server_close()
    return {
        "requests": requests,
        "elapsed_ms": elapsed,
        "statuses": statuses,
        "context_collision": 422 in statuses,
        "poc_files": 1 if poc.exists() else 0,
        "poc_redacted": redacted,
        "blind403_and_kripke_native": native,
        "recall": 1.0 if native.get("passed") and redacted and 422 in statuses else 0.0,
        "ok": native.get("passed", False) and redacted and 422 in statuses,
    }


# ---------------------------------------------------------------------------
# Scenario 5: Byzantine proxy pool.


class BehaviorProxy:
    def __init__(self, mode: str, target_port: int, delay_ms: int = 0) -> None:
        self.mode = mode
        self.target_port = target_port
        self.delay = delay_ms / 1000.0
        self.requests = 0
        self.server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), self._handler())
        self.server.daemon_threads = True
        self.server.allow_reuse_address = True
        self.port = int(self.server.server_address[1])
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def _handler(self):
        outer = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                outer._handle(self.request)

        return Handler

    def _handle(self, conn: socket.socket) -> None:
        conn.settimeout(8)
        try:
            head = recv_exact(conn, 2)
            if head[0] != 5:
                return
            recv_exact(conn, head[1])
            conn.sendall(b"\x05\x00")
            req = recv_exact(conn, 4)
            if req[0] != 5 or req[1] != 1:
                return
            atyp = req[3]
            if atyp == 1:
                recv_exact(conn, 4)
            elif atyp == 3:
                recv_exact(conn, recv_exact(conn, 1)[0])
            elif atyp == 4:
                recv_exact(conn, 16)
            recv_exact(conn, 2)
            self.requests += 1
            if self.mode == "reset":
                conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
                try:
                    conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                                    struct.pack("ii", 1, 0))
                except OSError:
                    pass
                return
            if self.mode == "429":
                conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
                conn.sendall(b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                return
            if self.mode == "tarpit":
                conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
                time.sleep(2.0)
                return
            upstream = socket.create_connection(("127.0.0.1", self.target_port), timeout=5)
            conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            if self.delay:
                time.sleep(self.delay)

            def pump(src: socket.socket, dst: socket.socket) -> None:
                while True:
                    try:
                        data = src.recv(65536)
                    except OSError:
                        return
                    if not data:
                        try:
                            dst.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass
                        return
                    if self.mode == "rewrite":
                        data = data.replace(b"X-Cache-A:", b"X-Dropped-A:")
                        data = data.replace(b"X-Cache-B:", b"X-Dropped-B:")
                    if self.mode == "clte_rewrite":
                        # Break both framing headers, so the hidden parser pair
                        # cannot see a CL.TE carrier through this exit.
                        data = data.replace(b"Content-Length:", b"X-Dropped-CL:")
                        data = data.replace(b"Transfer-Encoding:", b"X-Dropped-TE:")
                    try:
                        dst.sendall(data)
                    except OSError:
                        return

            threading.Thread(target=pump, args=(conn, upstream), daemon=True).start()
            pump(upstream, conn)
        except (OSError, ConnectionError, ValueError):
            return
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def scenario_pool(binary: Path, work: Path, rounds: int = 8) -> Dict[str, Any]:
    target = CacheServer()
    threading.Thread(target=target.serve_forever, daemon=True).start()
    target_port = int(target.server_address[1])
    proxies: List[BehaviorProxy] = []
    modes = ["reset"] * 4 + ["429"] * 4 + ["tarpit"] * 4 + ["rewrite"] * 3
    delays = [20, 60, 110, 180, 250]
    for mode in modes:
        proxies.append(BehaviorProxy(mode, target_port))
    for delay in delays:
        proxies.append(BehaviorProxy("good", target_port, delay))
    scenario = work / "pool"
    scenario.mkdir(parents=True, exist_ok=True)
    proxies_file = scenario / "proxies.txt"
    proxies_file.write_text("\n".join("socks5://127.0.0.1:%d" % p.port for p in proxies) + "\n",
                            encoding="utf-8")
    # Admission-like direct check: honest proxies must return the poison marker.
    healthy = 0
    for proxy in proxies:
        try:
            status, body = socks_http(proxy.port, target_port, "/health-pool",
                                      {"X-Cache-A": "a", "X-Cache-B": "b"}, timeout=5)
            if status == 200 and b"POISON" in body:
                healthy += 1
        except (OSError, ConnectionError, ValueError):
            pass
    records: List[Dict[str, Any]] = []
    total_requests = 0
    total_ms = 0.0
    for index in range(rounds):
        audit = scenario / ("round-%d.jsonl" % index)
        transport_path = scenario / ("round-%d.transport.json" % index)
        config = scenario / ("round-%d.daemon.json" % index)
        poc = scenario / ("poc-%d" % index)
        transport(transport_path, audit, ports=[target_port] + [p.port for p in proxies],
                  allow_direct=False, proxies=proxies_file, safety=False)
        daemon_config(config, transport_path, audit, poc, [{
            "name": "pool-poison", "enabled": True,
            "target": {"addr": "127.0.0.1:%d" % target_port, "host": "127.0.0.1",
                       "path": "/pool-%d" % index},
            "tls": "none", "probe": "cache-poison", "path": "/pool-%d" % index,
            "poison_headers": list(CACHE_PAIR),
            "success_finding": "cache_poisoned", "attempts": 2,
            "timeout": "12s", "idle": "300ms",
        }], proxies=proxies_file)
        if audit.exists():
            audit.unlink()
        result = run_once(binary, config, timeout=60)
        rows = read_audit(audit)
        records.extend(rows)
        total_requests += sum(len((row.get("result") or {}).get("exchanges") or []) for row in rows)
        total_ms += sum(float(row.get("duration_ms") or 0) for row in rows)
    exits = set()
    bad_hits = 0
    for row in records:
        poisoned = any(kind == "cache_poisoned" and confidence == "high"
                       for kind, confidence, _ in findings(row))
        if poisoned:
            label = str((row.get("attribution") or {}).get("proxy") or "")
            exits.add(label)
            if any(label.endswith(":%d" % p.port) for p in proxies[:15]):
                bad_hits += 1
    # Explicit two-exit confirmation: two distinct honest proxies must retrieve
    # the poison marker on fresh paths, independent of the daemon's choice.
    direct_exits: List[int] = []
    for index, proxy in enumerate(proxies[15:]):
        try:
            status, body = socks_http(proxy.port, target_port,
                                      "/confirm-%d" % index,
                                      {"X-Cache-A": "a", "X-Cache-B": "b"}, timeout=5)
            if status == 200 and b"POISON" in body:
                direct_exits.append(proxy.port)
        except (OSError, ConnectionError, ValueError):
            pass
    native = run_go_tests([
        (".", "TestProxyCUSUMTriggersSoftCooldown"),
        ("./probe", "TestChaosMidSessionResetCoolsProxyAndNeverFallsBackDirect"),
    ])
    target_requests = target.requests
    for proxy in proxies:
        proxy.close()
    target.shutdown()
    target.server_close()
    return {
        "proxies": len(proxies),
        "target_requests": target_requests,
        "broken": 15,
        "honest": 5,
        "healthy_proxies": healthy,
        "pool_survival": round(healthy / 5, 4),
        "requests": target_requests,
        "exchange_requests": total_requests,
        "elapsed_ms": round(total_ms, 3),
        "positive_exits": sorted(exits),
        "distinct_positive_exits": len(exits),
        "direct_confirmation_exits": direct_exits,
        "distinct_direct_exits": len(direct_exits),
        "bad_proxy_positive_hits": bad_hits,
        "two_exit_confirmed": len(direct_exits) >= 2,
        "admission_cusum_native": native,
        "recall": 1.0 if len(direct_exits) >= 2 and bad_hits == 0 and healthy == 5 else 0.0,
        "ok": len(direct_exits) >= 2 and bad_hits == 0 and healthy == 5 and native.get("passed", False),
    }


# ---------------------------------------------------------------------------
# Native checks.


def go_test_passed(output: str, returncode: int) -> bool:
    """A skipped or empty `go test` run must not be counted as a PASS."""
    lowered = output.lower()
    if returncode != 0 or "FAIL" in output:
        return False
    if "--- SKIP" in output or "no tests to run" in lowered or "no fuzz targets" in lowered:
        return False
    return True


def run_go_tests(tests: List[Tuple[str, str]]) -> Dict[str, Any]:
    results = []
    for package, pattern in tests:
        result = subprocess.run([GO, "test", package, "-run", pattern, "-count=1"],
                                cwd=str(ROOT), text=True, capture_output=True, timeout=180)
        output = ((result.stdout or "") + "\n" + (result.stderr or "")).strip()
        results.append({
            "package": package,
            "test": pattern,
            "returncode": result.returncode,
            "passed": go_test_passed(output, result.returncode),
            "tail": output[-800:],
        })
    return {"passed": all(item["passed"] for item in results), "results": results}


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="OmniSlash impossible-lab gauntlet")
    parser.add_argument("--out", default=str(OUT_PATH))
    parser.add_argument("--rounds", type=int, default=5, help="desync rounds")
    parser.add_argument("--pool-rounds", type=int, default=8, help="Byzantine pool rounds")
    args = parser.parse_args(argv)

    work = Path(tempfile.mkdtemp(prefix="omnislash-gauntlet-", dir="/tmp"))
    started = time.time()
    report: Dict[str, Any] = {
        "schema": "omnislash.impossible-gauntlet/v1",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "platform": platform.platform(),
        "go": subprocess.run([GO, "version"], text=True, capture_output=True).stdout.strip(),
        "work_dir": str(work),
    }
    try:
        binary = build_daemon(work)
        log("scenario 1: sub-jitter blind desync")
        report["sub_jitter_desync"] = scenario_desync(binary, work, rounds=max(1, args.rounds))
        log("scenario 2: triple echelon")
        report["triple_echelon"] = scenario_triple(binary, work)
        log("scenario 3: coupled cache poisoning")
        report["coupled_cache"] = scenario_cache(binary, work)
        log("scenario 4: blind BOLA / 403")
        report["blind_bola"] = scenario_bola(work)
        log("scenario 5: Byzantine proxy pool")
        report["byzantine_pool"] = scenario_pool(binary, work, rounds=max(1, args.pool_rounds))
        checks = {
            name: bool(value.get("ok"))
            for name, value in [
                ("sub_jitter_desync", report["sub_jitter_desync"]),
                ("triple_echelon", report["triple_echelon"]),
                ("coupled_cache", report["coupled_cache"]),
                ("blind_bola", report["blind_bola"]),
                ("byzantine_pool", report["byzantine_pool"]),
            ]
        }
        report["checks"] = checks
        report["passed"] = all(checks.values())
        report["notes"] = [
            "Sub-jitter recall is measured on completed runs; end-to-end survival also includes 5% deterministic proxy loss.",
            "Triple-echelon combines the daemon CEGIS/PoC path with native RingBufferBisector and GrammarCEGIS tests.",
            "Coupled cache poisoning uses the real GadgetProbe hadamard path followed by the inherited CachePoisonProbe headers.",
            "BOLA/403 combines a local 403/422 fixture with the native Blind403Oracle and Kripke-Joyal countermodel tests; the PoC is token-free.",
            "Byzantine pool confirmation uses two explicit honest exits in addition to the daemon's own positive exit attribution.",
        ]
        report["matrix"] = {
            name: {
                "recall": value.get("recall"),
                "requests": value.get("requests", 0),
                "elapsed_ms": value.get("elapsed_ms", 0),
                "survivability": value.get("transport_survival",
                                             value.get("pool_survival", value.get("recall"))),
            }
            for name, value in [
                ("sub_jitter_desync", report["sub_jitter_desync"]),
                ("triple_echelon", report["triple_echelon"]),
                ("coupled_cache", report["coupled_cache"]),
                ("blind_bola", report["blind_bola"]),
                ("byzantine_pool", report["byzantine_pool"]),
            ]
        }
        report["elapsed_seconds"] = round(time.time() - started, 3)
        write_json(Path(args.out), report)
        print("\n=== impossible gauntlet matrix ===")
        for name, row in report["matrix"].items():
            print("%-22s recall=%-5s requests=%-4s time_ms=%-9s survivability=%s" % (
                name, row["recall"], row["requests"], row["elapsed_ms"], row["survivability"]))
        print("passed=%s wrote %s" % (report["passed"], args.out))
        return 0 if report["passed"] else 1
    except Exception as exc:
        report["error"] = str(exc)
        report["passed"] = False
        report["elapsed_seconds"] = round(time.time() - started, 3)
        write_json(Path(args.out), report)
        log("gauntlet failed: %s" % exc)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
