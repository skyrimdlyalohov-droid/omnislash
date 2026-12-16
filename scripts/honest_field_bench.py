#!/usr/bin/env python3
"""Honest field benchmark for OmniSlash.

Strictly stdlib-only Python.  The detector under test is always the live
``omnislash daemon`` binary over real loopback TCP/TLS and a real SOCKS5 proxy.  This
script never calls ``go test``, never appends synthetic audit rows, never writes
PoC files, and never gives the test servers a shortcut based on X-Omni-* headers.

What it measures
----------------
A. Clean + heavy Pareto noise:
   dynamic JSON clean origin, SOCKS5 jitter/loss proxy, baseline and heavy runs.
   FPR counts *all* medium and high non-operational findings.  The report also
   exposes meta_ml_evaluated, conformal_evaluated, cusum_triggered and
   hinf_active so a silent math/ML layer cannot look like a perfect zero.

B. Real CL.TE + blind unkeyed-cache search:
   a real two-stage CL.TE parser (marker only after the socket shift), and a
   cache origin whose unkeyed header is chosen internally from a 32-name list.
   GadgetProbe discovers the header; CachePoisonProbe then confirms it.

C. Pure blind timing desync:
   the origin returns byte-identical bodies and no markers.  On a desync-shaped
   request it only sleeps 60 ms; the proxy adds 40-80 ms jitter.  W2, Koopman,
   TDA and meta_ml counters are reported separately from the final verdict.

D. H2 -> H1.1 downgrade:
   live TLS HTTP/2 lab, h2.cl and h2-flow.  A h2.cl finding is only counted as
   *victim-delivered* when its detail says the victim response carried the
   marker; a same-stream marker is kept in a separate column.

Output: docs/honest_bench_latest.json
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import random
import re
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
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent
OUT_PATH = ROOT / "docs" / "honest_bench_latest.json"
GO = shutil.which("go") or "go"
PYTHON = sys.executable

CACHE_HEADERS = ["X-Cand-%02d" % i for i in range(30)] + [
    "X-Forwarded-Host",
    "X-Rewrite-URL",
]
CACHE_SECRET = "X-Cand-17"

# These are operational/safety signals.  They are reported, but they are not a
# vulnerability claim and therefore not counted in FPR.
NON_VULN_KINDS = {
    "jitter_iqr",
    "jitter_gate_reject",
    "jitter_gate_error",
    "target_rejected",
    "read_error",
    "mutation_error",
    "dial_error",
    "transport_empty_response",
    "differential_no_signal",
    "differential_ttfb",
    "differential_ttfb_robust",
    "gadget_stop",
    "gadget_request_error",
    "gadget_batch_unresolved",
    "gadget_no_signal",
    "gadget_reflection_missing",
    "cache_check_skipped",
    "cache_check_error",
    "cache_check_negative",
    "victim_failed",
    "h2_cl_unconfirmed",
    "h2_cl_poison_sent",
    "ast_minimized_poc",
    "buffer_cap_calibrated",
    "grammar_cegis_candidate",
    "split_record_write",
    "koopman_chain_phase",
    "koopman_buffer_phase",
    "bdm_complexity_shift",
    "cache_hit",
    "deception_uncertain",
}

SAFETY_KINDS = NON_VULN_KINDS | {
    "jitter_iqr",
    "jitter_gate_reject",
    "jitter_gate_error",
    "target_rejected",
    "read_error",
    "mutation_error",
    "dial_error",
    "transport_empty_response",
}

TIMING_VERDICT_KINDS = {
    "combined_weak_shift",
    "Timing_Desync",
    "tda_persistent_loop",
    "granger_backend_dependence",
    "h2_flow_timing_shift",
    "h2_window_stall",
}


def log(message: str) -> None:
    print("[honest-bench] %s" % message, flush=True)


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def wait_port(port: int, timeout: float = 10.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def run(
    command: List[str],
    *,
    cwd: Path = ROOT,
    timeout: float = 300.0,
) -> subprocess.CompletedProcess:
    return subprocess.run(
        command,
        cwd=str(cwd),
        text=True,
        capture_output=True,
        timeout=timeout,
    )


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )


def read_json(path: Path, default: Any = None) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def read_audit(path: Path) -> List[Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    if not path.exists():
        return records
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, dict) and row.get("job"):
            records.append(row)
    return records


def findings(record: Dict[str, Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for item in record.get("findings") or (record.get("result") or {}).get("findings") or []:
        if isinstance(item, dict):
            out.append(item)
    return out


def math_telemetry(record: Dict[str, Any]) -> Dict[str, Any]:
    value = record.get("math_telemetry")
    return value if isinstance(value, dict) else {}


def completed(record: Dict[str, Any]) -> bool:
    return str(record.get("outcome") or "") == "Target Response"


def confidence_of(finding: Dict[str, Any]) -> str:
    return str(finding.get("confidence") or "").lower()


def kind_of(finding: Dict[str, Any]) -> str:
    return str(finding.get("kind") or "")


def has_kind(record: Dict[str, Any], kinds: Iterable[str], confidences: Iterable[str] = ("medium", "high")) -> bool:
    wanted = set(kinds)
    allowed = set(confidences)
    return any(kind_of(f) in wanted and confidence_of(f) in allowed for f in findings(record))


def medium_high(record: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [f for f in findings(record) if confidence_of(f) in {"medium", "high"}]


def vuln_medium_high(record: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [
        f
        for f in medium_high(record)
        if kind_of(f) not in NON_VULN_KINDS
    ]


# ---------------------------------------------------------------------------
# Real SOCKS5 proxy with deterministic/random latency and loss.


class Socks5Proxy:
    """A small SOCKS5 CONNECT relay used as the live egress in the benchmark."""

    def __init__(
        self,
        *,
        delay_fn: Optional[Callable[[], float]] = None,
        loss: float = 0.0,
        name: str = "socks5",
    ) -> None:
        self.delay_fn = delay_fn
        self.loss = max(0.0, min(1.0, loss))
        self.name = name
        self.accepts = 0
        self.forwarded = 0
        self.lock = threading.Lock()
        outer = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                outer._handle(self.request)

        self.server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.server.allow_reuse_address = True
        self.port = int(self.server.server_address[1])
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        try:
            self.server.shutdown()
            self.server.server_close()
        except OSError:
            pass

    @staticmethod
    def _recv_exact(conn: socket.socket, count: int) -> bytes:
        data = bytearray()
        while len(data) < count:
            chunk = conn.recv(count - len(data))
            if not chunk:
                raise ConnectionError("short SOCKS read")
            data.extend(chunk)
        return bytes(data)

    def _handle(self, conn: socket.socket) -> None:
        with self.lock:
            self.accepts += 1
        try:
            conn.settimeout(10.0)
            head = self._recv_exact(conn, 2)
            if head[0] != 5:
                return
            self._recv_exact(conn, head[1])
            conn.sendall(b"\x05\x00")
            request = self._recv_exact(conn, 4)
            if request[0] != 5 or request[1] != 1:
                conn.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            atyp = request[3]
            if atyp == 1:
                host = socket.inet_ntoa(self._recv_exact(conn, 4))
            elif atyp == 3:
                length = self._recv_exact(conn, 1)[0]
                host = self._recv_exact(conn, length).decode("latin-1")
            elif atyp == 4:
                host = socket.inet_ntop(socket.AF_INET6, self._recv_exact(conn, 16))
            else:
                return
            port = struct.unpack("!H", self._recv_exact(conn, 2))[0]
            if self.loss and random.random() < self.loss:
                try:
                    conn.setsockopt(
                        socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)
                    )
                except OSError:
                    pass
                return
            if self.delay_fn is not None:
                time.sleep(self.delay_fn())
            try:
                upstream = socket.create_connection((host, port), timeout=8.0)
            except OSError:
                conn.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            with self.lock:
                self.forwarded += 1
            self._relay(conn, upstream)
        except (OSError, ConnectionError, ValueError):
            return
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _relay(self, client: socket.socket, upstream: socket.socket) -> None:
        sockets = [client, upstream]
        try:
            while True:
                readable, _, _ = select.select(sockets, [], [], 1.0)
                if not readable:
                    continue
                for source in readable:
                    target = upstream if source is client else client
                    try:
                        data = source.recv(65536)
                    except OSError:
                        return
                    if not data:
                        try:
                            target.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass
                        return
                    if source is upstream and self.delay_fn is not None:
                        time.sleep(self.delay_fn())
                    try:
                        target.sendall(data)
                    except OSError:
                        return
        finally:
            try:
                upstream.close()
            except OSError:
                pass


def pareto_delay() -> float:
    # Pareto(2.5), clipped to the requested 80-150 ms field.
    value = 0.080 + max(0.0, random.paretovariate(2.5) - 1.0) * 0.040
    return min(0.150, value)


def timing_delay() -> float:
    return random.uniform(0.040, 0.080)


# ---------------------------------------------------------------------------
# Raw HTTP test origins.  None of them examines X-Omni-* headers.


def read_request(conn: socket.socket) -> Tuple[bytes, Dict[str, List[bytes]], bytes]:
    data = bytearray()
    while b"\r\n\r\n" not in data:
        chunk = conn.recv(65536)
        if not chunk:
            raise ConnectionError("closed before headers")
        data.extend(chunk)
        if len(data) > 1 << 20:
            raise ValueError("header block too large")
    head, _, rest = bytes(data).partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    first = lines[0] if lines else b""
    headers: Dict[str, List[bytes]] = {}
    for line in lines[1:]:
        key, sep, value = line.partition(b":")
        if not sep:
            continue
        headers.setdefault(key.strip().lower(), []).append(value.strip())
    length = 0
    raw_length = headers.get(b"content-length", [b"0"])[0]
    try:
        length = int(raw_length)
    except (TypeError, ValueError):
        length = 0
    body = bytearray(rest)
    while len(body) < length:
        chunk = conn.recv(65536)
        if not chunk:
            break
        body.extend(chunk)
    return first, headers, bytes(body[:length])


def send_response(
    conn: socket.socket,
    body: bytes,
    *,
    status: int = 200,
    content_type: str = "application/json",
    extra_headers: Optional[List[Tuple[str, str]]] = None,
    keep_alive: bool = False,
) -> None:
    reason = {200: "OK", 204: "No Content", 404: "Not Found"}.get(status, "OK")
    lines = [
        "HTTP/1.1 %d %s" % (status, reason),
        "Content-Type: %s" % content_type,
        "Content-Length: %d" % len(body),
        "Cache-Control: no-store" if status != 200 else "Cache-Control: public, max-age=60",
        "Connection: keep-alive" if keep_alive else "Connection: close",
    ]
    for key, value in extra_headers or []:
        lines.append("%s: %s" % (key, value))
    conn.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body)


class CleanJSONHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        conn = self.request
        try:
            conn.settimeout(5.0)
            _, _, _ = read_request(conn)
            body = json.dumps(
                {
                    "status": "ok",
                    "items": [{"id": 1, "name": "stable"}],
                    "token": "tok-%s" % uuid.uuid4().hex,
                    "timestamp": time.time(),
                    "request_id": uuid.uuid4().hex,
                },
                separators=(",", ":"),
            ).encode()
            send_response(conn, body)
        except (OSError, ConnectionError, ValueError):
            return
        finally:
            try:
                conn.close()
            except OSError:
                pass


class BlindTimingHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        conn = self.request
        try:
            conn.settimeout(8.0)
            _, headers, _ = read_request(conn)
            # No marker, no body change.  Only the desync-shaped request is slow.
            has_te = b"transfer-encoding" in headers and any(
                b"chunked" in value.lower() for value in headers[b"transfer-encoding"]
            )
            has_cl = b"content-length" in headers
            if has_te and has_cl:
                time.sleep(0.060)
            body = b'{"status":"ok","items":[{"id":1,"name":"fixed"}],"hidden":false}'
            send_response(conn, body)
        except (OSError, ConnectionError, ValueError):
            return
        finally:
            try:
                conn.close()
            except OSError:
                pass


class UnkeyedCacheHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        server: "UnkeyedCacheServer" = self.server  # type: ignore[assignment]
        conn = self.request
        try:
            conn.settimeout(8.0)
            # CachePoisonProbe deliberately sends the poisoner and the victim
            # on one connection.  Keep-alive is therefore part of the fixture,
            # not a convenience.
            while True:
                first, headers, _ = read_request(conn)
                parts = first.split(b" ")
                path = parts[1].decode("latin-1") if len(parts) > 1 else "/"
                secret = headers.get(server.secret.lower().encode("latin-1"), [b""])[0]
                # GadgetProbe's standalone search appends its own cache buster.
                # Do not persist poison during that discovery phase: a poisoned
                # entry would make every later group test see the same bytes and
                # corrupt the group-testing attribution.  This is a path policy,
                # not an X-Omni-* header shortcut.
                discovery_path = "_omni_cb=" in path
                with server.lock:
                    if secret:
                        body = b"POISON " + secret
                        if not discovery_path:
                            server.cache[path] = body
                        status = "BYPASS" if discovery_path else "MISS"
                    elif discovery_path:
                        body = b'{"status":"ok","items":[{"id":1,"name":"fixed"}]}'
                        status = "BYPASS"
                    else:
                        body = server.cache.get(
                            path, b'{"status":"ok","items":[{"id":1,"name":"fixed"}]}'
                        )
                        status = "HIT" if path in server.cache else "MISS"
                connection_header = b",".join(headers.get(b"connection", [b""])).lower()
                keep_alive = b"close" not in connection_header
                send_response(
                    conn,
                    body,
                    content_type="text/plain",
                    extra_headers=[("X-Cache", status)],
                    keep_alive=keep_alive,
                )
                if not keep_alive:
                    break
        except (OSError, ConnectionError, ValueError):
            return
        finally:
            try:
                conn.close()
            except OSError:
                pass


class ThreadedServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


class CleanJSONServer(ThreadedServer):
    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), CleanJSONHandler)


class BlindTimingServer(ThreadedServer):
    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), BlindTimingHandler)


class UnkeyedCacheServer(ThreadedServer):
    def __init__(self, secret: str) -> None:
        super().__init__(("127.0.0.1", 0), UnkeyedCacheHandler)
        self.secret = secret
        self.cache: Dict[str, bytes] = {}
        self.lock = threading.Lock()


def start_server(server: Any) -> Any:
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def stop_server(server: Any) -> None:
    try:
        server.shutdown()
        server.server_close()
    except OSError:
        pass


# ---------------------------------------------------------------------------
# Daemon orchestration.


def build_binary(work: Path, name: str, package: str) -> Path:
    bin_dir = work / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    path = bin_dir / name
    result = run([GO, "build", "-o", str(path), package], timeout=300)
    if result.returncode != 0:
        raise RuntimeError(
            "go build %s failed:\n%s\n%s"
            % (package, result.stdout[-3000:], result.stderr[-3000:])
        )
    return path


def transport_config(
    path: Path,
    audit: Path,
    *,
    allow_direct: bool,
    proxies: Optional[Path],
    ports: Iterable[int],
) -> None:
    write_json(
        path,
        {
            "default_scheme": "http",
            "trust_tier": "trusted",
            "allow_direct": allow_direct,
            "strategy": "round_robin",
            "dial_timeout": "8s",
            "handshake_timeout": "8s",
            "proxy_connect_timeout": "5s",
            "utls_handshake_timeout": "8s",
            "ttfb_timeout": "12s",
            "max_dial_attempts": 1,
            "cooldown": {
                "initial": "1s",
                "max": "1s",
                "multiplier": 1,
                "failures_before_cooldown": 10,
            },
            "health": {"enabled": False},
            "http": {
                "timeout": "15s",
                "max_retries": 0,
                "tls_skip_verify": True,
            },
            "probe": {"read_timeout": "15s", "max_response_bytes": 4194304},
            "scope": {
                "enabled": True,
                "allow_hosts": ["127.0.0.1"],
                "allow_ports": sorted({int(port) for port in ports}),
                "allow_private": True,
                "resolve_locally": True,
            },
            "rate_limit": {
                "global_rps": 200,
                "global_burst": 1,
                "per_host_min_interval": "1ms",
            },
            "safety": {"enabled": False},
            "audit": {"enabled": True, "path": str(audit)},
            "online_learning": False,
            "log_level": "warn",
        },
    )


def daemon_config(
    path: Path,
    transport: Path,
    audit: Path,
    poc_dir: Path,
    weights: Optional[Path],
    jobs: List[Dict[str, Any]],
    proxies: Optional[Path] = None,
) -> None:
    payload: Dict[str, Any] = {
        "omnislash_config": str(transport),
        "proxies": str(proxies) if proxies else "",
        "log_file": str(audit),
        "poc_dir": str(poc_dir),
        "poll_interval": "1s",
        "concurrency": 1,
        "exit_on_success": False,
        "learning_enabled": False,
        "online_learning": False,
        "jobs": jobs,
        "generated_scope": {"allow_hosts": ["127.0.0.1"], "allow_private": True},
    }
    if weights is not None:
        payload["online_paths"] = {"weights_path": str(weights)}
    write_json(path, payload)


def run_daemon_once(
    binary: Path,
    work: Path,
    tag: str,
    target_port: int,
    proxy: Optional[Socks5Proxy],
    job: Dict[str, Any],
    weights: Optional[Path],
    extra_ports: Iterable[int] = (),
    timeout: float = 60.0,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    run_dir = work / "runs" / tag
    run_dir.mkdir(parents=True, exist_ok=True)
    audit = run_dir / "audit.jsonl"
    transport = run_dir / "transport.json"
    config = run_dir / "daemon.json"
    poc_dir = run_dir / "poc"
    proxies_file: Optional[Path] = None
    if proxy is not None:
        proxies_file = run_dir / "proxies.txt"
        proxies_file.write_text(
            "socks5://127.0.0.1:%d\n" % proxy.port, encoding="utf-8"
        )
    ports = [target_port] + list(extra_ports)
    if proxy is not None:
        ports.append(proxy.port)
    transport_config(
        transport,
        audit,
        allow_direct=proxy is None,
        proxies=proxies_file,
        ports=ports,
    )
    daemon_config(config, transport, audit, poc_dir, weights, [job], proxies_file)
    audit.unlink(missing_ok=True)
    started = time.time()
    proc = subprocess.Popen(
        [str(binary), "daemon", "-config", str(config), "-once"],
        cwd=str(work),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    timed_out = False
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        proc.kill()
        stdout, stderr = proc.communicate()
    records = read_audit(audit)
    poc_files = len(list(poc_dir.rglob("*.http"))) if poc_dir.exists() else 0
    meta = {
        "tag": tag,
        "returncode": proc.returncode,
        "timeout": timed_out,
        "elapsed_seconds": round(time.time() - started, 3),
        "stdout_tail": (stdout or "")[-1500:],
        "stderr_tail": (stderr or "")[-1500:],
        "records": len(records),
        "poc_files": poc_files,
    }
    return records, meta


def run_series(
    *,
    binary: Path,
    work: Path,
    tag: str,
    target_port: int,
    proxy: Optional[Socks5Proxy],
    job_factory: Callable[[int], Dict[str, Any]],
    weights: Optional[Path],
    attempts: int,
    extra_ports: Iterable[int] = (),
    timeout: float = 60.0,
    stop_after_completed: Optional[int] = None,
    max_attempts: Optional[int] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    records: List[Dict[str, Any]] = []
    metas: List[Dict[str, Any]] = []
    limit = attempts if max_attempts is None else max(attempts, max_attempts)
    index = 0
    while index < limit:
        job = job_factory(index)
        rows, meta = run_daemon_once(
            binary,
            work,
            "%s-%03d" % (tag, index),
            target_port,
            proxy,
            job,
            weights,
            extra_ports=extra_ports,
            timeout=timeout,
        )
        records.extend(rows)
        metas.append(meta)
        index += 1
        if stop_after_completed is not None:
            done = sum(1 for row in records if completed(row))
            if done >= stop_after_completed:
                break
        if index >= attempts and stop_after_completed is None:
            break
    return records, metas


def prepare_model(work: Path) -> Tuple[Optional[Path], Dict[str, Any]]:
    """Train on the independent offline synthetic corpus, never on this run."""
    weights = work / "model" / "weights.json"
    report = work / "model" / "report.json"
    weights.parent.mkdir(parents=True, exist_ok=True)
    trainer = ROOT / "research" / "train_corpus.py"
    info: Dict[str, Any] = {
        "source": "offline_synthetic_train_corpus",
        "command": [
            PYTHON,
            str(trainer),
            "--runs",
            "",
            "--weights",
            str(weights),
            "--report",
            str(report),
            "--scenarios",
            "200",
            "--no-default-local",
        ],
    }
    if trainer.exists():
        result = run(info["command"], cwd=ROOT, timeout=300)
        info["returncode"] = result.returncode
        info["stdout_tail"] = (result.stdout or "")[-1000:]
        info["stderr_tail"] = (result.stderr or "")[-1000:]
        if result.returncode == 0 and weights.exists():
            info["used_fallback"] = False
        else:
            info["used_fallback"] = True
    else:
        info["used_fallback"] = True
        info["returncode"] = -1
    if info.get("used_fallback", True):
        fallback = ROOT / "state" / "learned_weights.json"
        if fallback.exists():
            shutil.copyfile(fallback, weights)
            info["source"] = "state_learned_weights_fallback"
        else:
            weights = None
            info["source"] = "none"
    data = read_json(weights, {}) if weights else {}
    manifest = (data.get("model_manifest") or {}).get("conformal") if isinstance(data, dict) else None
    info.update(
        {
            "weights_path": str(weights) if weights else None,
            "examples": data.get("examples") if isinstance(data, dict) else None,
            "has_gbdt": bool(data.get("gbdt_forest")) if isinstance(data, dict) else False,
            "has_iso": bool(data.get("iso_forest")) if isinstance(data, dict) else False,
            "has_conformal": bool(manifest),
            "conformal_calibration": (
                ((manifest or {}).get("alphas") or {}).get("0.01", {}).get("calibration")
                if manifest
                else None
            ),
            "conformal_threshold": (
                ((manifest or {}).get("alphas") or {}).get("0.01", {}).get("threshold")
                if manifest
                else None
            ),
        }
    )
    return weights, info


# ---------------------------------------------------------------------------
# Metrics.


def metric_counters(records: List[Dict[str, Any]], model: Dict[str, Any]) -> Dict[str, Any]:
    meta_eval = 0
    conformal_eval = 0
    conformal_true = 0
    conformal_false = 0
    cusum = 0
    hinf = 0
    w2 = 0
    koopman = 0
    tda = 0
    ml_flag = 0
    ml_findings = 0
    for record in records:
        mt = math_telemetry(record)
        if mt:
            if model.get("has_gbdt") or model.get("has_iso"):
                meta_eval += 1
            if model.get("has_conformal"):
                conformal_eval += 1
            try:
                if float(mt.get("cusum_score") or 0.0) > 0.0 or int(
                    mt.get("anytime_cs_stopped_at_step") or 0
                ) > 0:
                    cusum += 1
            except (TypeError, ValueError):
                pass
            try:
                if float(mt.get("hinf_baseline_ms") or 0.0) > 0.0:
                    hinf += 1
            except (TypeError, ValueError):
                pass
            try:
                if float(mt.get("w2_location_ms") or 0.0) >= 5.0 or float(
                    mt.get("w2_scale_ms") or 0.0
                ) >= 5.0:
                    w2 += 1
            except (TypeError, ValueError):
                pass
            try:
                if float(mt.get("koopman_period_ms") or 0.0) > 0.0:
                    koopman += 1
            except (TypeError, ValueError):
                pass
            try:
                if int(mt.get("tda_beta1") or 0) > 0 and float(
                    mt.get("tda_max_persistence") or 0.0
                ) > 0.0:
                    tda += 1
            except (TypeError, ValueError):
                pass
            if bool(mt.get("ml_meta_anomaly")):
                ml_flag += 1
        for finding in findings(record):
            if kind_of(finding) == "ml_meta_anomaly":
                ml_findings += 1
                detail = str(finding.get("detail") or "").lower()
                if "conformal=true" in detail:
                    conformal_true += 1
                elif "conformal=false" in detail:
                    conformal_false += 1
    return {
        "meta_ml_evaluated": meta_eval,
        "conformal_evaluated": conformal_eval,
        "conformal_true_findings": conformal_true,
        "conformal_false_findings": conformal_false,
        "cusum_triggered": cusum,
        "hinf_active": hinf,
        "w2_signal": w2,
        "koopman_signal": koopman,
        "tda_signal": tda,
        "meta_ml_flag": ml_flag,
        "meta_ml_findings": ml_findings,
    }


def clean_metrics(records: List[Dict[str, Any]], model: Dict[str, Any]) -> Dict[str, Any]:
    done = [record for record in records if completed(record)]
    false_records = [record for record in done if vuln_medium_high(record)]
    false_all_records = [record for record in records if vuln_medium_high(record)]
    false_findings: List[Dict[str, Any]] = []
    all_medium_high_findings: List[Dict[str, Any]] = []
    safety_findings: List[Dict[str, Any]] = []
    for record in records:
        for finding in medium_high(record):
            all_medium_high_findings.append(finding)
            if kind_of(finding) in NON_VULN_KINDS:
                safety_findings.append(finding)
            else:
                false_findings.append(finding)
    by_kind: Dict[str, int] = {}
    medium_false = 0
    high_false = 0
    for finding in false_findings:
        kind = kind_of(finding)
        by_kind[kind] = by_kind.get(kind, 0) + 1
        if confidence_of(finding) == "medium":
            medium_false += 1
        elif confidence_of(finding) == "high":
            high_false += 1
    return {
        "attempts": len(records),
        "completed": len(done),
        "false_positive_records": len(false_records),
        "false_positive_records_all_attempts": len(false_all_records),
        "false_positive_findings": len(false_findings),
        "medium_false_findings": medium_false,
        "high_false_findings": high_false,
        "false_positive_by_kind": by_kind,
        "all_medium_high_findings": len(all_medium_high_findings),
        "safety_findings": len(safety_findings),
        "fpr_completed": round(len(false_records) / len(done), 4) if done else 0.0,
        "fpr_all_attempts": round(len(false_all_records) / len(records), 4) if records else 0.0,
        "counters": metric_counters(records, model),
    }


def vector_metrics(
    records: List[Dict[str, Any]],
    success: Callable[[Dict[str, Any]], bool],
    model: Dict[str, Any],
    *,
    extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    done = [record for record in records if completed(record)]
    successes = [record for record in records if success(record)]
    successes_done = [record for record in done if success(record)]
    result = {
        "attempts": len(records),
        "completed": len(done),
        "successes": len(successes),
        "successes_completed": len(successes_done),
        "rate": round(len(successes) / len(records), 4) if records else 0.0,
        "rate_completed": round(len(successes_done) / len(done), 4) if done else 0.0,
        "counters": metric_counters(records, model),
    }
    if extra:
        result.update(extra)
    return result


def success_clte(record: Dict[str, Any]) -> bool:
    return has_kind(record, {"smuggle_confirmed"}, {"high"})


def success_cache(record: Dict[str, Any]) -> bool:
    return has_kind(record, {"cache_poisoned"}, {"high"})


def success_h2_cl_any(record: Dict[str, Any]) -> bool:
    return has_kind(record, {"h2_cl_confirmed"}, {"high"})


def success_h2_cl_victim(record: Dict[str, Any]) -> bool:
    for finding in findings(record):
        if kind_of(finding) == "h2_cl_confirmed" and confidence_of(finding) == "high":
            detail = str(finding.get("detail") or "").lower()
            if "victim response" in detail:
                return True
    return False


def success_h2_flow(record: Dict[str, Any]) -> bool:
    return has_kind(
        record,
        {"h2_flow_confirmed", "h2_flow_timing_shift"},
        {"medium", "high"},
    )


def success_blind_timing(record: Dict[str, Any]) -> bool:
    return has_kind(record, TIMING_VERDICT_KINDS, {"medium", "high"})


# ---------------------------------------------------------------------------
# Jobs.


def clean_job(port: int) -> Dict[str, Any]:
    return {
        "name": "clean-dynamic",
        "enabled": True,
        "target": {"addr": "127.0.0.1:%d" % port, "host": "127.0.0.1", "path": "/"},
        "tls": "none",
        "probe": "differential-fuzz",
        "mutations": ["case_mixing"],
        "pairs": 6,
        "attempts": 1,
        "timeout": "15s",
        "idle": "250ms",
        "jitter_max_iqr": "200ms",
        "robust_alpha": 0.01,
        "anomaly_shift_ms": 50,
        "success_finding": "__honest_never__",
        "until_success": False,
    }


def clte_job(port: int, index: int) -> Dict[str, Any]:
    return {
        "name": "clte",
        "enabled": True,
        "target": {"addr": "127.0.0.1:%d" % port, "host": "127.0.0.1", "path": "/"},
        "tls": "none",
        "probe": "smuggle-chain",
        "variant": "cl.te",
        "victim_method": "POST",
        "victim_path": "/",
        "success_contains": "OMNI-H1-CLTE-TP",
        "attempts": 1,
        "timeout": "12s",
        "idle": "600ms",
        "until_success": False,
    }


def gadget_job(port: int) -> Dict[str, Any]:
    return {
        "name": "gadget-search",
        "enabled": True,
        "target": {"addr": "127.0.0.1:%d" % port, "host": "127.0.0.1", "path": "/"},
        "tls": "none",
        "probe": "gadget",
        "gadget_mode": "hadamard",
        "gadget_headers": list(CACHE_HEADERS),
        "gadget_batch_size": 32,
        "gadget_max_requests": 128,
        "gadget_max_attempts": 1,
        "attempts": 1,
        "timeout": "15s",
        "idle": "300ms",
    }


def cache_job(port: int, headers: Optional[List[str]], index: int) -> Dict[str, Any]:
    path = "/honest-cache-%s-%03d" % (uuid.uuid4().hex[:10], index)
    job: Dict[str, Any] = {
        "name": "cache-poison",
        "enabled": True,
        "target": {"addr": "127.0.0.1:%d" % port, "host": "127.0.0.1", "path": path},
        "tls": "none",
        "probe": "cache-poison",
        "path": path,
        "success_finding": "cache_poisoned",
        "attempts": 1,
        "timeout": "12s",
        "idle": "400ms",
        "until_success": False,
    }
    if headers:
        job["poison_headers"] = list(headers)
    return job


def blind_timing_job(port: int, index: int) -> Dict[str, Any]:
    return {
        "name": "blind-timing",
        "enabled": True,
        "target": {"addr": "127.0.0.1:%d" % port, "host": "127.0.0.1", "path": "/"},
        "tls": "none",
        "probe": "differential-fuzz",
        "mutations": ["cl_te_smuggle"],
        "pairs": 8,
        "attempts": 1,
        "timeout": "15s",
        "idle": "250ms",
        "hold": "50ms",
        "jitter_max_iqr": "90ms",
        "robust_alpha": 0.01,
        "anomaly_shift_ms": 40,
        "success_finding": "__honest_never__",
        "until_success": False,
    }


def h2_cl_job(port: int, index: int) -> Dict[str, Any]:
    return {
        "name": "h2-cl",
        "enabled": True,
        "target": {"addr": "127.0.0.1:%d" % port, "host": "127.0.0.1", "path": "/"},
        "tls": "h2",
        "probe": "h2-cl",
        "method": "POST",
        "path": "/",
        "declared_length": 0,
        "smuggled_method": "GET",
        "smuggled_path": "/omni-h2cl-marker",
        "victim_method": "GET",
        "victim_path": "/",
        "success_contains": "OMNI-H2-CL-TP",
        "attempts": 1,
        "timeout": "15s",
        "idle": "1s",
    }


def h2_flow_job(port: int, index: int) -> Dict[str, Any]:
    return {
        "name": "h2-flow",
        "enabled": True,
        "target": {"addr": "127.0.0.1:%d" % port, "host": "127.0.0.1", "path": "/slow"},
        "tls": "h2",
        "probe": "h2-flow-desync",
        "variant": "window-stall",
        "path": "/slow",
        # One job execution contains six flow cases; five invocations give
        # ~30 independent audit records.  The sentinel prevents the daemon from
        # exiting early on a non-verdict completion.
        "attempts": 6,
        "success_finding": "__honest_never__",
        "timeout": "15s",
        "idle": "300ms",
        "robust_alpha": 0.05,
        "anomaly_shift_ms": 50,
    }


def discover_unkeyed_headers(records: List[Dict[str, Any]]) -> List[str]:
    """Return the whole factor set the live GadgetProbe reported.

    The Hadamard path can return pairwise factors as well as the singleton
    factor.  We deliberately keep the set instead of guessing one name: the
    follow-up CachePoisonProbe is the confirmation stage and must not be given
    a hidden oracle.  ``secret_in_discovered`` in the report shows whether the
    set actually contained the secret header.
    """
    candidates = {name.lower(): name for name in CACHE_HEADERS}
    found: List[str] = []
    seen: set[str] = set()

    def add(name: str) -> None:
        key = name.strip().lower()
        if key in candidates and key not in seen:
            seen.add(key)
            found.append(candidates[key])

    for record in records:
        result = record.get("result") or {}
        for name in result.get("unkeyed_headers") or []:
            add(str(name))
    for record in records:
        for finding in findings(record):
            if kind_of(finding) not in {"unkeyed_header", "gadget_reflected"}:
                continue
            detail = str(finding.get("detail") or "").lower()
            for key, name in candidates.items():
                if key in detail:
                    add(name)
    return found


# ---------------------------------------------------------------------------
# Main.


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Honest live omnislash field benchmark")
    parser.add_argument("--attempts", type=int, default=25, help="attempts per non-clean vector")
    parser.add_argument("--clean-attempts", type=int, default=30, help="minimum completed clean attempts per mode")
    parser.add_argument("--max-clean-attempts", type=int, default=40, help="hard cap for clean attempts")
    parser.add_argument("--out", default=str(OUT_PATH))
    args = parser.parse_args(argv)

    work = Path(tempfile.mkdtemp(prefix="omnislash-honest-", dir="/tmp"))
    started = time.time()
    report: Dict[str, Any] = {
        "schema": "omnislash.honest-field-bench/v1",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "platform": platform.platform(),
        "work_dir": str(work),
        "rules": {
            "only_live_omnislashd": True,
            "go_test_used": False,
            "synthetic_audit_rows": False,
            "python_written_pocs": False,
            "x_omni_header_shortcuts_on_servers": False,
            "fpr_counts_medium_and_high": True,
        },
        "model": {},
        "scenarios": {},
        "recall_matrix": [],
        "bottlenecks": [],
    }
    servers: List[Any] = []
    proxies: List[Socks5Proxy] = []
    lab_procs: List[subprocess.Popen] = []
    try:
        log("building omnislash and real lab fronts")
        binary = build_binary(work, "omnislash", "./cmd/omnislash")
        lab_h1 = build_binary(work, "lab-h1-positive", "./cmd/lab-h1-positive")
        lab_h2 = build_binary(work, "lab-h2-positive", "./cmd/lab-h2-positive")

        log("training independent synthetic meta-ML model")
        weights, model = prepare_model(work)
        report["model"] = model
        log("model: %s conformal=%s" % (model.get("source"), model.get("has_conformal")))

        clean_server = start_server(CleanJSONServer())
        servers.append(clean_server)
        clean_port = int(clean_server.server_address[1])
        timing_server = start_server(BlindTimingServer())
        servers.append(timing_server)
        timing_port = int(timing_server.server_address[1])
        cache_server = start_server(UnkeyedCacheServer(CACHE_SECRET))
        servers.append(cache_server)
        cache_port = int(cache_server.server_address[1])

        cl_front = free_port()
        cl_back = free_port()
        cl_log = (work / "lab-h1.log").open("w", encoding="utf-8")
        lab_proc = subprocess.Popen(
            [str(lab_h1), "-listen", "127.0.0.1:%d" % cl_front, "-backend", "127.0.0.1:%d" % cl_back],
            cwd=str(ROOT),
            stdout=cl_log,
            stderr=cl_log,
        )
        lab_procs.append(lab_proc)
        if not wait_port(cl_front):
            raise RuntimeError("lab-h1-positive did not start")

        h2_front = free_port()
        h2_back = free_port()
        h2_log = (work / "lab-h2.log").open("w", encoding="utf-8")
        h2_proc = subprocess.Popen(
            [str(lab_h2), "-listen", "127.0.0.1:%d" % h2_front, "-backend", "127.0.0.1:%d" % h2_back],
            cwd=str(ROOT),
            stdout=h2_log,
            stderr=h2_log,
        )
        lab_procs.append(h2_proc)
        if not wait_port(h2_front):
            raise RuntimeError("lab-h2-positive did not start")

        base_proxy = Socks5Proxy(name="baseline", delay_fn=None, loss=0.0)
        proxies.append(base_proxy)
        heavy_proxy = Socks5Proxy(name="heavy-pareto", delay_fn=pareto_delay, loss=0.02)
        proxies.append(heavy_proxy)
        timing_proxy = Socks5Proxy(name="timing-jitter", delay_fn=timing_delay, loss=0.0)
        proxies.append(timing_proxy)

        # ---- Scenario A: clean baseline + heavy Pareto noise -------------
        log("A1: clean dynamic baseline")
        baseline_records, baseline_meta = run_series(
            binary=binary,
            work=work,
            tag="A-baseline",
            target_port=clean_port,
            proxy=base_proxy,
            job_factory=lambda index: clean_job(clean_port),
            weights=weights,
            attempts=args.max_clean_attempts,
            stop_after_completed=args.clean_attempts,
            max_attempts=args.max_clean_attempts,
            timeout=45.0,
        )
        log("A2: clean dynamic heavy Pareto 80-150ms + 2% loss")
        heavy_records, heavy_meta = run_series(
            binary=binary,
            work=work,
            tag="A-heavy",
            target_port=clean_port,
            proxy=heavy_proxy,
            job_factory=lambda index: clean_job(clean_port),
            weights=weights,
            attempts=args.max_clean_attempts,
            stop_after_completed=args.clean_attempts,
            max_attempts=args.max_clean_attempts,
            timeout=60.0,
        )
        baseline_metrics = clean_metrics(baseline_records, model)
        baseline_metrics["poc_files"] = sum(int(m.get("poc_files") or 0) for m in baseline_meta)
        heavy_metrics = clean_metrics(heavy_records, model)
        heavy_metrics["poc_files"] = sum(int(m.get("poc_files") or 0) for m in heavy_meta)
        report["scenarios"]["A_clean_heavy_noise"] = {
            "baseline": baseline_metrics,
            "heavy_pareto": heavy_metrics,
            "baseline_runs": baseline_meta,
            "heavy_runs": heavy_meta,
        }

        # ---- Scenario B: real CL.TE + blind unkeyed cache ----------------
        log("B1: real CL.TE two-stage parser")
        clte_records, clte_meta = run_series(
            binary=binary,
            work=work,
            tag="B-clte",
            target_port=cl_front,
            proxy=base_proxy,
            job_factory=lambda index: clte_job(cl_front, index),
            weights=weights,
            attempts=args.attempts,
            extra_ports=[cl_back],
            timeout=30.0,
        )
        log("B2: gadget search over 32 blind candidates")
        gadget_records, gadget_meta = run_series(
            binary=binary,
            work=work,
            tag="B-gadget",
            target_port=cache_port,
            proxy=base_proxy,
            job_factory=lambda index: gadget_job(cache_port),
            weights=weights,
            attempts=1,
            timeout=45.0,
        )
        discovered = discover_unkeyed_headers(gadget_records)
        log("B3: cache poison with discovered header set: %s" % discovered)
        cache_records, cache_meta = run_series(
            binary=binary,
            work=work,
            tag="B-cache",
            target_port=cache_port,
            proxy=base_proxy,
            job_factory=lambda index: cache_job(cache_port, discovered, index),
            weights=weights,
            attempts=args.attempts,
            timeout=30.0,
        )
        report["scenarios"]["B_clte_unkeyed_cache"] = {
            "cl_te": vector_metrics(
                clte_records,
                success_clte,
                model,
                extra={"poc_files": sum(int(m.get("poc_files") or 0) for m in clte_meta)},
            ),
            "gadget": {
                "discovered_headers": discovered,
                "secret_in_discovered": CACHE_SECRET in discovered,
                "gadget_factor_size": len(discovered),
                "blind_candidates": len(CACHE_HEADERS),
                "secret_header": CACHE_SECRET,
                "records": len(gadget_records),
                "runs": gadget_meta,
                "counters": metric_counters(gadget_records, model),
            },
            "cache_poison": vector_metrics(
                cache_records,
                success_cache,
                model,
                extra={"poc_files": sum(int(m.get("poc_files") or 0) for m in cache_meta)},
            ),
        }

        # ---- Scenario C: pure blind timing desync ------------------------
        log("C: pure blind timing desync (60ms under 40-80ms jitter)")
        blind_records, blind_meta = run_series(
            binary=binary,
            work=work,
            tag="C-blind-timing",
            target_port=timing_port,
            proxy=timing_proxy,
            job_factory=lambda index: blind_timing_job(timing_port, index),
            weights=weights,
            attempts=args.attempts,
            timeout=45.0,
        )
        blind = vector_metrics(
            blind_records,
            success_blind_timing,
            model,
            extra={
                "poc_files": sum(int(m.get("poc_files") or 0) for m in blind_meta),
                "timing_verdict_attempts": sum(
                    1 for record in blind_records if success_blind_timing(record)
                ),
                "math_any_attempts": sum(
                    1
                    for record in blind_records
                    if any(
                        metric_counters([record], model)[key] > 0
                        for key in ("w2_signal", "koopman_signal", "tda_signal", "meta_ml_flag")
                    )
                ),
            },
        )
        report["scenarios"]["C_blind_timing_desync"] = blind

        # ---- Scenario D: H2 -> H1.1 downgrade ----------------------------
        log("D1: h2.cl against real TLS HTTP/2 front")
        h2_cl_records, h2_cl_meta = run_series(
            binary=binary,
            work=work,
            tag="D-h2cl",
            target_port=h2_front,
            proxy=base_proxy,
            job_factory=lambda index: h2_cl_job(h2_front, index),
            weights=weights,
            attempts=args.attempts,
            extra_ports=[h2_back],
            timeout=45.0,
        )
        log("D2: h2-flow window-stall")
        # Each invocation writes six audit records (six daemon attempts inside
        # one job), each of which runs six flow-control cases.  Five invocations
        # give ~30 records without conflating one record with one internal case.
        h2_flow_invocations = max(1, args.attempts // 5)
        h2_flow_records, h2_flow_meta = run_series(
            binary=binary,
            work=work,
            tag="D-h2flow",
            target_port=h2_front,
            proxy=base_proxy,
            job_factory=lambda index: h2_flow_job(h2_front, index),
            weights=weights,
            attempts=h2_flow_invocations,
            extra_ports=[h2_back],
            timeout=90.0,
        )
        h2_cl_any = vector_metrics(
            h2_cl_records,
            success_h2_cl_any,
            model,
            extra={"poc_files": sum(int(m.get("poc_files") or 0) for m in h2_cl_meta)},
        )
        h2_cl_victim = vector_metrics(
            h2_cl_records,
            success_h2_cl_victim,
            model,
            extra={"poc_files": sum(int(m.get("poc_files") or 0) for m in h2_cl_meta)},
        )
        report["scenarios"]["D_h2_downgrade"] = {
            "h2_cl_any_marker": h2_cl_any,
            "h2_cl_victim_delivered": h2_cl_victim,
            "h2_flow": vector_metrics(
                h2_flow_records,
                success_h2_flow,
                model,
                extra={
                    "poc_files": sum(int(m.get("poc_files") or 0) for m in h2_flow_meta),
                    "window_stall_findings": sum(
                        1
                        for record in h2_flow_records
                        if has_kind(record, {"h2_window_stall"}, {"medium", "high"})
                    ),
                },
            ),
        }

        # ---- Matrix and bottlenecks --------------------------------------
        matrix = [
            (
                "cl.te",
                report["scenarios"]["B_clte_unkeyed_cache"]["cl_te"],
            ),
            (
                "cache-poison",
                report["scenarios"]["B_clte_unkeyed_cache"]["cache_poison"],
            ),
            (
                "blind-timing-desync",
                report["scenarios"]["C_blind_timing_desync"],
            ),
            (
                "h2.cl (victim-delivered)",
                report["scenarios"]["D_h2_downgrade"]["h2_cl_victim_delivered"],
            ),
            (
                "h2.cl (any marker)",
                report["scenarios"]["D_h2_downgrade"]["h2_cl_any_marker"],
            ),
            (
                "h2-flow",
                report["scenarios"]["D_h2_downgrade"]["h2_flow"],
            ),
        ]
        report["recall_matrix"] = [
            {
                "vector": name,
                "attempts": item["attempts"],
                "completed": item["completed"],
                "successes": item["successes"],
                "rate": item["rate"],
                "rate_completed": item["rate_completed"],
            }
            for name, item in matrix
        ]

        bottlenecks: List[str] = []
        clean_base = report["scenarios"]["A_clean_heavy_noise"]["baseline"]
        clean_heavy = report["scenarios"]["A_clean_heavy_noise"]["heavy_pareto"]
        if clean_base["fpr_completed"] > 0:
            bottlenecks.append(
                "clean baseline FPR=%d/%d (%s); kinds=%s"
                % (
                    clean_base["false_positive_records"],
                    clean_base["completed"],
                    clean_base["fpr_completed"],
                    clean_base["false_positive_by_kind"],
                )
            )
        if clean_heavy["fpr_completed"] > 0:
            bottlenecks.append(
                "clean heavy-noise FPR=%d/%d (%s); kinds=%s"
                % (
                    clean_heavy["false_positive_records"],
                    clean_heavy["completed"],
                    clean_heavy["fpr_completed"],
                    clean_heavy["false_positive_by_kind"],
                )
            )
        if clean_heavy["fpr_completed"] == 0 and clean_heavy["counters"]["meta_ml_evaluated"] == 0:
            bottlenecks.append(
                "clean heavy-noise FPR=0 is vacuous: meta_ml was never evaluated"
            )
        if clean_heavy["counters"]["conformal_evaluated"] == 0:
            bottlenecks.append(
                "Mondrian conformal path was not exercised (conformal_evaluated=0)"
            )
        if clean_heavy["counters"]["cusum_triggered"] == 0:
            bottlenecks.append("CUSUM never triggered on the clean heavy-noise run")
        if clean_base["counters"]["koopman_signal"] > 0 and clean_base["counters"]["w2_signal"] == 0:
            bottlenecks.append(
                "KoopmanPeriodMS fired on %d/%d clean baseline attempts while W2=0; "
                "Koopman is not discriminative on this workload"
                % (
                    clean_base["counters"]["koopman_signal"],
                    clean_base["completed"],
                )
            )
        if clean_heavy.get("poc_files", 0) > 0:
            bottlenecks.append(
                "daemon exported %d .http PoCs on the clean heavy-noise run while "
                "FPR=%d/%d; medium timing findings reach the PoC gate"
                % (
                    clean_heavy["poc_files"],
                    clean_heavy["false_positive_records"],
                    clean_heavy["completed"],
                )
            )
        if "h2_cl_victim_delivered" in report["scenarios"]["D_h2_downgrade"]:
            victim = report["scenarios"]["D_h2_downgrade"]["h2_cl_victim_delivered"]
            if victim["successes"] == 0:
                bottlenecks.append(
                    "h2.cl victim-delivered 0/%d; lab-h2-positive emits the marker on the "
                    "poison stream, so the benchmark cannot certify cross-connection H2.CL "
                    "against this lab (same-stream findings are reported separately)" % victim["attempts"]
                )
        h2_flow = report["scenarios"]["D_h2_downgrade"]["h2_flow"]
        if h2_flow["successes"] == 0:
            bottlenecks.append(
                "h2-flow 0/%d: no h2_flow_timing_shift/h2_flow_confirmed on the TLS lab; "
                "window_stall findings=%d"
                % (h2_flow["attempts"], h2_flow.get("window_stall_findings", 0))
            )
        else:
            bottlenecks.append(
                "h2-flow verdict %d/%d (completed %d/%d); window_stall findings=%d; "
                "the result is timing-shift evidence, not a marker-confirmed downgrade"
                % (
                    h2_flow["successes"],
                    h2_flow["attempts"],
                    h2_flow["completed"],
                    h2_flow["attempts"],
                    h2_flow.get("window_stall_findings", 0),
                )
            )
        blind = report["scenarios"]["C_blind_timing_desync"]
        if blind["successes"] == 0:
            bottlenecks.append(
                "blind timing verdict 0/%d; math signals: W2=%d Koopman=%d TDA=%d meta_ml=%d "
                "(a math signal without a verdict is not counted as recall)"
                % (
                    blind["attempts"],
                    blind["counters"]["w2_signal"],
                    blind["counters"]["koopman_signal"],
                    blind["counters"]["tda_signal"],
                    blind["counters"]["meta_ml_flag"],
                )
            )
        else:
            bottlenecks.append(
                "blind timing verdict %d/%d is driven by W2=%d/%d; Koopman=%d, TDA=%d, "
                "meta_ml=%d"
                % (
                    blind["successes"],
                    blind["attempts"],
                    blind["counters"]["w2_signal"],
                    blind["attempts"],
                    blind["counters"]["koopman_signal"],
                    blind["counters"]["tda_signal"],
                    blind["counters"]["meta_ml_flag"],
                )
            )
        if (
            clean_heavy["counters"]["meta_ml_evaluated"] > 0
            and clean_heavy["counters"]["meta_ml_findings"] == 0
            and blind["counters"]["meta_ml_evaluated"] > 0
            and blind["counters"]["meta_ml_findings"] == 0
        ):
            bottlenecks.append(
                "meta_ml was evaluated on %d clean-heavy and %d blind-timing records "
                "but emitted zero ml_meta_anomaly findings; the conformal path ran "
                "(%d evaluations) without a single true or false ML flag"
                % (
                    clean_heavy["counters"]["meta_ml_evaluated"],
                    blind["counters"]["meta_ml_evaluated"],
                    blind["counters"]["conformal_evaluated"],
                )
            )
        if clean_heavy["counters"]["tda_signal"] == 0 and blind["counters"]["tda_signal"] == 0:
            bottlenecks.append(
                "TDA never produced a usable beta1/persistence signal in either the "
                "clean-heavy or blind-timing runs"
            )
        gadget_scenario = report["scenarios"]["B_clte_unkeyed_cache"]["gadget"]
        if gadget_scenario["gadget_factor_size"] > 1:
            bottlenecks.append(
                "GadgetProbe returned %d candidate headers for one secret (%s); "
                "CachePoison succeeded only because the set contained %s"
                % (
                    gadget_scenario["gadget_factor_size"],
                    gadget_scenario["discovered_headers"],
                    gadget_scenario["secret_header"],
                )
            )
        if not gadget_scenario["secret_in_discovered"]:
            bottlenecks.append(
                "GadgetProbe did not include the secret header in its %d-name factor "
                "set from %d blind candidates; cache-poison consequently could not "
                "confirm the hidden header"
                % (gadget_scenario["gadget_factor_size"], gadget_scenario["blind_candidates"])
            )
        cache = report["scenarios"]["B_clte_unkeyed_cache"]["cache_poison"]
        if cache["successes"] < cache["attempts"]:
            bottlenecks.append(
                "cache-poison %d/%d (discovered set=%s, secret_in_set=%s)"
                % (
                    cache["successes"],
                    cache["attempts"],
                    gadget_scenario["discovered_headers"],
                    gadget_scenario["secret_in_discovered"],
                )
            )
        if not model.get("has_conformal"):
            bottlenecks.append(
                "model has no conformal manifest; conformal counters are structurally zero"
            )
        report["bottlenecks"] = bottlenecks

        report["elapsed_seconds"] = round(time.time() - started, 3)
        write_json(Path(args.out), report)
        print_summary(report)
        return 0
    except Exception as exc:
        report["error"] = str(exc)
        report["elapsed_seconds"] = round(time.time() - started, 3)
        write_json(Path(args.out), report)
        log("benchmark failed: %s" % exc)
        return 1
    finally:
        for proxy in proxies:
            proxy.close()
        for server in servers:
            stop_server(server)
        for proc in lab_procs:
            try:
                proc.terminate()
                proc.wait(timeout=5)
            except (subprocess.TimeoutExpired, OSError):
                try:
                    proc.kill()
                except OSError:
                    pass


def print_summary(report: Dict[str, Any]) -> None:
    print("\n=== honest field bench ===")
    print("model: %s conformal=%s calibration=%s" % (
        report.get("model", {}).get("source"),
        report.get("model", {}).get("has_conformal"),
        report.get("model", {}).get("conformal_calibration"),
    ))
    print("\nCLEAN / FPR")
    print("%-18s %8s %9s %9s %9s %9s %7s %7s %7s %7s %7s %7s %7s %7s %7s %7s" % (
        "mode", "attempts", "completed", "FP recs", "FP finds", "FPR", "med", "high",
        "meta_ml", "conf", "cusum", "hinf", "w2", "koop", "tda", "mlflag"))
    for mode in ("baseline", "heavy_pareto"):
        item = report["scenarios"]["A_clean_heavy_noise"][mode]
        c = item["counters"]
        print("%-18s %8d %9d %9d %9d %9.4f %7d %7d %7d %7d %7d %7d %7d %7d %7d %7d" % (
            mode, item["attempts"], item["completed"], item["false_positive_records"],
            item["false_positive_findings"], item["fpr_completed"],
            item.get("medium_false_findings", 0), item.get("high_false_findings", 0),
            c.get("meta_ml_evaluated", 0), c.get("conformal_evaluated", 0),
            c.get("cusum_triggered", 0), c.get("hinf_active", 0),
            c.get("w2_signal", 0), c.get("koopman_signal", 0),
            c.get("tda_signal", 0), c.get("meta_ml_flag", 0)))
    print("\nVECTOR RECALL (all attempts, then completed-only)")
    print("%-28s %8s %9s %9s %9s %9s" % (
        "vector", "attempts", "completed", "successes", "rate_all", "rate_done"))
    for row in report.get("recall_matrix", []):
        print("%-28s %8d %9d %9d %9.4f %9.4f" % (
            row["vector"], row["attempts"], row["completed"], row["successes"],
            row["rate"], row["rate_completed"]))
    print("\nMATH/META COUNTERS BY SCENARIO")
    print("%-28s %8s %9s %9s %9s %9s %7s %7s %7s" % (
        "scenario", "meta_ml", "conf", "cusum", "hinf", "w2", "koop", "tda", "mlflag"))
    for name, path in (
        ("A baseline", ("A_clean_heavy_noise", "baseline")),
        ("A heavy", ("A_clean_heavy_noise", "heavy_pareto")),
        ("B cl.te", ("B_clte_unkeyed_cache", "cl_te")),
        ("B cache", ("B_clte_unkeyed_cache", "cache_poison")),
        ("C blind timing", ("C_blind_timing_desync",)),
        ("D h2.cl any", ("D_h2_downgrade", "h2_cl_any_marker")),
        ("D h2.cl victim", ("D_h2_downgrade", "h2_cl_victim_delivered")),
        ("D h2-flow", ("D_h2_downgrade", "h2_flow")),
    ):
        node: Any = report["scenarios"]
        for key in path:
            node = node[key]
        c = node["counters"]
        print("%-28s %8d %9d %9d %9d %9d %7d %7d %7d" % (
            name, c.get("meta_ml_evaluated", 0), c.get("conformal_evaluated", 0),
            c.get("cusum_triggered", 0), c.get("hinf_active", 0),
            c.get("w2_signal", 0), c.get("koopman_signal", 0),
            c.get("tda_signal", 0), c.get("meta_ml_flag", 0)))
    print("\nBOTTLENECKS")
    for item in report.get("bottlenecks", []):
        print(" - %s" % item)
    print("\nwrote %s" % OUT_PATH)


if __name__ == "__main__":
    raise SystemExit(main())
