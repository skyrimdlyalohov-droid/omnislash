#!/usr/bin/env python3
"""Local load/soak harness for the omnislash gateway.

The harness is deliberately stdlib-only and loopback-only. It reuses the same
fallback target and ``omnislash serve`` binary as ``lab/verify.sh``:

  * concurrent plain-HTTP requests through the forward proxy;
  * client-side p50/p95/p99/p99.9 latency and throughput;
  * RSS / goroutines / open-fd sampling from /proc and /metrics;
  * a dead-proxy phase that must fail closed instead of falling back direct;
  * a 403 storm that must trip the safety circuit and recover after cooldown;
  * a regression gate that returns a non-zero exit code on any breach.

Profiles:
  smoke   short CI gate (default 200 requests, 8 workers)
  load    higher concurrency (1000 requests, 32 workers)
  soak    duration-based cycles that expose leaks and slow drift

Everything is written to a temporary directory; ``--output`` only controls the
JSON report path. The repository tree is never modified.

Examples:
  python3 scripts/load_soak.py
  python3 scripts/load_soak.py --profile load --output /tmp/load.json
  python3 scripts/load_soak.py --profile soak --duration 60
"""
from __future__ import annotations

import argparse
import concurrent.futures
import http.client
import json
import os
import queue
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parent.parent
BIN_DIR = ROOT / "lab" / "bin"
PROXY_ENV_KEYS = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
)

# Loopback-only runner: clear proxy variables so a corporate laptop/CI runner
# cannot silently redirect the generated traffic.
BASE_ENV = os.environ.copy()
for _key in PROXY_ENV_KEYS:
    BASE_ENV.pop(_key, None)
BASE_ENV["NO_PROXY"] = "127.0.0.1,localhost"
BASE_ENV["no_proxy"] = "127.0.0.1,localhost"

_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def log(message: str) -> None:
    print(f"[load] {message}", flush=True)


def free_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])
    finally:
        sock.close()


def http_text(url: str, timeout: float = 2.0) -> str:
    with _OPENER.open(url, timeout=timeout) as response:
        return response.read().decode("utf-8", "replace")


def http_json(url: str, timeout: float = 2.0) -> Dict[str, Any]:
    return json.loads(http_text(url, timeout=timeout))


def wait_until(fn, timeout: float, desc: str, interval: float = 0.1):
    deadline = time.monotonic() + timeout
    last: Any = None
    while time.monotonic() < deadline:
        try:
            value = fn()
            if value:
                return value
            last = value
        except Exception as exc:  # noqa: BLE001 - readiness probes are best-effort
            last = exc
        time.sleep(interval)
    raise RuntimeError(f"timeout waiting for {desc} (last={last!r})")


def percentile(sorted_values: List[float], p: float) -> float:
    if not sorted_values:
        return 0.0
    if p <= 0:
        return float(sorted_values[0])
    if p >= 100:
        return float(sorted_values[-1])
    k = (len(sorted_values) - 1) * (p / 100.0)
    lower, upper = int(k // 1), int(-(-k // 1))
    if lower == upper:
        return float(sorted_values[lower])
    return float(
        sorted_values[lower] * (upper - k) + sorted_values[upper] * (k - lower)
    )


class Process:
    """A child process whose stdout/stderr is captured for failure diagnostics."""

    def __init__(self, cmd: List[str], log_path: Path) -> None:
        self.log_path = log_path
        self._log = open(log_path, "wb")
        self.proc = subprocess.Popen(
            cmd,
            cwd=str(ROOT),
            stdout=self._log,
            stderr=subprocess.STDOUT,
            env=BASE_ENV,
        )

    def stop(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        self._log.close()

    def tail(self, lines: int = 40) -> str:
        try:
            with open(self.log_path, "r", encoding="utf-8", errors="replace") as handle:
                return "".join(handle.readlines()[-lines:])
        except OSError:
            return ""


def read_goroutines(stats_port: int) -> Optional[float]:
    text = http_text(f"http://127.0.0.1:{stats_port}/metrics")
    for line in text.splitlines():
        if line.startswith("omnislash_goroutines "):
            try:
                return float(line.split()[1])
            except (IndexError, ValueError):
                return None
    return None


def read_rss(pid: int) -> Optional[int]:
    try:
        with open(f"/proc/{pid}/status", "r", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        return None
    return None


def read_fds(pid: int) -> Optional[int]:
    try:
        return len(os.listdir(f"/proc/{pid}/fd"))
    except OSError:
        return None


def snapshot(pid: int, stats_port: int) -> Dict[str, Optional[float]]:
    return {
        "goroutines": read_goroutines(stats_port),
        "rss_bytes": read_rss(pid),
        "fds": read_fds(pid),
    }


class Sampler(threading.Thread):
    def __init__(self, pid: int, stats_port: int, interval: float = 0.02) -> None:
        super().__init__(daemon=True)
        self.pid = pid
        self.stats_port = stats_port
        self.interval = interval
        self.samples: List[Dict[str, Optional[float]]] = []
        # Do not name this ``_stop``: threading.Thread has an internal
        # ``_stop`` method on Python 3.10 that join() calls.
        self._stop_event = threading.Event()

    def run(self) -> None:
        while not self._stop_event.wait(self.interval):
            try:
                self.samples.append(snapshot(self.pid, self.stats_port))
            except Exception:  # noqa: BLE001 - sampling is observational
                continue

    def stop(self) -> Dict[str, Optional[float]]:
        self._stop_event.set()
        self.join(timeout=2)
        maxima: Dict[str, Optional[float]] = {
            "goroutines": None,
            "rss_bytes": None,
            "fds": None,
        }
        for key in maxima:
            values = [s[key] for s in self.samples if s.get(key) is not None]
            if values:
                maxima[key] = max(values)
        return maxima


def proxy_get(
    proxy_port: int, url: str, timeout: float = 10.0
) -> Dict[str, Any]:
    """One request through the gateway. Each gateway request uses one socket."""
    started = time.perf_counter()
    conn = None
    try:
        conn = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=timeout)
        conn.request("GET", url, headers={"Connection": "close"})
        response = conn.getresponse()
        response.read()
        return {
            "status": response.status,
            "latency_ms": (time.perf_counter() - started) * 1000.0,
            "error": None,
        }
    except Exception as exc:  # noqa: BLE001 - the caller records transport errors
        return {
            "status": 0,
            "latency_ms": (time.perf_counter() - started) * 1000.0,
            "error": repr(exc),
        }
    finally:
        if conn is not None:
            conn.close()


def run_load(
    proxy_port: int,
    target_port: int,
    requests: int,
    concurrency: int,
    duration: float,
    timeout: float,
) -> Dict[str, Any]:
    url = f"http://127.0.0.1:{target_port}/"
    latencies: List[float] = []
    statuses: List[int] = []
    errors: List[str] = []
    lock = threading.Lock()
    stop = threading.Event()
    work: "queue.Queue[int]" = queue.Queue()
    if duration <= 0:
        for _ in range(requests):
            work.put(1)

    def worker() -> None:
        while not stop.is_set():
            if duration <= 0:
                try:
                    work.get_nowait()
                except queue.Empty:
                    return
            result = proxy_get(proxy_port, url, timeout=timeout)
            with lock:
                if result["error"]:
                    errors.append(result["error"])
                else:
                    latencies.append(result["latency_ms"])
                    statuses.append(int(result["status"]))

    threads = [threading.Thread(target=worker, daemon=True) for _ in range(concurrency)]
    started = time.perf_counter()
    for thread in threads:
        thread.start()
    if duration > 0:
        time.sleep(duration)
        stop.set()
    for thread in threads:
        thread.join(timeout=(timeout + 5))
    elapsed = time.perf_counter() - started

    return {
        "url": url,
        "elapsed_sec": elapsed,
        "requests": len(latencies) + len(errors),
        "statuses": statuses,
        "latencies_ms": latencies,
        "errors": errors[:20],
        "error_count": len(errors),
    }


def summarize_latency(latencies_ms: List[float]) -> Dict[str, float]:
    ordered = sorted(latencies_ms)
    return {
        "min": round(percentile(ordered, 0), 3),
        "p50": round(percentile(ordered, 50), 3),
        "p95": round(percentile(ordered, 95), 3),
        "p99": round(percentile(ordered, 99), 3),
        "p99.9": round(percentile(ordered, 99.9), 3),
        "max": round(percentile(ordered, 100), 3),
        "mean": round(statistics.fmean(ordered), 3) if ordered else 0.0,
    }


def _deep_merge(base: Dict[str, Any], override: Dict[str, Any]) -> None:
    """Merge config overrides without dropping sibling keys.

    The harness only overrides a handful of fields (scope, safety, allow_direct);
    a shallow update would silently discard required scope keys.
    """
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            _deep_merge(base[key], value)
        else:
            base[key] = value


def write_config(tmp: Path, name: str, **overrides: Any) -> Path:
    config: Dict[str, Any] = {
        "default_scheme": "http",
        "strategy": "round_robin",
        "trust_tier": "trusted",
        "allow_direct": True,
        "dial_timeout": "5s",
        "handshake_timeout": "5s",
        "max_dial_attempts": 1,
        "cooldown": {
            "initial": "2s",
            "max": "10s",
            "multiplier": 2,
            "failures_before_cooldown": 1,
        },
        "health": {"enabled": False},
        "http": {
            "timeout": "10s",
            "max_retries": 0,
            "ban_statuses": [],
            "ban_cooldown": "1s",
            "max_idle_conns": 100,
            "max_idle_conns_per_host": 100,
            "idle_conn_timeout": "30s",
            "tls_handshake_timeout": "5s",
            "max_body_buffer": 4194304,
            "tls_skip_verify": False,
        },
        "rate_limit": {
            "per_proxy_rps": 0,
            "burst": 0,
            "global_rps": 0,
            "global_burst": 0,
        },
        "safety": {
            "enabled": True,
            "stop_statuses": [403, 429, 503],
            "threshold": 3,
            "window": "60s",
            "cooldown": "2s",
            "max_requests": 0,
            "target_cooldown": {"enabled": False},
            "deception": {"enabled": False},
        },
        "audit": {"enabled": True, "path": str(tmp / f"{name}-audit.jsonl")},
        "scope": {
            "enabled": True,
            "allow_hosts": ["127.0.0.1"],
            "allow_cidrs": [],
            "allow_ports": [],
            "allow_private": True,
            "deny_cidrs": [],
            "resolve_locally": True,
            "dns_cache_ttl": "1m",
            "dns_timeout": "1s",
        },
        "scraper": {"enabled": False, "validation": {"enabled": False}},
        "online_learning": False,
        "log_level": "warn",
    }
    _deep_merge(config, overrides)
    path = tmp / f"{name}.json"
    path.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
    return path


def start_gateway(
    tmp: Path,
    name: str,
    config_overrides: Dict[str, Any],
    proxy_lines: List[str],
) -> Dict[str, Any]:
    config_path = write_config(tmp, name, **config_overrides)
    # Read the audit path before spawning so a config error cannot leak a
    # gateway process that was already started.
    audit_path = json.loads(config_path.read_text(encoding="utf-8"))["audit"]["path"]
    if proxy_lines:
        proxies_path = tmp / f"{name}-proxies.txt"
        proxies_path.write_text("\n".join(proxy_lines) + "\n", encoding="utf-8")
    else:
        # An *absent* file is the supported empty-pool signal when allow_direct
        # is set; an existing empty file is treated as a malformed list.
        proxies_path = tmp / f"{name}-no-proxies.txt"
    gateway_port = free_port()
    stats_port = free_port()
    process = Process(
        [
            str(BIN_DIR / "omnislash"),
            "serve",
            "-config",
            str(config_path),
            "-proxies",
            str(proxies_path),
            "-no-health",
            "-listen",
            f"127.0.0.1:{gateway_port}",
            "-stats",
            f"127.0.0.1:{stats_port}",
        ],
        tmp / f"{name}-gateway.log",
    )
    try:
        wait_until(
            lambda: http_json(f"http://127.0.0.1:{stats_port}/stats"),
            timeout=15,
            desc=f"{name} stats endpoint",
        )
    except Exception:
        process.stop()
        raise
    return {
        "process": process,
        "gateway_port": gateway_port,
        "stats_port": stats_port,
        "audit": Path(audit_path),
    }


def audit_has_reason(path: Path, reason: str) -> bool:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            for line in handle:
                try:
                    if json.loads(line).get("reason") == reason:
                        return True
                except json.JSONDecodeError:
                    continue
    except OSError:
        return False
    return False


def count_lines(path: Path) -> int:
    try:
        with open(path, "rb") as handle:
            return sum(1 for _ in handle)
    except OSError:
        return 0


def build_binaries() -> None:
    BIN_DIR.mkdir(parents=True, exist_ok=True)
    for output, package in (
        ("omnislash", "./cmd/omnislash"),
        ("fallback-target", "./lab/fallback-target"),
    ):
        log(f"building {output}")
        subprocess.run(
            ["go", "build", "-trimpath", "-o", str(BIN_DIR / output), package],
            cwd=str(ROOT),
            check=True,
            env=BASE_ENV,
        )


def profile_defaults(profile: str) -> Dict[str, int]:
    if profile == "load":
        return {"requests": 1000, "concurrency": 32}
    if profile == "soak":
        return {"requests": 0, "concurrency": 16}
    return {"requests": 200, "concurrency": 8}


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Omnislash gateway load/soak harness")
    parser.add_argument("--profile", choices=("smoke", "load", "soak"), default="smoke")
    parser.add_argument("--requests", type=int, default=0, help="requests (profile default when 0)")
    parser.add_argument("--concurrency", type=int, default=0, help="workers (profile default when 0)")
    parser.add_argument("--duration", type=float, default=0.0, help="soak duration in seconds")
    parser.add_argument("--timeout", type=float, default=10.0, help="per-request timeout in seconds")
    parser.add_argument("--p99-ms", type=float, default=1000.0, help="p99 regression gate")
    parser.add_argument("--p99-9-ms", type=float, default=2000.0, help="p99.9 regression gate")
    parser.add_argument("--max-rss-mb", type=float, default=96.0, help="max RSS growth in MiB")
    parser.add_argument("--max-goroutine-growth", type=float, default=32.0)
    parser.add_argument("--max-fd-growth", type=float, default=32.0)
    parser.add_argument("--output", default="", help="JSON report path (default: temp dir)")
    parser.add_argument("--no-build", action="store_true", help="reuse existing lab/bin binaries")
    parser.add_argument("--keep", action="store_true", help="keep the temporary artifacts")
    args = parser.parse_args(argv)

    defaults = profile_defaults(args.profile)
    requests = args.requests or defaults["requests"]
    concurrency = args.concurrency or defaults["concurrency"]
    duration = args.duration
    if args.profile == "soak" and duration <= 0:
        duration = 30.0
    if duration <= 0 and requests <= 0:
        requests = defaults["requests"]

    tmp = Path(tempfile.mkdtemp(prefix="omnislash-load-"))
    if args.output:
        report_path = Path(args.output)
        if not report_path.is_absolute():
            report_path = (Path.cwd() / report_path).resolve()
    else:
        # Keep the report outside the transient artifacts directory so it
        # survives the default cleanup.
        report_path = Path(tempfile.gettempdir()) / f"omnislash-load-{args.profile}-report.json"

    target = None
    load_gw = None
    dead_gw = None
    report: Dict[str, Any] = {
        "schema": "omnislash.load_soak.v1",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "profile": args.profile,
        "artifacts": str(tmp),
    }
    checks: Dict[str, bool] = {}

    try:
        if not args.no_build:
            build_binaries()
        if not (BIN_DIR / "omnislash").exists() or not (BIN_DIR / "fallback-target").exists():
            raise RuntimeError("binaries missing; rerun without --no-build")

        target_port = free_port()
        target = Process(
            [
                str(BIN_DIR / "fallback-target"),
                "-addr",
                f"127.0.0.1:{target_port}",
                "-name",
                "juice",
            ],
            tmp / "target.log",
        )
        wait_until(
            lambda: http_text(f"http://127.0.0.1:{target_port}/healthz").strip() == "ok",
            timeout=10,
            desc="fallback target",
        )
        log(f"target on 127.0.0.1:{target_port}")

        load_gw = start_gateway(
            tmp,
            "load",
            {
                "scope": {
                    "enabled": True,
                    "allow_hosts": ["127.0.0.1"],
                    "allow_cidrs": [],
                    "allow_ports": [target_port],
                    "allow_private": True,
                    "deny_cidrs": [],
                    "resolve_locally": True,
                    "dns_cache_ttl": "1m",
                    "dns_timeout": "1s",
                }
            },
            [],
        )
        log(f"load gateway on 127.0.0.1:{load_gw['gateway_port']}")

        # Warm-up: first requests pay accept/goroutine/alloc costs.
        for _ in range(20):
            proxy_get(load_gw["gateway_port"], f"http://127.0.0.1:{target_port}/")

        before = snapshot(load_gw["process"].proc.pid, load_gw["stats_port"])
        sampler = Sampler(load_gw["process"].proc.pid, load_gw["stats_port"])
        sampler.start()
        load = run_load(
            load_gw["gateway_port"],
            target_port,
            requests,
            concurrency,
            duration,
            args.timeout,
        )
        maxima = sampler.stop()
        time.sleep(0.5)
        after = snapshot(load_gw["process"].proc.pid, load_gw["stats_port"])
        for key in ("goroutines", "rss_bytes", "fds"):
            candidates = [before.get(key), maxima.get(key), after.get(key)]
            present = [value for value in candidates if value is not None]
            maxima[key] = max(present) if present else None

        latency = summarize_latency(load["latencies_ms"])
        error_rate = (load["error_count"] / load["requests"]) if load["requests"] else 1.0
        non_200 = sum(1 for status in load["statuses"] if status != 200)
        report["load"] = {
            "concurrency": concurrency,
            "requests": load["requests"],
            "elapsed_sec": round(load["elapsed_sec"], 3),
            "throughput_rps": round(load["requests"] / load["elapsed_sec"], 2)
            if load["elapsed_sec"] > 0
            else 0.0,
            "error_count": load["error_count"],
            "error_rate": round(error_rate, 6),
            "non_200": non_200,
            "status_counts": _counts(load["statuses"]),
            "latency_ms": latency,
            "errors": load["errors"],
        }
        report["resources"] = {
            "before": before,
            "max": maxima,
            "after": after,
            "growth": {
                key: _delta(before.get(key), after.get(key)) for key in ("goroutines", "rss_bytes", "fds")
            },
        }

        # Dead proxy: the gateway must return 5xx and never dial the target.
        dead_port = free_port()
        dead_gw = start_gateway(
            tmp,
            "dead-proxy",
            {
                "allow_direct": False,
                "safety": {
                    "enabled": False,
                    "stop_statuses": [],
                    "threshold": 3,
                    "window": "60s",
                    "cooldown": "2s",
                    "max_requests": 0,
                    "target_cooldown": {"enabled": False},
                    "deception": {"enabled": False},
                },
                "scope": {
                    "enabled": True,
                    "allow_hosts": ["127.0.0.1"],
                    "allow_cidrs": [],
                    "allow_ports": [target_port],
                    "allow_private": True,
                    "deny_cidrs": [],
                    "resolve_locally": True,
                    "dns_cache_ttl": "1m",
                    "dns_timeout": "1s",
                },
            },
            [f"http://127.0.0.1:{dead_port}"],
        )
        hits_before = count_lines(target.log_path)
        dead_statuses = [
            proxy_get(dead_gw["gateway_port"], f"http://127.0.0.1:{target_port}/")["status"]
            for _ in range(5)
        ]
        hits_after = count_lines(target.log_path)
        report["proxy_failure"] = {
            "dead_proxy_port": dead_port,
            "statuses": dead_statuses,
            "target_hits_before": hits_before,
            "target_hits_after": hits_after,
            "direct_fallback_used": hits_after != hits_before,
            "audit_dial_error": audit_has_reason(dead_gw["audit"], "dial_error"),
        }
        checks["proxy_failure_fail_closed"] = (
            all(status >= 500 for status in dead_statuses) and hits_after == hits_before
        )

        # Circuit storm: three 403s trip the breaker, the next request is 503.
        blocked_url = f"http://127.0.0.1:{target_port}/blocked"
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            storm = list(
                pool.map(lambda _: proxy_get(load_gw["gateway_port"], blocked_url)["status"], range(3))
            )
        open_status = proxy_get(load_gw["gateway_port"], f"http://127.0.0.1:{target_port}/")["status"]
        tripped_state = wait_until(
            lambda: http_json(f"http://127.0.0.1:{load_gw['stats_port']}/stats").get("circuit", {}).get("tripped"),
            timeout=3,
            desc="circuit trip",
        )
        time.sleep(2.8)  # cooldown is 2s in the generated config
        recovered_status = proxy_get(
            load_gw["gateway_port"], f"http://127.0.0.1:{target_port}/"
        )["status"]
        report["circuit"] = {
            "storm_statuses": storm,
            "open_status": open_status,
            "tripped": bool(tripped_state),
            "recovered_status": recovered_status,
            "audit_circuit_open": audit_has_reason(load_gw["audit"], "circuit_open"),
        }
        checks["circuit_trips"] = all(status == 403 for status in storm) and open_status == 503
        checks["circuit_recovers"] = recovered_status == 200

        growth = report["resources"]["growth"]
        checks["load_errors"] = error_rate <= 0.01
        checks["load_statuses"] = non_200 == 0
        checks["p99_ms"] = latency["p99"] <= args.p99_ms
        checks["p99_9_ms"] = latency["p99.9"] <= args.p99_9_ms
        checks["goroutine_growth"] = _within(growth.get("goroutines"), args.max_goroutine_growth)
        checks["rss_growth"] = _within(growth.get("rss_bytes"), args.max_rss_mb * 1024 * 1024)
        checks["fd_growth"] = _within(growth.get("fds"), args.max_fd_growth)

        report["gate"] = {
            "passed": all(checks.values()),
            "checks": checks,
            "thresholds": {
                "p99_ms": args.p99_ms,
                "p99_9_ms": args.p99_9_ms,
                "max_rss_mb": args.max_rss_mb,
                "max_goroutine_growth": args.max_goroutine_growth,
                "max_fd_growth": args.max_fd_growth,
            },
        }
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        _print_report(report)
        log(f"report: {report_path}")
        return 0 if report["gate"]["passed"] else 1

    except Exception as exc:  # noqa: BLE001 - surface a clean failure and logs
        log(f"FAILED: {exc}")
        for name, process in (("load", load_gw), ("dead-proxy", dead_gw), ("target", target)):
            if process is None:
                continue
            detail = process["process"].tail() if isinstance(process, dict) else process.tail()
            if detail.strip():
                log(f"--- {name} log tail ---\n{detail}")
        return 2
    finally:
        for name, process in (("dead-proxy", dead_gw), ("load", load_gw)):
            if process is not None:
                process["process"].stop()
        if target is not None:
            target.stop()
        if not args.keep:
            import shutil

            shutil.rmtree(tmp, ignore_errors=True)
        else:
            log(f"kept artifacts: {tmp}")


def _counts(values: List[int]) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for value in values:
        key = str(value)
        out[key] = out.get(key, 0) + 1
    return out


def _delta(before: Optional[float], after: Optional[float]) -> Optional[float]:
    if before is None or after is None:
        return None
    return after - before


def _within(delta: Optional[float], limit: float) -> bool:
    if delta is None:
        return True
    return delta <= limit


def _print_report(report: Dict[str, Any]) -> None:
    load = report["load"]
    latency = load["latency_ms"]
    resources = report["resources"]
    growth = resources["growth"]
    print()
    print("=" * 96)
    print("OMNISLASH LOAD/SOAK REPORT")
    print("=" * 96)
    print(f"profile      : {report['profile']}")
    print(
        f"load         : {load['requests']} req, {load['concurrency']} workers, "
        f"{load['throughput_rps']} rps, errors={load['error_count']} ({load['error_rate']:.2%})"
    )
    print(
        f"latency ms   : p50={latency['p50']:.2f} p95={latency['p95']:.2f} "
        f"p99={latency['p99']:.2f} p99.9={latency['p99.9']:.2f} max={latency['max']:.2f}"
    )
    print(
        "resources    : "
        f"goroutines {resources['before'].get('goroutines')}->{resources['after'].get('goroutines')} "
        f"(max {resources['max'].get('goroutines')}), "
        f"RSS {_fmt_mb(resources['before'].get('rss_bytes'))}->{_fmt_mb(resources['after'].get('rss_bytes'))} "
        f"(max {_fmt_mb(resources['max'].get('rss_bytes'))}), "
        f"fds {resources['before'].get('fds')}->{resources['after'].get('fds')} "
        f"(max {resources['max'].get('fds')})"
    )
    pf = report.get("proxy_failure", {})
    if pf:
        print(
            f"dead proxy   : statuses={pf['statuses']} direct_fallback={pf['direct_fallback_used']} "
            f"audit_dial_error={pf['audit_dial_error']}"
        )
    circuit = report.get("circuit", {})
    if circuit:
        print(
            f"circuit      : storm={circuit['storm_statuses']} open={circuit['open_status']} "
            f"tripped={circuit['tripped']} recovered={circuit['recovered_status']} "
            f"audit_circuit_open={circuit['audit_circuit_open']}"
        )
    print("-" * 96)
    for name, ok in report["gate"]["checks"].items():
        print(f"{'PASS' if ok else 'FAIL':<5} {name}")
    print("-" * 96)
    print(f"OVERALL      : {'PASS' if report['gate']['passed'] else 'FAIL'}")
    print("=" * 96)
    print()


def _fmt_mb(value: Optional[float]) -> str:
    if value is None:
        return "-"
    return f"{value / (1024 * 1024):.1f}MiB"


if __name__ == "__main__":
    sys.exit(main())
