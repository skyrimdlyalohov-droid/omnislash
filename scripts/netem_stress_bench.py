#!/usr/bin/env python3
"""Reproducible heavy-noise benchmark for OmniSlash math/ML robustness.

Stdlib only. It builds the existing lab binaries, starts a clean target and a
CL.TE vulnerable front/backend pair, then runs omnislash daemon twice:

  A. baseline: direct loopback, no artificial delay
  B. heavy noise: `tc netem` when CAP_NET_ADMIN is available, otherwise the
     real `cmd/bench-faultproxy` TCP fault injector (80-120 ms jitter, 2% loss)

It also runs research/online_loop.py while the daemon is writing audit JSONL and
records the offset shift, updated cells and LinUCB arms. Results go to
docs/benchmarks_latest.json.

Exit code is 0 only when the benchmark itself completes; findings are data, not
a test failure. The script never edits production Go code or repository state.
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent
OUT_PATH = ROOT / "docs" / "benchmarks_latest.json"
GO = shutil.which("go") or "go"
PYTHON = sys.executable
TC = shutil.which("tc")


def log(message: str) -> None:
    print(f"[netem-bench] {message}", flush=True)


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def wait_port(port: int, timeout: float = 8.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def run(command: List[str], *, cwd: Path = ROOT, timeout: float = 120.0,
        check: bool = False) -> subprocess.CompletedProcess:
    return subprocess.run(
        command, cwd=str(cwd), text=True, capture_output=True, timeout=timeout,
        check=check,
    )


def build_binaries(bin_dir: Path) -> Dict[str, Path]:
    bin_dir.mkdir(parents=True, exist_ok=True)
    targets = {
        "omnislash": "./cmd/omnislash",
        "lab_h1": "./cmd/lab-h1-positive",
        "faultproxy": "./cmd/bench-faultproxy",
    }
    out: Dict[str, Path] = {}
    for name, pkg in targets.items():
        path = bin_dir / name
        log(f"building {pkg}")
        result = run([GO, "build", "-o", str(path), pkg], timeout=180)
        if result.returncode != 0:
            raise RuntimeError(f"go build {pkg} failed:\n{result.stderr}")
        out[name] = path
    return out


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def transport_config(path: Path, ports: Iterable[int], audit_path: Path) -> None:
    config = {
        "default_scheme": "http",
        "trust_tier": "trusted",
        "allow_direct": True,
        "strategy": "round_robin",
        "dial_timeout": "5s",
        "handshake_timeout": "5s",
        "proxy_connect_timeout": "2s",
        "utls_handshake_timeout": "5s",
        "ttfb_timeout": "5s",
        "http": {"timeout": "8s", "max_retries": 0, "tls_skip_verify": True},
        "probe": {"read_timeout": "5s", "max_response_bytes": 1048576},
        "scope": {
            "enabled": True,
            "allow_hosts": ["127.0.0.1"],
            "allow_ports": sorted({int(p) for p in ports}),
            "allow_private": True,
            "resolve_locally": True,
        },
        "rate_limit": {"global_rps": 20, "global_burst": 1, "per_host_min_interval": "50ms"},
        "safety": {"enabled": False},
        "audit": {"enabled": True, "path": str(audit_path)},
        "online_learning": False,
        "log_level": "warn",
    }
    write_json(path, config)


def daemon_config(path: Path, transport: Path, audit: Path, jobs: List[Dict[str, Any]],
                  poc_dir: Path, online_paths: Optional[Dict[str, str]] = None) -> None:
    payload = {
        "omnislash_config": str(transport),
        "proxies": "",
        "log_file": str(audit),
        "poc_dir": str(poc_dir),
        "poll_interval": "1s",
        "concurrency": 1,
        "exit_on_success": False,
        "jobs": jobs,
        "generated_scope": {"allow_hosts": ["127.0.0.1"], "allow_private": True},
    }
    if online_paths:
        payload["online_paths"] = online_paths
    write_json(path, payload)


def clean_job(port: int, attempts: int) -> Dict[str, Any]:
    return {
        "name": "clean-no-fp",
        "enabled": True,
        "target": {"addr": f"127.0.0.1:{port}", "host": "127.0.0.1", "path": "/"},
        "tls": "none",
        "probe": "differential-fuzz",
        "pairs": 3,
        "attempts": attempts,
        "timeout": "5s",
        "idle": "200ms",
        "robust_alpha": 0.01,
        "anomaly_shift_ms": 50,
        "success_finding": "__bench_never__",
    }


def vulnerable_job(port: int, attempts: int) -> Dict[str, Any]:
    return {
        "name": "vuln-clte",
        "enabled": True,
        "target": {"addr": f"127.0.0.1:{port}", "host": "127.0.0.1", "path": "/"},
        "tls": "none",
        "probe": "smuggle-chain",
        "variant": "cl.te",
        "victim_method": "POST",
        "victim_path": "/victim",
        "success_contains": "OMNI-H1-CLTE-TP",
        "attempts": attempts,
        "timeout": "5s",
        "idle": "300ms",
        "until_success": False,
        "success_finding": "__bench_never__",
    }


def start_clean_target(port: int, work: Path) -> subprocess.Popen:
    proc = subprocess.Popen(
        [PYTHON, "-m", "http.server", str(port), "--bind", "127.0.0.1"],
        cwd=str(work), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    if not wait_port(port):
        proc.terminate()
        raise RuntimeError("clean target did not start")
    return proc


def start_vulnerable(binary: Path, front: int, backend: int, log_path: Path) -> subprocess.Popen:
    handle = log_path.open("w", encoding="utf-8")
    proc = subprocess.Popen(
        [str(binary), "-listen", f"127.0.0.1:{front}", "-backend", f"127.0.0.1:{backend}"],
        cwd=str(ROOT), stdout=handle, stderr=handle,
    )
    if not wait_port(front):
        proc.terminate()
        raise RuntimeError("vulnerable front did not start")
    return proc


def start_fault_proxy(binary: Path, listen: int, target: int, log_path: Path,
                      min_jitter: str = "80ms", max_jitter: str = "120ms",
                      loss: str = "0.02") -> subprocess.Popen:
    handle = log_path.open("w", encoding="utf-8")
    proc = subprocess.Popen(
        [str(binary), "-listen", f"127.0.0.1:{listen}", "-target", f"127.0.0.1:{target}",
         "-min-jitter", min_jitter, "-max-jitter", max_jitter, "-loss", loss, "-rst", "0"],
        cwd=str(ROOT), stdout=handle, stderr=handle,
    )
    if not wait_port(listen):
        proc.terminate()
        raise RuntimeError("fault proxy did not start")
    return proc


def enable_netem() -> bool:
    if not TC or not hasattr(os, "geteuid") or os.geteuid() != 0:
        return False
    try:
        shown = run([TC, "qdisc", "show", "dev", "lo"], timeout=10)
        if "netem" in (shown.stdout or ""):
            return False
        result = run([TC, "qdisc", "add", "dev", "lo", "root", "netem",
                      "delay", "80ms", "40ms", "distribution", "pareto", "loss", "2%"],
                     timeout=10)
        return result.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def disable_netem() -> None:
    if not TC:
        return
    try:
        run([TC, "qdisc", "del", "dev", "lo", "root"], timeout=10)
    except (OSError, subprocess.SubprocessError):
        pass


def read_audit(path: Path) -> List[Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    if not path.exists():
        return records
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            value = json.loads(line)
        except ValueError:
            continue
        if isinstance(value, dict):
            records.append(value)
    return records


def run_daemon(binary: Path, config: Path, audit: Path, timeout: float) -> Tuple[int, float]:
    started = time.time()
    result = run([str(binary), "-config", str(config), "-once"], timeout=timeout)
    elapsed = time.time() - started
    if not audit.exists():
        raise RuntimeError(f"daemon produced no audit: {result.stderr[-2000:]}")
    return result.returncode, elapsed


def run_online_loop(loop_script: Path, audit: Path, weights: Path, offset: Path,
                    status: Path, control: Path, work: Path) -> Dict[str, Any]:
    before_offset = read_offset(offset)
    before_weights = read_weights(weights)
    result = run([PYTHON, str(loop_script), "--audit", str(audit),
                  "--weights", str(weights), "--offset", str(offset),
                  "--status", str(status), "--control", str(control), "--once"],
                 cwd=work, timeout=60)
    after_offset = read_offset(offset)
    after_weights = read_weights(weights)
    return {
        "returncode": result.returncode,
        "stderr": (result.stderr or "")[-1000:],
        "offset_before": before_offset,
        "offset_after": after_offset,
        "offset_delta": max(0, after_offset - before_offset),
        "global_before": len(before_weights.get("global") or {}),
        "global_after": len(after_weights.get("global") or {}),
        "linucb_arms": len((after_weights.get("linucb") or {}).get("arms") or {}),
    }


def read_offset(path: Path) -> int:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        return int(value.get("offset") or 0)
    except (OSError, ValueError, AttributeError):
        return 0


def read_weights(path: Path) -> Dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def finding_signals(record: Dict[str, Any]) -> Tuple[bool, bool]:
    """Return (confirmed, noisy_candidate) for one audit line."""
    findings = record.get("findings") or (record.get("result") or {}).get("findings") or []
    confirmed = False
    noisy = False
    for finding in findings:
        kind = str((finding or {}).get("kind") or "")
        confidence = str((finding or {}).get("confidence") or "")
        if kind in {"smuggle_confirmed", "h2_cl_confirmed", "h3_cl_desync",
                    "cache_poisoned", "bell_queue_coupling", "bola", "bfla",
                    "blind_403"} and confidence == "high":
            confirmed = True
        if kind in {"combined_weak_shift", "ml_meta_anomaly"} and confidence in {"high", "medium"}:
            noisy = True
    return confirmed, noisy


def summarize(records: List[Dict[str, Any]]) -> Dict[str, Any]:
    confirmed = 0
    noisy = 0
    conformal_checked = 0
    conformal_pass = 0
    exchanges = 0
    first_detection_ms: Optional[float] = None
    first_detection_requests: Optional[int] = None
    cumulative_ms = 0.0
    for record in records:
        is_confirmed, is_noisy = finding_signals(record)
        if is_confirmed:
            confirmed += 1
        if is_noisy:
            noisy += 1
        for finding in (record.get("findings") or (record.get("result") or {}).get("findings") or []):
            if str((finding or {}).get("kind") or "") == "ml_meta_anomaly":
                conformal_checked += 1
                if "conformal=true" in str((finding or {}).get("detail") or "").lower():
                    conformal_pass += 1
        result = record.get("result") or {}
        count = len(result.get("exchanges") or [])
        exchanges += count
        cumulative_ms += float(record.get("duration_ms") or 0.0)
        if is_confirmed and first_detection_ms is None:
            first_detection_ms = cumulative_ms
            first_detection_requests = exchanges
    runs = len(records)
    return {
        "runs": runs,
        "confirmed": confirmed,
        "noisy_candidate": noisy,
        "conformal_checked": conformal_checked,
        "conformal_pass": conformal_pass,
        "recall": round(confirmed / runs, 4) if runs else 0.0,
        "false_positive_rate": round(noisy / runs, 4) if runs else 0.0,
        "exchanges": exchanges,
        "first_detection_ms": round(first_detection_ms, 3) if first_detection_ms is not None else None,
        "first_detection_requests": first_detection_requests,
    }


def prepare_weights(work: Path) -> Path:
    """Train a temp model with a conformal manifest; never touch state/."""
    base = work / "base_weights.json"
    report = work / "base_report.json"
    trainer = ROOT / "research" / "train_corpus.py"
    result = run([PYTHON, str(trainer), "--runs", "", "--weights", str(base),
                  "--report", str(report), "--scenarios", "400",
                  "--no-default-local"], timeout=300)
    if result.returncode == 0 and base.exists():
        return base
    fallback = work / "fallback_weights.json"
    shutil.copyfile(ROOT / "state" / "learned_weights.json", fallback)
    return fallback


def run_phase(name: str, bin_dir: Dict[str, Path], work: Path, base_weights: Path,
              clean_port: int, vuln_port: int, noise: bool, use_proxy: bool,
              attempts: int) -> Dict[str, Any]:
    phase_dir = work / name
    phase_dir.mkdir(parents=True, exist_ok=True)
    loop_script = ROOT / "research" / "online_loop.py"
    results: Dict[str, Any] = {"mode": name, "noise": noise, "attempts": attempts}
    proxy: Optional[subprocess.Popen] = None
    for label, port in (("clean", clean_port), ("vulnerable", vuln_port)):
        target_dir = phase_dir / label
        target_dir.mkdir(parents=True, exist_ok=True)
        transport = target_dir / "transport.json"
        audit = target_dir / "audit.jsonl"
        poc_dir = target_dir / "poc"
        weights = target_dir / "learned_weights.json"
        offset = target_dir / "online_offset.json"
        status = target_dir / "online_status.json"
        control = target_dir / "online_control.json"
        shutil.copyfile(base_weights, weights)
        if use_proxy:
            fault_port = free_port()
            proxy = start_fault_proxy(bin_dir["faultproxy"], fault_port, port,
                                      target_dir / "fault.log")
            target_port = fault_port
        else:
            target_port = port
        job = clean_job(target_port, attempts) if label == "clean" else vulnerable_job(target_port, attempts)
        ports = {clean_port, vuln_port, target_port}
        transport_config(transport, ports, audit)
        config = target_dir / "daemon.json"
        daemon_config(config, transport, audit, [job], poc_dir, {
            "work_dir": str(ROOT),
            "weights_path": str(weights),
            "jobs_path": str(target_dir / "jobs_online.json"),
            "offset_path": str(offset),
            "status_path": str(status),
            "control_path": str(control),
            "script_path": str(loop_script),
        })
        audit.unlink(missing_ok=True)
        loop_result: Dict[str, Any] = {}
        started = time.time()
        daemon = subprocess.Popen(
            [str(bin_dir["omnislash"]), "daemon", "-config", str(config), "-once"],
            cwd=str(work), stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
        )
        while daemon.poll() is None:
            if audit.exists():
                loop_result = run_online_loop(loop_script, audit, weights, offset, status, control, work)
            time.sleep(0.5)
        daemon_err = daemon.stderr.read() if daemon.stderr else ""
        elapsed = time.time() - started
        if audit.exists():
            loop_result = run_online_loop(loop_script, audit, weights, offset, status, control, work)
        records = read_audit(audit)
        results[label] = {
            "elapsed_seconds": round(elapsed, 3),
            "daemon_rc": daemon.returncode,
            "daemon_stderr_tail": daemon_err[-1000:],
            "metrics": summarize(records),
            "online_loop": loop_result,
        }
        if proxy is not None:
            proxy.terminate()
            proxy.wait(timeout=5)
            proxy = None
    return results

def main(argv: Optional[List[str]] = None) -> int:
    work = Path(tempfile.mkdtemp(prefix="omnislash-netem-", dir="/tmp"))
    bin_dir = build_binaries(work / "bin")
    clean_port = free_port()
    vuln_port = free_port()
    target_logs = work / "targets"
    target_logs.mkdir(parents=True, exist_ok=True)
    clean_proc = start_clean_target(clean_port, work)
    vuln_proc = start_vulnerable(bin_dir["lab_h1"], vuln_port, free_port(),
                                 target_logs / "vulnerable.log")
    netem = False
    try:
        if os.environ.get("OMNI_NETEM", "auto") != "off":
            netem = enable_netem()
        log(f"noise mode: {'tc netem' if netem else 'lab fault proxy'}")
        attempts = int(os.environ.get("OMNI_BENCH_ATTEMPTS", "8"))
        base_weights = prepare_weights(work)
        baseline = run_phase("baseline", bin_dir, work, base_weights, clean_port, vuln_port, False, False, attempts)
        noisy = run_phase("heavy-noise", bin_dir, work, base_weights, clean_port, vuln_port, True, not netem, attempts)
        payload = {
            "schema": "omnislash.netem-stress/v1",
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "platform": platform.platform(),
            "go": run([GO, "version"]).stdout.strip(),
            "noise_mode": "tc-netem" if netem else "fault-proxy",
            "conformal_manifest": (read_weights(base_weights).get("model_manifest") or {}).get("conformal"),
            "attempts_per_phase": attempts,
            "baseline": baseline,
            "heavy_noise": noisy,
            "notes": [
                "FPR is noisy_candidate/runs on the clean target.",
                "Recall is high-confidence confirmed/runs on the CL.TE target.",
                "online_loop offset and LinUCB arms are read from the sidecar files.",
            ],
        }
        write_json(OUT_PATH, payload)
        log(f"wrote {OUT_PATH}")
        for phase_key, phase_label in (("baseline", "baseline"), ("heavy_noise", "heavy-noise")):
            for target in ("clean", "vulnerable"):
                metrics = payload[phase_key][target]["metrics"]
                log(f"{phase_label:12} {target:10} runs={metrics['runs']} recall={metrics['recall']} "
                    f"fpr={metrics['false_positive_rate']} first_ms={metrics['first_detection_ms']}")
        return 0
    finally:
        if netem:
            disable_netem()
        clean_proc.terminate()
        vuln_proc.terminate()
        for proc in (clean_proc, vuln_proc):
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


if __name__ == "__main__":
    raise SystemExit(main())
