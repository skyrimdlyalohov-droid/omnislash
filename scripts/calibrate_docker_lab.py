#!/usr/bin/env python3
"""Reproducible Docker calibration polygon for OmniSlash's math/ML core.

Stdlib only. It starts the real-server lab in lab/docker-calibration, runs
`omnislash daemon` against all four stands in a clean pass and through
`cmd/bench-faultproxy` jitter/loss, collects the audit telemetry, retrains a
temporary model with `research/train_corpus.py`, and writes
`docs/docker_calibration_latest.json`.

The script never touches `state/learned_weights.json` and always stops the
compose project in a `finally` block unless `--keep-up` is explicit.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import platform
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

ROOT = Path(__file__).resolve().parent.parent
COMPOSE = ROOT / "lab" / "docker-calibration" / "docker-compose.yml"
OUT_PATH = ROOT / "docs" / "docker_calibration_latest.json"
GO = shutil.which("go") or "go"
PYTHON = sys.executable
DOCKER = shutil.which("docker") or "docker"

STAND_PORTS = {
    "haproxy-gunicorn": 18081,
    "nginx-cache-node": 18082,
    "envoy-h2-h1": 18083,
    "clean-caddy": 18084,
}

# A high-confidence structural confirmation is a true positive. Low/medium
# timing hints are recorded but never counted as vulnerability recall.
HIGH_KINDS = {
    "smuggle_confirmed",
    "cache_poisoned",
    "race_success",
    "h2_cl_confirmed",
    "h2_flow_confirmed",
    "desync_confirmed",
    "bell_queue_coupling",
    "internal_acl_bypass",
}
MEDIUM_KINDS = {
    "h2_flow_timing_shift",
    "h2_window_stall",
    "combined_weak_shift",
    "Timing_Desync",
    "differential_ttfb_robust",
}
ML_KIND = "ml_meta_anomaly"

PRIMARY_JOBS = {
    "haproxy-gunicorn": ("h1-clte",),
    "nginx-cache-node": ("cache-poison",),
    "envoy-h2-h1": ("h2-race",),
    "clean-caddy": ("clean-diff", "clean-cache", "clean-diff-mid"),
}


def log(message: str) -> None:
    print("[docker-cal] %s" % message, flush=True)


def wait_port(port: int, timeout: float = 90.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.25)
    return False


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def run(command: Sequence[str], *, cwd: Path = ROOT, timeout: float = 300.0,
        check: bool = False) -> subprocess.CompletedProcess:
    return subprocess.run(
        list(command), cwd=str(cwd), text=True, capture_output=True,
        timeout=timeout, check=check,
    )


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def compose(command: Sequence[str], timeout: float = 1800.0) -> subprocess.CompletedProcess:
    return run([DOCKER, "compose", "-f", str(COMPOSE), *command], timeout=timeout)


def compose_up() -> None:
    if not COMPOSE.exists():
        raise RuntimeError("compose file missing: %s" % COMPOSE)
    log("starting compose project (build if needed)")
    result = compose(["up", "-d", "--build"])
    if result.returncode != 0:
        raise RuntimeError("docker compose up failed:\n%s\n%s" % (result.stdout[-4000:], result.stderr[-4000:]))


def compose_down() -> None:
    try:
        result = compose(["down", "-v", "--remove-orphans"], timeout=300)
        if result.returncode != 0:
            log("compose down returned %d (ignored): %s" % (result.returncode, result.stderr.strip()[-500:]))
    except (OSError, subprocess.SubprocessError) as exc:
        log("compose down failed (ignored): %s" % exc)


def build_binaries(work: Path) -> Dict[str, Path]:
    bin_dir = work / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    targets = {
        "omnislash": "./cmd/omnislash",
        "faultproxy": "./cmd/bench-faultproxy",
    }
    out: Dict[str, Path] = {}
    for name, package in targets.items():
        path = bin_dir / name
        log("building %s" % package)
        result = run([GO, "build", "-o", str(path), package], timeout=300)
        if result.returncode != 0:
            raise RuntimeError("go build %s failed:\n%s" % (package, result.stderr[-4000:]))
        out[name] = path
    return out


def transport_config(path: Path, ports: Iterable[int], audit: Path) -> None:
    write_json(path, {
        "default_scheme": "http",
        "trust_tier": "trusted",
        "allow_direct": True,
        "strategy": "round_robin",
        "dial_timeout": "8s",
        "handshake_timeout": "8s",
        "proxy_connect_timeout": "3s",
        "utls_handshake_timeout": "8s",
        "ttfb_timeout": "10s",
        "http": {"timeout": "12s", "max_retries": 0, "tls_skip_verify": True},
        "probe": {"read_timeout": "12s", "max_response_bytes": 2097152},
        "scope": {
            "enabled": True,
            "allow_hosts": ["127.0.0.1"],
            "allow_ports": sorted({int(p) for p in ports}),
            "allow_private": True,
            "resolve_locally": True,
        },
        "rate_limit": {"global_rps": 30, "global_burst": 1, "per_host_min_interval": "20ms"},
        "safety": {"enabled": False},
        "audit": {"enabled": True, "path": str(audit)},
        "online_learning": False,
        "log_level": "warn",
    })


def daemon_config(path: Path, transport: Path, audit: Path, jobs: List[Dict[str, Any]],
                  poc_dir: Path) -> None:
    write_json(path, {
        "omnislash_config": str(transport),
        "proxies": "",
        "log_file": str(audit),
        "poc_dir": str(poc_dir),
        "poll_interval": "1s",
        "concurrency": 1,
        "exit_on_success": False,
        "learning_enabled": False,
        "online_learning": False,
        "jobs": jobs,
        "generated_scope": {"allow_hosts": ["127.0.0.1"], "allow_private": True},
    })


def jobs_for(stand_ports: Dict[str, int], cache_path: str, race_path: str,
             mid_clean_port: Optional[int] = None) -> List[Dict[str, Any]]:
    h1 = stand_ports["haproxy-gunicorn"]
    cache = stand_ports["nginx-cache-node"]
    h2 = stand_ports["envoy-h2-h1"]
    clean = stand_ports["clean-caddy"]
    return [
        {
            "name": "h1-clte",
            "enabled": True,
            "target": {"addr": "127.0.0.1:%d" % h1, "host": "127.0.0.1", "path": "/"},
            "tls": "none",
            "probe": "smuggle-chain",
            "variant": "cl.te",
            "victim_method": "POST",
            "victim_path": "/",
            "success_contains": "OMNI-DOCKER-CLTE",
            "attempts": 4,
            "timeout": "10s",
            "idle": "600ms",
        },
        {
            "name": "cache-poison",
            "enabled": True,
            "target": {"addr": "127.0.0.1:%d" % cache, "host": "127.0.0.1", "path": cache_path},
            "tls": "none",
            "probe": "cache-poison",
            "path": cache_path,
            "poison_headers": ["X-Forwarded-Host"],
            "success_finding": "cache_poisoned",
            "attempts": 3,
            "timeout": "10s",
            "idle": "600ms",
        },
        {
            "name": "h2-race",
            "enabled": True,
            "target": {"addr": "127.0.0.1:%d" % h2, "host": "127.0.0.1", "path": race_path},
            "tls": "h2",
            "probe": "h2race",
            "count": 8,
            "method": "POST",
            "path": race_path,
            "single_use": True,
            "attempts": 2,
            "timeout": "15s",
            "idle": "4s",
        },
        {
            "name": "h2-cl",
            "enabled": True,
            "target": {"addr": "127.0.0.1:%d" % h2, "host": "127.0.0.1", "path": "/"},
            "tls": "h2",
            "probe": "h2-cl",
            "success_contains": "OMNI-DOCKER-H2CL",
            "declared_length": 0,
            "attempts": 1,
            "timeout": "10s",
            "idle": "1s",
        },
        {
            "name": "h2-flow",
            "enabled": True,
            "target": {"addr": "127.0.0.1:%d" % h2, "host": "127.0.0.1", "path": "/slow"},
            "tls": "h2",
            "probe": "h2-flow-desync",
            "variant": "window-stall",
            "path": "/slow",
            "attempts": 2,
            "timeout": "10s",
            "idle": "2s",
        },
        {
            "name": "clean-diff",
            "enabled": True,
            "target": {"addr": "127.0.0.1:%d" % clean, "host": "127.0.0.1", "path": "/"},
            "tls": "none",
            "probe": "differential-fuzz",
            "mutations": ["case_mixing", "ows_before_colon"],
            "pairs": 6,
            "attempts": 2,
            "timeout": "10s",
            "idle": "400ms",
            "jitter_max_iqr": "120ms",
            "robust_alpha": 0.01,
            "anomaly_shift_ms": 50,
        },
        *([{
            "name": "clean-diff-mid",
            "enabled": True,
            "target": {"addr": "127.0.0.1:%d" % mid_clean_port,
                       "host": "127.0.0.1", "path": "/"},
            "tls": "none",
            "probe": "differential-fuzz",
            "mutations": ["case_mixing", "ows_before_colon"],
            "pairs": 6,
            "attempts": 1,
            "timeout": "10s",
            "idle": "300ms",
            "jitter_max_iqr": "60ms",
            "robust_alpha": 0.01,
            "anomaly_shift_ms": 50,
        }] if mid_clean_port else []),
        {
            "name": "clean-cache",
            "enabled": True,
            "target": {"addr": "127.0.0.1:%d" % clean, "host": "127.0.0.1", "path": cache_path},
            "tls": "none",
            "probe": "cache-poison",
            "path": cache_path,
            "poison_headers": ["X-Forwarded-Host"],
            "success_finding": "cache_poisoned",
            "attempts": 2,
            "timeout": "8s",
            "idle": "500ms",
        },
    ]


def start_fault_proxy(binary: Path, target_port: int, log_path: Path,
                      loss: float = 0.01, min_jitter: str = "80ms",
                      max_jitter: str = "120ms") -> Tuple[subprocess.Popen, int]:
    listen = free_port()
    handle = log_path.open("w", encoding="utf-8")
    proc = subprocess.Popen(
        [str(binary),
         "-listen", "127.0.0.1:%d" % listen,
         "-target", "127.0.0.1:%d" % target_port,
         "-min-jitter", min_jitter, "-max-jitter", max_jitter,
         "-loss", "%.4f" % loss, "-rst", "0"],
        cwd=str(ROOT), stdout=handle, stderr=handle,
    )
    if not wait_port(listen, timeout=10):
        proc.terminate()
        raise RuntimeError("fault proxy for port %d did not start" % target_port)
    return proc, listen


def stop_process(proc: Optional[subprocess.Popen]) -> None:
    if proc is None:
        return
    try:
        proc.terminate()
        proc.wait(timeout=5)
    except (subprocess.TimeoutExpired, OSError):
        try:
            proc.kill()
        except OSError:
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
        if isinstance(value, dict) and value.get("job"):
            records.append(value)
    return records


def finding_kinds(record: Dict[str, Any]) -> List[Tuple[str, str]]:
    findings = record.get("findings") or (record.get("result") or {}).get("findings") or []
    out: List[Tuple[str, str]] = []
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        out.append((str(finding.get("kind") or ""), str(finding.get("confidence") or "")))
    return out


def is_high(record: Dict[str, Any]) -> bool:
    return any(kind in HIGH_KINDS and confidence == "high"
               for kind, confidence in finding_kinds(record))


def is_medium(record: Dict[str, Any]) -> bool:
    return any(kind in MEDIUM_KINDS and confidence in {"high", "medium"}
               for kind, confidence in finding_kinds(record))


def is_ml_anomaly(record: Dict[str, Any]) -> bool:
    return any(kind == ML_KIND and confidence in {"high", "medium"}
               for kind, confidence in finding_kinds(record))


def completed(record: Dict[str, Any]) -> bool:
    return str(record.get("outcome") or "") == "Target Response"


def records_for(records: Iterable[Dict[str, Any]], job_names: Iterable[str],
                only_completed: bool = True) -> List[Dict[str, Any]]:
    wanted = set(job_names)
    return [
        record for record in records
        if str(record.get("job") or "") in wanted
        and (not only_completed or completed(record))
    ]


def stand_metrics(records: List[Dict[str, Any]], job_names: Iterable[str]) -> Dict[str, Any]:
    selected = records_for(records, job_names)
    attempted = records_for(records, job_names, only_completed=False)
    outcome_counts: Dict[str, int] = {}
    for record in attempted:
        outcome = str(record.get("outcome") or "unknown")
        outcome_counts[outcome] = outcome_counts.get(outcome, 0) + 1
    confirmed = [record for record in selected if is_high(record)]
    medium = [record for record in selected if is_medium(record)]
    ml = [record for record in selected if is_ml_anomaly(record)]
    durations = [float(record.get("duration_ms") or 0.0) for record in confirmed]
    counts: Dict[str, int] = {}
    for record in selected:
        for kind, confidence in finding_kinds(record):
            if confidence == "high" and kind in HIGH_KINDS:
                counts[kind] = counts.get(kind, 0) + 1
    return {
        "attempts": len(attempted),
        "outcome_counts": outcome_counts,
        "runs": len(selected),
        "confirmed": len(confirmed),
        "recall": round(len(confirmed) / len(selected), 4) if selected else 0.0,
        "medium_signals": len(medium),
        "ml_anomalies": len(ml),
        "finding_counts": counts,
        "first_detection_ms": round(min(durations), 3) if durations else None,
        "median_detection_ms": round(statistics.median(durations), 3) if durations else None,
        "telemetry_records": sum(1 for record in selected if isinstance(record.get("math_telemetry"), dict)),
    }


def clean_metrics(records: List[Dict[str, Any]]) -> Dict[str, Any]:
    selected = records_for(records, PRIMARY_JOBS["clean-caddy"])
    false_positives = [record for record in selected if is_high(record)]
    ml = [record for record in selected if is_ml_anomaly(record)]
    medium = [record for record in selected if is_medium(record)]
    return {
        "runs": len(selected),
        "false_positives": len(false_positives),
        "fpr": round(len(false_positives) / len(selected), 4) if selected else 0.0,
        "ml_anomalies": len(ml),
        "ml_fpr": round(len(ml) / len(selected), 4) if selected else 0.0,
        "medium_signals": len(medium),
    }


def load_meta_module():
    module_path = ROOT / "research" / "meta_ml.py"
    spec = importlib.util.spec_from_file_location("omnislash_calibration_meta_ml", module_path)
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load %s" % module_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_training_module():
    research = str(ROOT / "research")
    if research not in sys.path:
        sys.path.insert(0, research)
    import train_corpus
    return train_corpus


def load_split_conformal():
    return load_meta_module().SplitConformal


def telemetry_conformal(records: List[Dict[str, Any]],
                        weights: Optional[Dict[str, Any]] = None,
                        only_clean: bool = False) -> Dict[str, Any]:
    meta = load_meta_module()
    SplitConformal = meta.SplitConformal
    gbdt = None
    iso = None
    extract = None
    if isinstance(weights, dict) and weights.get("gbdt_forest") and weights.get("iso_forest"):
        gbdt = meta.ShallowGBDT.from_dict(weights["gbdt_forest"])
        iso = meta.IsolationForest.from_dict(weights["iso_forest"])
        extract = load_training_module().extract_telemetry_features
    scores: List[float] = []
    noise: List[float] = []
    strata_counts = {"low": 0, "mid": 0, "high": 0}
    clean_jobs = set(PRIMARY_JOBS["clean-caddy"])
    for record in records:
        if only_clean and str(record.get("job") or "") not in clean_jobs:
            continue
        telemetry = record.get("math_telemetry")
        if not isinstance(telemetry, dict):
            continue
        try:
            if gbdt is not None and iso is not None and extract is not None:
                vector = extract(telemetry)
                gbdt_prob = float(gbdt.predict_proba(vector))
                iso_score = float(iso.anomaly_score(vector))
            else:
                gbdt_prob = float(telemetry.get("gbdt_prob") or 0.0)
                iso_score = float(telemetry.get("iso_anomaly_score") or 0.0)
            scale = float(telemetry.get("w2_scale_ms") or 0.0)
            cusum = float(telemetry.get("cusum_score") or 0.0)
        except (TypeError, ValueError):
            continue
        scores.append(SplitConformal.nonconformity(gbdt_prob, iso_score))
        value = SplitConformal.noise_score(scale, cusum)
        noise.append(value)
        strata_counts[SplitConformal.noise_bucket(value)] += 1
    conformal = SplitConformal().calibrate(scores, noise) if scores else {}
    return {
        "calibration": len(scores),
        "strata_counts": strata_counts,
        "scored_by": "retrained_manifest" if gbdt is not None else "daemon_scores",
        "conformal": conformal,
    }


def summarize_conformal(conformal: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if not isinstance(conformal, dict):
        return {}
    out: Dict[str, Any] = {
        "noise_buckets": conformal.get("noise_buckets"),
        "overall": {},
        "strata": {},
    }
    for alpha in ("0.01", "0.05"):
        entry = (conformal.get("alphas") or {}).get(alpha) or {}
        out["overall"][alpha] = {
            "threshold": entry.get("threshold"),
            "calibration": entry.get("calibration"),
        }
        out["strata"][alpha] = {}
        for bucket in ("low", "mid", "high"):
            bucket_entry = (((conformal.get("strata") or {}).get(bucket) or {}).get(alpha) or {})
            out["strata"][alpha][bucket] = {
                "threshold": bucket_entry.get("threshold"),
                "calibration": bucket_entry.get("calibration"),
            }
    return out


def threshold_deltas(before: Dict[str, Any], after: Dict[str, Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for alpha in ("0.01", "0.05"):
        out[alpha] = {}
        for bucket in ("low", "mid", "high"):
            left = ((((before.get("strata") or {}).get(alpha) or {}).get(bucket) or {}).get("threshold"))
            right = ((((after.get("strata") or {}).get(alpha) or {}).get(bucket) or {}).get("threshold"))
            if isinstance(left, (int, float)) and isinstance(right, (int, float)):
                out[alpha][bucket] = round(float(right) - float(left), 9)
            else:
                out[alpha][bucket] = None
    return out


def run_phase(phase: str, rounds: int, work: Path, binaries: Dict[str, Path],
              run_id: str, attempts_delay: float = 0.0) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    phase_dir = work / "corpus" / phase
    phase_dir.mkdir(parents=True, exist_ok=True)
    proxies: List[subprocess.Popen] = []
    proxy_ports: Dict[str, int] = {}
    all_records: List[Dict[str, Any]] = []
    errors: List[str] = []
    started = time.time()
    try:
        if phase == "heavy-noise":
            for stand, port in STAND_PORTS.items():
                # The clean target keeps loss at zero so the jitter gate and
                # W2/CUSUM calibration see deterministic heavy jitter; the
                # vulnerable stands additionally exercise 1% read loss.
                loss = 0.01 if stand in {"haproxy-gunicorn", "nginx-cache-node"} else 0.0
                proc, listen = start_fault_proxy(
                    binaries["faultproxy"], port,
                    phase_dir / ("fault-%s.log" % stand), loss=loss)
                proxies.append(proc)
                proxy_ports[stand] = listen
                log("fault proxy for %s on 127.0.0.1:%d" % (stand, listen))
            # A second, milder proxy guarantees at least one calibration
            # sample in the Mondrian mid bucket (W2 scale 0.5..2.0 ms).
            proc, listen = start_fault_proxy(
                binaries["faultproxy"], STAND_PORTS["clean-caddy"],
                phase_dir / "fault-clean-mid.log", loss=0.0,
                min_jitter="6ms", max_jitter="12ms")
            proxies.append(proc)
            proxy_ports["clean-mid"] = listen
            log("moderate jitter proxy on 127.0.0.1:%d" % listen)
        routing = {
            stand: proxy_ports.get(stand, port) for stand, port in STAND_PORTS.items()
        }
        mid_clean_port = proxy_ports.get("clean-mid")
        for index in range(rounds):
            cache_path = "/cal-%s-%s-%d" % (run_id, phase, index)
            race_path = "/race-%s-%s-%d" % (run_id, phase, index)
            jobs = jobs_for(routing, cache_path, race_path, mid_clean_port)
            audit = phase_dir / ("round-%d.jsonl" % index)
            transport = phase_dir / ("round-%d.transport.json" % index)
            config = phase_dir / ("round-%d.daemon.json" % index)
            poc_dir = phase_dir / ("poc-%d" % index)
            ports = set(STAND_PORTS.values()) | set(proxy_ports.values()) | set(routing.values())
            transport_config(transport, ports, audit)
            daemon_config(config, transport, audit, jobs, poc_dir)
            audit.unlink(missing_ok=True)
            log("running %s round %d" % (phase, index + 1))
            result = run([str(binaries["omnislash"]), "daemon", "-config", str(config), "-once"],
                         cwd=str(work), timeout=240)
            records = read_audit(audit)
            if not records:
                errors.append("%s round %d produced no audit: %s" % (
                    phase, index + 1, (result.stderr or "")[-1000:]))
            all_records.extend(records)
            if attempts_delay:
                time.sleep(attempts_delay)
        return all_records, {
            "rounds": rounds,
            "elapsed_seconds": round(time.time() - started, 3),
            "fault_proxies": {k: v for k, v in proxy_ports.items()},
            "errors": errors,
        }
    finally:
        for proc in proxies:
            stop_process(proc)


def train_corpus(corpus_dir: Path, work: Path) -> Dict[str, Any]:
    weights = work / "retrained_weights.json"
    report = work / "retrained_report.json"
    base = [PYTHON, str(ROOT / "research" / "train_corpus.py"),
            "--runs", str(corpus_dir),
            "--weights", str(weights),
            "--report", str(report),
            "--scenarios", "400",
            "--no-default-local"]
    attempts = []
    for extra in ([], ["--no-gate"]):
        command = base + extra
        log("training temporary model (gate=%s)" % ("off" if extra else "on"))
        result = run(command, cwd=str(ROOT), timeout=900)
        attempts.append({
            "gate": not extra,
            "returncode": result.returncode,
            "stdout_tail": (result.stdout or "")[-2000:],
            "stderr_tail": (result.stderr or "")[-2000:],
        })
        if result.returncode == 0 and weights.exists():
            break
    data: Dict[str, Any] = {}
    if weights.exists():
        try:
            data = json.loads(weights.read_text(encoding="utf-8"))
        except ValueError:
            data = {}
    return {
        "attempts": attempts,
        "weights_path": str(weights),
        "report_path": str(report) if report.exists() else None,
        "weights_sha256": sha256_file(weights) if weights.exists() else None,
        "manifest_conformal": (data.get("model_manifest") or {}).get("conformal"),
        "examples": data.get("examples"),
        "holdout": (data.get("holdout") or {}).get("metrics"),
    }


def sha256_file(path: Path) -> Optional[str]:
    import hashlib
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def print_summary(report: Dict[str, Any]) -> None:
    print("\n=== Docker calibration summary ===")
    for phase in ("baseline", "heavy-noise"):
        data = report["phases"].get(phase) or {}
        clean = data.get("clean") or {}
        print("%s:" % phase)
        for stand in ("haproxy-gunicorn", "nginx-cache-node", "envoy-h2-h1"):
            metrics = (data.get("stands") or {}).get(stand) or {}
            print("  %-18s recall=%.3f runs=%d first_ms=%s" % (
                stand, metrics.get("recall", 0.0), metrics.get("runs", 0),
                metrics.get("first_detection_ms")))
        print("  %-18s fpr=%.3f runs=%d ml_fpr=%.3f" % (
            "clean-caddy", clean.get("fpr", 0.0), clean.get("runs", 0),
            clean.get("ml_fpr", 0.0)))
    conformal = report.get("conformal") or {}
    print("\nconformal thresholds (alpha=0.01):")
    for source in ("baseline_manifest", "retrained_manifest", "live_telemetry"):
        summary = (conformal.get(source) or {}).get("summary") or {}
        strata = (summary.get("strata") or {}).get("0.01") or {}
        overall = ((summary.get("overall") or {}).get("0.01") or {}).get("threshold")
        def _threshold(bucket):
            value = (strata.get(bucket) or {}).get("threshold")
            return overall if value is None else value
        print("  %-18s low=%s mid=%s high=%s" % (
            source, _threshold("low"), _threshold("mid"), _threshold("high")))
    print("\nwrote %s" % OUT_PATH)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Docker calibration polygon for OmniSlash")
    parser.add_argument("--rounds", type=int, default=2, help="daemon passes per phase")
    parser.add_argument("--keep-up", action="store_true", help="leave the compose project running")
    parser.add_argument("--skip-up", action="store_true", help="use an already running compose project")
    parser.add_argument("--out", default=str(OUT_PATH), help="report path")
    args = parser.parse_args(argv)

    if not os.path.exists(DOCKER):
        log("docker is not available")
        return 2
    work = Path(tempfile.mkdtemp(prefix="omnislash-docker-cal-", dir="/tmp"))
    run_id = time.strftime("%Y%m%d%H%M%S", time.gmtime())
    started = time.time()
    try:
        if not args.skip_up:
            compose_up()
        log("waiting for localhost stands")
        for stand, port in STAND_PORTS.items():
            if not wait_port(port):
                raise RuntimeError("stand %s did not open port %d" % (stand, port))
        binaries = build_binaries(work)
        phases: Dict[str, Any] = {}
        all_records: List[Dict[str, Any]] = []
        for phase in ("baseline", "heavy-noise"):
            records, meta = run_phase(phase, max(1, args.rounds), work, binaries, run_id)
            all_records.extend(records)
            phases[phase] = {
                "meta": meta,
                "stands": {
                    stand: stand_metrics(records, jobs)
                    for stand, jobs in PRIMARY_JOBS.items()
                    if stand != "clean-caddy"
                },
                "clean": clean_metrics(records),
                "h2_downgrade": stand_metrics(records, ("h2-cl",)),
                "h2_flow": stand_metrics(records, ("h2-flow",)),
            }
        corpus_dir = work / "corpus"
        corpus_meta = {
            "jsonl_files": sorted(str(path.relative_to(corpus_dir)) for path in corpus_dir.rglob("*.jsonl")),
            "records": len(all_records),
            "telemetry_records": sum(
                1 for record in all_records if isinstance(record.get("math_telemetry"), dict)),
        }
        training = train_corpus(corpus_dir, work)
        retrained_weights = {}
        try:
            retrained_weights = json.loads(Path(training["weights_path"]).read_text(encoding="utf-8"))
        except (OSError, ValueError, KeyError):
            retrained_weights = {}
        live = telemetry_conformal(all_records, retrained_weights, only_clean=True)
        baseline_weights = ROOT / "state" / "learned_weights.json"
        baseline_conformal = {}
        try:
            baseline_data = json.loads(baseline_weights.read_text(encoding="utf-8"))
            baseline_conformal = (baseline_data.get("model_manifest") or {}).get("conformal") or {}
        except (OSError, ValueError):
            baseline_conformal = {}
        # The committed neutral weights may predate the conformal manifest.
        # Fall back to the last published benchmark manifest for a real
        # low/mid/high comparison instead of comparing against nulls.
        previous_conformal = {}
        previous_path = ROOT / "docs" / "benchmarks_latest.json"
        try:
            previous_data = json.loads(previous_path.read_text(encoding="utf-8"))
            previous_conformal = previous_data.get("conformal_manifest") or {}
        except (OSError, ValueError):
            previous_conformal = {}
        if not baseline_conformal and previous_conformal:
            baseline_conformal = previous_conformal
            baseline_source = str(previous_path.relative_to(ROOT))
        else:
            baseline_source = str(baseline_weights.relative_to(ROOT))
        retrained_conformal = training.get("manifest_conformal") or {}
        baseline_summary = summarize_conformal(baseline_conformal)
        retrained_summary = summarize_conformal(retrained_conformal)
        live_summary = summarize_conformal(live.get("conformal"))
        report: Dict[str, Any] = {
            "schema": "omnislash.docker-calibration/v1",
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "platform": platform.platform(),
            "docker": {
                "compose_file": str(COMPOSE.relative_to(ROOT)),
                "services": sorted(STAND_PORTS),
                "noise_mode": "cmd/bench-faultproxy 80-120ms jitter; 1% read loss on haproxy/nginx, 0% on clean/envoy",
                "kept_up": bool(args.keep_up),
            },
            "phases": phases,
            "summary": {
                phase: {
                    stand: {
                        "recall": (data.get("stands", {}).get(stand) or {}).get("recall", 0.0),
                        "runs": (data.get("stands", {}).get(stand) or {}).get("runs", 0),
                        "first_detection_ms": (data.get("stands", {}).get(stand) or {}).get("first_detection_ms"),
                    }
                    for stand in ("haproxy-gunicorn", "nginx-cache-node", "envoy-h2-h1")
                } | {
                    "clean-caddy": {
                        "fpr": (data.get("clean") or {}).get("fpr", 0.0),
                        "runs": (data.get("clean") or {}).get("runs", 0),
                        "ml_fpr": (data.get("clean") or {}).get("ml_fpr", 0.0),
                    }
                }
                for phase, data in phases.items()
            },
            "corpus": corpus_meta,
            "conformal": {
                "baseline_manifest": {
                    "source": baseline_source,
                    "summary": baseline_summary,
                },
                "retrained_manifest": {
                    "source": training.get("weights_path"),
                    "summary": retrained_summary,
                },
                "live_telemetry": {
                    "source": "daemon math_telemetry from this run",
                    "scored_by": live.get("scored_by"),
                    "calibration": live.get("calibration"),
                    "strata_counts": live.get("strata_counts"),
                    "summary": live_summary,
                },
                "deltas_retrained_minus_baseline": threshold_deltas(baseline_summary, retrained_summary),
            },
            "training": training,
            "notes": [
                "Recall uses only completed Target Response records and high-confidence structural findings.",
                "FPR counts high-confidence vulnerability findings on clean-caddy; ML FPR is reported separately.",
                "The Envoy stand records H2.CL as blocked by design; its recall comes from the real downstream H2 race.",
                "The HAProxy stand keeps a real HAProxy in the path; the CL.TE parser divergence is produced by the lab relay adapter.",
                "The temporary trainer never writes state/learned_weights.json.",
            ],
            "elapsed_seconds": round(time.time() - started, 3),
        }
        write_json(Path(args.out), report)
        print_summary(report)
        return 0
    except Exception as exc:  # keep the report path stable even on failure
        log("calibration failed: %s" % exc)
        report = {
            "schema": "omnislash.docker-calibration/v1",
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "platform": platform.platform(),
            "error": str(exc),
            "elapsed_seconds": round(time.time() - started, 3),
        }
        write_json(Path(args.out), report)
        return 1
    finally:
        # Guaranteed cleanup even when `compose up` only partially started.
        if not args.skip_up and not args.keep_up:
            compose_down()


if __name__ == "__main__":
    raise SystemExit(main())
