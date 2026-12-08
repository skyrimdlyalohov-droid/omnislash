#!/usr/bin/env python3
"""Reproducible local industry benchmark for Omnislash.

Standards:
1. OWASP Benchmark Methodology: Youden's J = TPR - FPR + F1 on balanced set
   using LogBayesFactor + ConfounderFilter + 6 orthogonal coordinates.
2. Differential Parser & PoC Replay Suite (HTTP Garden / PortSwigger style).
3. Transport Tail Latency & Memory Hygiene (p50/p95/p99/p99.9 + go test -bench).
4. Fail-Closed Scope & SSRF/Rebinding Guard (0-Byte Leakage Standard).

Stdlib only. No network. No external dependencies.
"""
from __future__ import annotations

import json
import math
import os
import random
import re
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Sequence, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from research.train_corpus import (  # noqa: E402
    ConfounderFilter,
    LogBayesFactor,
    ORTHO_FEATURE_NAMES,
    extract_telemetry_features_6,
)
from research.meta_ml import FEATURE_NAMES  # noqa: E402


def _percentile(sorted_vals: Sequence[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    if p <= 0:
        return float(sorted_vals[0])
    if p >= 100:
        return float(sorted_vals[-1])
    k = (len(sorted_vals) - 1) * (p / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return float(sorted_vals[int(k)])
    return float(sorted_vals[f] * (c - k) + sorted_vals[c] * (k - f))


def _hdr_percentiles(values: Sequence[float]) -> Dict[str, float]:
    vals = sorted(float(v) for v in values)
    return {
        "p50": _percentile(vals, 50),
        "p95": _percentile(vals, 95),
        "p99": _percentile(vals, 99),
        "p99.9": _percentile(vals, 99.9),
    }


# ---------------------------------------------------------------------------
# Standard 1: OWASP Benchmark Methodology
# ---------------------------------------------------------------------------

def _make_telemetry(base: Dict[str, float], noise: Dict[str, float] | None = None) -> Dict[str, Any]:
    t: Dict[str, Any] = {name: 0.0 for name in FEATURE_NAMES}
    t.update(base)
    if noise:
        for k, v in noise.items():
            t[k] = float(t.get(k, 0.0)) + v
    return t


def _gen_true_positives(rng: random.Random, n: int) -> List[Dict[str, Any]]:
    """True vulnerabilities: CL.TE, TE.CL, H2.CL, WCD with strong signal."""
    out = []
    kinds = ["CL.TE", "TE.CL", "H2.CL", "WCD"]
    for i in range(n):
        kind = kinds[i % len(kinds)]
        # Strong signal in w2/jsd/tda/mdl, low confounder
        base = {
            "w2_location_ms": rng.uniform(0.8, 2.5),
            "w2_scale_ms": rng.uniform(0.5, 2.0),
            "w2_shape_score": rng.uniform(0.7, 2.5),
            "mdl_delta_bits": rng.uniform(0.6, 2.0),
            "bdm_score": rng.uniform(0.4, 1.5),
            "jsd_tokens": rng.uniform(0.5, 1.8),
            "tda_beta0": rng.uniform(0.3, 1.2),
            "tda_beta1": rng.uniform(0.3, 1.2),
            "tda_max_persistence": rng.uniform(0.6, 2.2),
            "granger_f_stat": rng.uniform(0.4, 1.5),
            "cusum_score": rng.uniform(0.3, 1.2),
            "anytime_cs_stopped_at_step": rng.uniform(0.2, 1.0),
            # confounders kept low
            "hinf_baseline_ms": rng.uniform(0.0, 0.2),
            "mahalanobis_d": rng.uniform(0.0, 0.3),
            "bell_chsh_s": rng.uniform(0.0, 0.2),
            "kripke_countermodels": rng.uniform(0.0, 0.1),
            "acl_oracle_score": rng.uniform(0.0, 0.2),
            "koopman_period_ms": rng.uniform(0.0, 0.2),
        }
        # Kind-specific emphasis
        if kind == "CL.TE":
            base["w2_shape_score"] += rng.uniform(0.3, 0.8)
            base["jsd_tokens"] += rng.uniform(0.2, 0.6)
        elif kind == "TE.CL":
            base["w2_location_ms"] += rng.uniform(0.3, 0.8)
            base["mdl_delta_bits"] += rng.uniform(0.2, 0.6)
        elif kind == "H2.CL":
            base["tda_max_persistence"] += rng.uniform(0.3, 0.8)
            base["granger_f_stat"] += rng.uniform(0.2, 0.5)
        else:  # WCD
            base["jsd_tokens"] += rng.uniform(0.3, 0.7)
            base["bdm_score"] += rng.uniform(0.2, 0.5)
        out.append({"telemetry": _make_telemetry(base), "label": 1, "kind": kind})
    return out


def _gen_traps(rng: random.Random, n: int) -> List[Dict[str, Any]]:
    """OWASP traps: Cauchy/Pareto noise and structural WAF stubs 400/403."""
    out = []
    kinds = ["cauchy_noise", "pareto_noise", "waf_400", "waf_403"]
    for i in range(n):
        kind = kinds[i % len(kinds)]
        base = {name: rng.uniform(0.0, 0.15) for name in FEATURE_NAMES}
        if kind == "cauchy_noise":
            # Heavy-tailed noise mostly in confounder channels
            for k in ["hinf_baseline_ms", "mahalanobis_d", "bell_chsh_s", "koopman_period_ms"]:
                base[k] = abs(rng.gauss(0, 1.0) / max(1e-3, abs(rng.gauss(0, 0.3))))
                base[k] = min(base[k], 8.0)
            # Some spillover into signal channels but weaker
            for k in ["w2_shape_score", "jsd_tokens"]:
                base[k] = abs(rng.gauss(0, 0.4))
        elif kind == "pareto_noise":
            for k in ["hinf_baseline_ms", "mahalanobis_d", "acl_oracle_score", "kripke_countermodels"]:
                base[k] = (rng.paretovariate(1.5) - 1.0) * 0.3
                base[k] = min(base[k], 6.0)
            for k in ["w2_location_ms", "mdl_delta_bits"]:
                base[k] = (rng.paretovariate(2.0) - 1.0) * 0.2
        elif kind == "waf_400":
            # Structural WAF stub: high confounder, low true signal
            base.update({
                "hinf_baseline_ms": rng.uniform(0.5, 1.5),
                "mahalanobis_d": rng.uniform(0.4, 1.2),
                "bell_chsh_s": rng.uniform(0.3, 1.0),
                "kripke_countermodels": rng.uniform(0.2, 0.8),
                "acl_oracle_score": rng.uniform(0.3, 0.9),
                "koopman_period_ms": rng.uniform(0.2, 0.8),
                "w2_shape_score": rng.uniform(0.0, 0.2),
                "jsd_tokens": rng.uniform(0.0, 0.2),
                "tda_max_persistence": rng.uniform(0.0, 0.15),
                "mdl_delta_bits": rng.uniform(0.0, 0.15),
            })
        else:  # waf_403
            base.update({
                "hinf_baseline_ms": rng.uniform(0.6, 1.8),
                "mahalanobis_d": rng.uniform(0.5, 1.4),
                "bell_chsh_s": rng.uniform(0.4, 1.2),
                "kripke_countermodels": rng.uniform(0.3, 1.0),
                "acl_oracle_score": rng.uniform(0.4, 1.1),
                "koopman_period_ms": rng.uniform(0.3, 1.0),
                "w2_shape_score": rng.uniform(0.0, 0.25),
                "jsd_tokens": rng.uniform(0.0, 0.2),
                "tda_max_persistence": rng.uniform(0.0, 0.2),
                "mdl_delta_bits": rng.uniform(0.0, 0.2),
            })
        out.append({"telemetry": _make_telemetry(base), "label": 0, "kind": kind})
    return out


def _gen_adversarial_positives(rng: random.Random, n: int) -> List[Dict[str, Any]]:
    """True bugs that sit near the noise floor or masquerade as benign traffic.

    These are still real positive labels, but the signal is weak, confined to a
    single channel, buried under heavy confounders, or shaped like a WAF stub.
    A benchmark that only rewards strong-signal synthetic cases hides the real
    ceiling of the detector.
    """
    out = []
    kinds = ["weak_signal", "single_channel", "confounded", "boundary", "waf_mimic"]
    for i in range(n):
        kind = kinds[i % len(kinds)]
        base = {name: rng.uniform(0.0, 0.12) for name in FEATURE_NAMES}
        if kind == "weak_signal":
            base.update({
                "w2_shape_score": rng.uniform(0.25, 0.5),
                "mdl_delta_bits": rng.uniform(0.2, 0.45),
                "jsd_tokens": rng.uniform(0.2, 0.45),
                "tda_max_persistence": rng.uniform(0.2, 0.5),
            })
        elif kind == "single_channel":
            channel = rng.choice(["w2_shape_score", "mdl_delta_bits", "jsd_tokens", "tda_max_persistence"])
            base[channel] = rng.uniform(0.7, 1.4)
        elif kind == "confounded":
            base.update({
                "w2_shape_score": rng.uniform(0.3, 0.6),
                "mdl_delta_bits": rng.uniform(0.25, 0.5),
                "jsd_tokens": rng.uniform(0.25, 0.5),
                "tda_max_persistence": rng.uniform(0.3, 0.6),
                "hinf_baseline_ms": rng.uniform(0.8, 2.2),
                "mahalanobis_d": rng.uniform(0.8, 2.0),
                "bell_chsh_s": rng.uniform(0.5, 1.5),
                "koopman_period_ms": rng.uniform(0.4, 1.2),
            })
        elif kind == "boundary":
            for k in ["w2_shape_score", "mdl_delta_bits", "jsd_tokens", "tda_max_persistence"]:
                base[k] = rng.uniform(0.35, 0.55)
        else:  # waf_mimic: a real bug whose response looks like a low-signal stub
            base.update({
                "w2_location_ms": rng.uniform(0.3, 0.7),
                "w2_shape_score": rng.uniform(0.1, 0.35),
                "hinf_baseline_ms": rng.uniform(0.4, 1.2),
                "mahalanobis_d": rng.uniform(0.3, 1.0),
            })
        out.append({"telemetry": _make_telemetry(base), "label": 1, "kind": "adv_" + kind})
    return out


def _gen_adversarial_negatives(rng: random.Random, n: int) -> List[Dict[str, Any]]:
    """Benign flows that excite the same signal channels as a real bug.

    Proxy jitter, legitimate chunked uploads, slow backends and heavy-tailed
    latency all raise the W2/MDL/JSD/TDA coordinates. If the detector scores
    them as attacks, that is exactly the false positive a real deployment sees.
    """
    out = []
    kinds = ["proxy_jitter", "benign_chunked", "slow_backend", "boundary_negative", "pareto_tail"]
    for i in range(n):
        kind = kinds[i % len(kinds)]
        base = {name: rng.uniform(0.0, 0.12) for name in FEATURE_NAMES}
        if kind == "proxy_jitter":
            base.update({
                "w2_location_ms": rng.uniform(0.6, 1.8),
                "w2_scale_ms": rng.uniform(0.5, 1.5),
                "w2_shape_score": rng.uniform(0.4, 0.9),
                "hinf_baseline_ms": rng.uniform(0.5, 1.5),
            })
        elif kind == "benign_chunked":
            base.update({
                "mdl_delta_bits": rng.uniform(0.4, 0.8),
                "jsd_tokens": rng.uniform(0.4, 0.9),
                "bdm_score": rng.uniform(0.3, 0.7),
            })
        elif kind == "slow_backend":
            base.update({
                "tda_max_persistence": rng.uniform(0.4, 0.9),
                "tda_beta1": rng.uniform(0.2, 0.6),
                "granger_f_stat": rng.uniform(0.3, 0.8),
            })
        elif kind == "boundary_negative":
            for k in ["w2_shape_score", "mdl_delta_bits", "jsd_tokens", "tda_max_persistence"]:
                base[k] = rng.uniform(0.3, 0.5)
        else:  # pareto_tail: heavy-tailed latency spilling into signal channels
            base["w2_shape_score"] = min(abs(rng.gauss(0, 0.5)), 1.2)
            base["w2_location_ms"] = min(abs(rng.gauss(0, 0.6)), 1.5)
            base["hinf_baseline_ms"] = min(abs(rng.gauss(0, 0.8)), 2.0)
        out.append({"telemetry": _make_telemetry(base), "label": 0, "kind": "adv_" + kind})
    return out


def _confusion_for(bf: "LogBayesFactor", cf: "ConfounderFilter",
                   items: Sequence[Dict[str, Any]], threshold: float) -> Tuple[Dict[str, int], Dict[str, Dict[str, int]]]:
    tp = fp = tn = fn = 0
    per_kind: Dict[str, Dict[str, int]] = {}
    for item in items:
        x6 = cf.filter(extract_telemetry_features_6(item["telemetry"]))
        pred = 1 if bf.score(x6) >= threshold else 0
        actual = item["label"]
        kind = item["kind"]
        per_kind.setdefault(kind, {"tp": 0, "fp": 0, "tn": 0, "fn": 0})
        if pred == 1 and actual == 1:
            tp += 1
            per_kind[kind]["tp"] += 1
        elif pred == 1 and actual == 0:
            fp += 1
            per_kind[kind]["fp"] += 1
        elif pred == 0 and actual == 0:
            tn += 1
            per_kind[kind]["tn"] += 1
        else:
            fn += 1
            per_kind[kind]["fn"] += 1
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn}, per_kind


def _metrics_for(confusion: Dict[str, int]) -> Dict[str, float]:
    tp, fp = confusion["tp"], confusion["fp"]
    tn, fn = confusion["tn"], confusion["fn"]
    tpr = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tpr
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0.0
    return {
        "TPR": round(tpr, 6),
        "FPR": round(fpr, 6),
        "Precision": round(precision, 6),
        "Recall": round(recall, 6),
        "F1": round(f1, 6),
        "Youden_J": round(tpr - fpr, 6),
    }


def run_standard_1_owasp(seed: int = 7) -> Dict[str, Any]:
    rng = random.Random(seed)
    n_per_class = 200
    n_adversarial = 200

    easy_pos = _gen_true_positives(rng, n_per_class)
    easy_neg = _gen_traps(rng, n_per_class)
    for item in easy_pos + easy_neg:
        item["stratum"] = "easy"
    adv_pos = _gen_adversarial_positives(rng, n_adversarial)
    adv_neg = _gen_adversarial_negatives(rng, n_adversarial)
    for item in adv_pos + adv_neg:
        item["stratum"] = "adversarial"

    positives = easy_pos + adv_pos
    traps = easy_neg + adv_neg
    dataset = positives + traps
    rng.shuffle(dataset)

    # Split: 60% train, 40% test (stratified by label, both strata together).
    pos = [d for d in dataset if d["label"] == 1]
    neg = [d for d in dataset if d["label"] == 0]
    rng.shuffle(pos)
    rng.shuffle(neg)
    pos_split = int(len(pos) * 0.6)
    neg_split = int(len(neg) * 0.6)
    train = pos[:pos_split] + neg[:neg_split]
    test = pos[pos_split:] + neg[neg_split:]
    rng.shuffle(train)
    rng.shuffle(test)

    cf = ConfounderFilter(enabled=True)
    bf = LogBayesFactor(dim=6, seed=seed)

    # Train on both strata so the threshold sees the noisy ceiling, not just
    # the easy synthetic core.
    for item in train:
        x6 = extract_telemetry_features_6(item["telemetry"])
        x6 = cf.filter(x6)
        y = 1 if item["label"] == 1 else -1
        bf.fit_one(x6, y)

    # Calibrate threshold on training set (maximize Youden J).
    train_scores = []
    for item in train:
        x6 = cf.filter(extract_telemetry_features_6(item["telemetry"]))
        train_scores.append((bf.score(x6), item["label"]))
    best_j, threshold = -1.0, 0.5
    for cand in sorted(set(s for s, _ in train_scores)):
        tp_c = sum(1 for s, y in train_scores if s >= cand and y == 1)
        fn_c = sum(1 for s, y in train_scores if s < cand and y == 1)
        fp_c = sum(1 for s, y in train_scores if s >= cand and y == 0)
        tn_c = sum(1 for s, y in train_scores if s < cand and y == 0)
        tpr_c = tp_c / (tp_c + fn_c) if (tp_c + fn_c) else 0.0
        fpr_c = fp_c / (fp_c + tn_c) if (fp_c + tn_c) else 0.0
        j = tpr_c - fpr_c
        if j > best_j:
            best_j, threshold = j, cand

    confusion, per_kind = _confusion_for(bf, cf, test, threshold)
    overall = _metrics_for(confusion)

    strata: Dict[str, Any] = {}
    for name in ("easy", "adversarial"):
        subset = [d for d in test if d.get("stratum") == name]
        sub_conf, sub_kinds = _confusion_for(bf, cf, subset, threshold)
        strata[name] = {
            "test": len(subset),
            "confusion": sub_conf,
            "metrics": _metrics_for(sub_conf),
            "per_kind": sub_kinds,
        }

    return {
        "standard": "OWASP Benchmark Methodology",
        "method": "LogBayesFactor + ConfounderFilter + 6 orthogonal coords",
        "dataset": {
            "total": len(dataset),
            "positives": len(positives),
            "negatives": len(traps),
            "train": len(train),
            "test": len(test),
            "easy": len(easy_pos) + len(easy_neg),
            "adversarial": len(adv_pos) + len(adv_neg),
            "positive_kinds": ["CL.TE", "TE.CL", "H2.CL", "WCD"],
            "trap_kinds": ["cauchy_noise", "pareto_noise", "waf_400", "waf_403"],
            "adversarial_kinds": [
                "weak_signal", "single_channel", "confounded", "boundary", "waf_mimic",
                "proxy_jitter", "benign_chunked", "slow_backend", "pareto_tail",
            ],
        },
        "confusion": confusion,
        "metrics": overall,
        "strata": strata,
        "per_kind": per_kind,
        "threshold": threshold,
    }


# ---------------------------------------------------------------------------
# Helpers for running Go tests/benchmarks
# ---------------------------------------------------------------------------

def _run_cmd(cmd: List[str], cwd: Path, timeout: int = 300) -> Tuple[int, str, str]:
    env = os.environ.copy()
    env.setdefault("GOCACHE", str(Path.home() / ".cache" / "go-build"))
    env.setdefault("GOPATH", str(Path.home() / "go"))
    p = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, timeout=timeout, env=env)
    return p.returncode, p.stdout, p.stderr


def _parse_go_test_json(stdout: str) -> List[Dict[str, Any]]:
    events = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            events.append(json.loads(line))
        except Exception:
            pass
    return events


def _extract_industry_results(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    results = []
    for ev in events:
        out = ev.get("Output", "")
        if "INDUSTRY_RESULT:" in out:
            idx = out.index("INDUSTRY_RESULT:")
            payload = out[idx + len("INDUSTRY_RESULT:"):].strip()
            try:
                results.append(json.loads(payload))
            except Exception:
                pass
    return results


def _parse_bench_output(text: str) -> List[Dict[str, Any]]:
    benches = []
    # BenchmarkName-N  iterations  ns/op  B/op  allocs/op
    pat = re.compile(r"^(Benchmark\S+)\s+\d+\s+([\d.]+)\s+ns/op(?:\s+([\d.]+)\s+B/op)?(?:\s+([\d.]+)\s+allocs/op)?", re.M)
    for m in pat.finditer(text):
        benches.append({
            "name": m.group(1),
            "ns_op": float(m.group(2)),
            "b_op": float(m.group(3)) if m.group(3) else None,
            "allocs_op": float(m.group(4)) if m.group(4) else None,
        })
    return benches


def _go_test_json(pkg: str, run: str, cwd: Path, timeout: int = 300) -> Dict[str, Any]:
    cmd = ["go", "test", "-json", "-run", run, pkg, "-count=1", "-v"]
    rc, out, err = _run_cmd(cmd, cwd, timeout=timeout)
    events = _parse_go_test_json(out)
    results = _extract_industry_results(events)
    # Determine pass/fail
    passed = None
    for ev in events:
        if ev.get("Test") == run.replace("^", "").replace("$", "") and ev.get("Action") in ("pass", "fail"):
            passed = ev["Action"] == "pass"
    if passed is None:
        # look for any pass/fail at package level
        for ev in events:
            if ev.get("Action") in ("pass", "fail") and not ev.get("Test"):
                passed = ev["Action"] == "pass"
    return {
        "command": cmd,
        "returncode": rc,
        "passed": passed if passed is not None else (rc == 0),
        "results": results,
        "stderr_tail": "\n".join(err.splitlines()[-30:]),
    }


def _go_bench(pkg: str, bench: str, cwd: Path, timeout: int = 300) -> Dict[str, Any]:
    cmd = ["go", "test", "-bench", bench, "-benchmem", "-run", "^$", pkg, "-count=1"]
    rc, out, err = _run_cmd(cmd, cwd, timeout=timeout)
    benches = _parse_bench_output(out + "\n" + err)
    return {
        "command": cmd,
        "returncode": rc,
        "passed": rc == 0,
        "benchmarks": benches,
        "stdout_tail": "\n".join(out.splitlines()[-40:]),
        "stderr_tail": "\n".join(err.splitlines()[-20:]),
    }


# ---------------------------------------------------------------------------
# Standard 2: Differential Parser & PoC Replay Suite
# ---------------------------------------------------------------------------

def run_standard_2_differential_replay(repo: Path) -> Dict[str, Any]:
    det = _go_test_json("./obfuscation", "^TestIndustryDeterministicBytes$", repo)
    diff = _go_test_json("./daemon", "^TestIndustryDifferentialParserReplay$", repo)

    det_res = det["results"][0] if det["results"] else {}
    diff_res = diff["results"][0] if diff["results"] else {}

    replay_fidelity = diff_res.get("replay_fidelity_pct", 0.0)
    return {
        "standard": "Differential Parser & PoC Replay Suite",
        "method": "httptest.Server/net.Pipe strict vs tolerant + obfuscation determinism + .http export/replay",
        "deterministic_bytes": det_res,
        "differential_replay": diff_res,
        "metrics": {
            "deterministic": bool(det_res.get("deterministic", False)),
            "differential_detected": bool(diff_res.get("differential_detected", False)),
            "http_exported": bool(diff_res.get("http_exported", False)),
            "replay_fidelity_pct": float(replay_fidelity),
        },
        "go_tests": {
            "deterministic_bytes": {"passed": det["passed"], "returncode": det["returncode"]},
            "differential_replay": {"passed": diff["passed"], "returncode": diff["returncode"]},
        },
    }


# ---------------------------------------------------------------------------
# Standard 3: Transport Tail Latency & Memory Hygiene
# ---------------------------------------------------------------------------

def run_standard_3_tail_latency(repo: Path) -> Dict[str, Any]:
    meta_test = _go_test_json("./probe", "^TestIndustryMetaMLTailLatencyAndGoroutines$", repo, timeout=300)
    obf_test = _go_test_json("./obfuscation", "^TestIndustryObfuscationTailLatency$", repo, timeout=300)
    meta_bench = _go_bench("./probe", "BenchmarkIndustryMetaML", repo, timeout=300)
    obf_bench = _go_bench("./obfuscation", "BenchmarkIndustryObfuscation", repo, timeout=300)

    meta_res = meta_test["results"][0] if meta_test["results"] else {}
    obf_res = obf_test["results"][0] if obf_test["results"] else {}

    # Normalize benchmark names
    def bench_map(benches):
        out = {}
        for b in benches:
            name = b["name"].split("-")[0]
            out[name] = {k: v for k, v in b.items() if k != "name"}
        return out

    meta_bench_map = bench_map(meta_bench.get("benchmarks", []))
    obf_bench_map = bench_map(obf_bench.get("benchmarks", []))

    return {
        "standard": "Transport Tail Latency & Memory Hygiene",
        "method": "go test -bench -benchmem + concurrent Singleflight/proxy rotation + runtime.NumGoroutine leak check",
        "meta_ml": {
            "tail_latency_ns": meta_res.get("latency_ns", {}),
            "goroutine_leak": meta_res.get("goroutine_leak"),
            "goroutines_before": meta_res.get("goroutines_before"),
            "goroutines_after": meta_res.get("goroutines_after"),
            "samples": meta_res.get("samples"),
            "workers": meta_res.get("workers"),
            "singleflight_execs": meta_res.get("singleflight_execs"),
            "bench": meta_bench_map.get("BenchmarkIndustryMetaML", {}),
        },
        "obfuscation": {
            "tail_latency_ns": obf_res.get("latency_ns", {}),
            "goroutine_leak": obf_res.get("goroutine_leak"),
            "goroutines_before": obf_res.get("goroutines_before"),
            "goroutines_after": obf_res.get("goroutines_after"),
            "samples": obf_res.get("samples"),
            "workers": obf_res.get("workers"),
            "bench": obf_bench_map.get("BenchmarkIndustryObfuscation", {}),
        },
        "go_tests": {
            "meta_ml_tail": {"passed": meta_test["passed"], "returncode": meta_test["returncode"]},
            "obfuscation_tail": {"passed": obf_test["passed"], "returncode": obf_test["returncode"]},
            "meta_ml_bench": {"passed": meta_bench["passed"], "returncode": meta_bench["returncode"]},
            "obfuscation_bench": {"passed": obf_bench["passed"], "returncode": obf_bench["returncode"]},
        },
    }


# ---------------------------------------------------------------------------
# Standard 4: Fail-Closed Scope & SSRF/Rebinding Guard
# ---------------------------------------------------------------------------

def run_standard_4_scope_ssrf(repo: Path) -> Dict[str, Any]:
    test = _go_test_json(".", "^TestIndustryScopeSSRFRebinding0Byte$", repo, timeout=300)
    res = test["results"][0] if test["results"] else {}
    r = res.get("results", {})
    zero_leak = bool(r.get("zero_byte_leakage", False))
    return {
        "standard": "Fail-Closed Scope & SSRF/Rebinding Guard",
        "method": "Direct out-of-scope + DNS rebinding to 127.0.0.1 + HTTP 302 to 169.254.169.254; count bytes sent to forbidden addresses",
        "checks": r,
        "metrics": {
            "direct_outside_blocked": bool(r.get("direct_outside_scope_blocked", False)),
            "dns_rebinding_blocked": bool(r.get("dns_rebinding_blocked", False)),
            "redirect_302_blocked": bool(r.get("redirect_302_blocked", False)),
            "metadata_direct_blocked": bool(r.get("metadata_direct_blocked", False)),
            "forbidden_bytes_sent": int(r.get("forbidden_bytes_total", -1)),
            "zero_byte_leakage": zero_leak,
        },
        "go_tests": {
            "scope_ssrf": {"passed": test["passed"], "returncode": test["returncode"]},
        },
    }


# ---------------------------------------------------------------------------
# Report & console
# ---------------------------------------------------------------------------

def _fmt_pct(v: float) -> str:
    return f"{v * 100:.2f}%" if v <= 1.0 else f"{v:.2f}%"


def _fmt_ns(ns: Any) -> str:
    if ns is None:
        return "-"
    ns = float(ns)
    if ns >= 1_000_000:
        return f"{ns/1_000_000:.2f} ms"
    if ns >= 1_000:
        return f"{ns/1_000:.2f} us"
    return f"{ns:.0f} ns"


def _fmt_bench(b: Dict[str, Any]) -> str:
    if not b:
        return "-"
    ns = b.get("ns_op")
    bop = b.get("b_op")
    aop = b.get("allocs_op")
    parts = []
    if ns is not None:
        parts.append(f"{ns:.1f} ns/op")
    if bop is not None:
        parts.append(f"{int(bop)} B/op")
    if aop is not None:
        parts.append(f"{int(aop)} allocs/op")
    return ", ".join(parts) if parts else "-"


def print_summary(report: Dict[str, Any]) -> None:
    s1 = report["standards"]["owasp"]
    s2 = report["standards"]["differential_replay"]
    s3 = report["standards"]["tail_latency"]
    s4 = report["standards"]["scope_ssrf"]

    lines = []
    lines.append("")
    lines.append("=" * 112)
    lines.append("OMNISLASH INDUSTRY BENCHMARK REPORT")
    lines.append("=" * 112)
    lines.append(f"{'Standard':<42} {'Key Metrics':<52} {'Status':<10}")
    lines.append("-" * 112)

    m1 = s1["metrics"]
    easy = s1.get("strata", {}).get("easy", {}).get("metrics", {})
    adv = s1.get("strata", {}).get("adversarial", {}).get("metrics", {})
    # Honest gate: easy stratum must separate cleanly; adversarial stratum must
    # beat random (J>0) but is allowed to expose the real ceiling.
    s1_status = "PASS" if (
        easy.get("TPR", 0) > 0.95 and easy.get("FPR", 1) < 0.10
        and adv.get("Youden_J", -1) > 0
        and m1["Youden_J"] > 0
    ) else "WARN"
    m1_key = (
        "TPR=" + _fmt_pct(m1["TPR"])
        + " FPR=" + _fmt_pct(m1["FPR"])
        + " F1=" + _fmt_pct(m1["F1"])
        + " J=" + f"{m1['Youden_J']:.4f}"
    )
    lines.append(f"{'1. OWASP (Youden J / F1)':<42} {m1_key:<52} {s1_status:<10}")
    if easy and adv:
        strata_key = (
            "easy J=" + f"{easy.get('Youden_J', 0):.4f}"
            + " adv J=" + f"{adv.get('Youden_J', 0):.4f}"
            + " adv FPR=" + _fmt_pct(adv.get("FPR", 0))
        )
        lines.append(f"{'   easy / adversarial':<42} {strata_key:<52} {'':<10}")

    m2 = s2["metrics"]
    s2_status = "PASS" if m2["deterministic"] and m2["differential_detected"] and m2["http_exported"] else "FAIL"
    m2_key = (
        "det=" + str(m2["deterministic"])
        + " diff=" + str(m2["differential_detected"])
        + " .http=" + str(m2["http_exported"])
        + " replay=" + f"{m2['replay_fidelity_pct']:.1f}%"
    )
    lines.append(f"{'2. Differential Parser & Replay':<42} {m2_key:<52} {s2_status:<10}")

    meta_b = s3["meta_ml"].get("bench", {})
    obf_b = s3["obfuscation"].get("bench", {})
    meta_lat = s3["meta_ml"].get("tail_latency_ns", {})
    obf_lat = s3["obfuscation"].get("tail_latency_ns", {})
    leak3 = bool(s3["meta_ml"].get("goroutine_leak")) or bool(s3["obfuscation"].get("goroutine_leak"))
    s3_status = "PASS" if not leak3 else "FAIL"
    lines.append(f"{'3. Tail Latency & Memory Hygiene':<42} {'meta='+_fmt_bench(meta_b):<52} {s3_status:<10}")
    lines.append(f"{'   meta p50/p95/p99/p99.9':<42} {(_fmt_ns(meta_lat.get('p50'))+'/'+_fmt_ns(meta_lat.get('p95'))+'/'+_fmt_ns(meta_lat.get('p99'))+'/'+_fmt_ns(meta_lat.get('p99.9'))):<52} {'':<10}")
    lines.append(f"{'   obf  p50/p95/p99/p99.9':<42} {(_fmt_ns(obf_lat.get('p50'))+'/'+_fmt_ns(obf_lat.get('p95'))+'/'+_fmt_ns(obf_lat.get('p99'))+'/'+_fmt_ns(obf_lat.get('p99.9'))):<52} {'':<10}")
    lines.append(f"{'   obf bench':<42} {_fmt_bench(obf_b):<52} {'':<10}")

    m4 = s4["metrics"]
    s4_status = "PASS" if m4["zero_byte_leakage"] else "FAIL"
    lines.append(f"{'4. Scope/SSRF/Rebinding (0-byte)':<42} {'outside='+str(m4['direct_outside_blocked'])+' rebind='+str(m4['dns_rebinding_blocked'])+' 302='+str(m4['redirect_302_blocked'])+' leak='+str(m4['forbidden_bytes_sent'])+'B':<52} {s4_status:<10}")

    lines.append("-" * 112)
    overall = all(x == "PASS" for x in [s1_status, s2_status, s3_status, s4_status])
    lines.append(f"{'OVERALL':<42} {'':<52} {'PASS' if overall else 'WARN/FAIL':<10}")
    lines.append("=" * 112)

    # Detail: Standard 1 confusion
    c = s1["confusion"]
    lines.append(f"Std1 confusion: TP={c['tp']} FP={c['fp']} TN={c['tn']} FN={c['fn']}  threshold={s1['threshold']}")
    lines.append(f"Std1 dataset: {s1['dataset']['total']} samples (train={s1['dataset']['train']}, test={s1['dataset']['test']})")
    strata = s1.get("strata", {})
    for name, label in (("easy", "easy  "), ("adversarial", "adv   ")):
        sub = strata.get(name)
        if not sub:
            continue
        sm = sub["metrics"]
        sc = sub["confusion"]
        lines.append(
            f"Std1 {label}: TPR={_fmt_pct(sm['TPR'])} FPR={_fmt_pct(sm['FPR'])} "
            f"F1={_fmt_pct(sm['F1'])} J={sm['Youden_J']:.4f} "
            f"(TP={sc['tp']} FP={sc['fp']} TN={sc['tn']} FN={sc['fn']}, test={sub['test']})"
        )
    lines.append(f"Std3 goroutines meta: {s3['meta_ml'].get('goroutines_before')}->{s3['meta_ml'].get('goroutines_after')} leak={s3['meta_ml'].get('goroutine_leak')}")
    lines.append(f"Std3 goroutines obf:  {s3['obfuscation'].get('goroutines_before')}->{s3['obfuscation'].get('goroutines_after')} leak={s3['obfuscation'].get('goroutine_leak')}")
    lines.append(f"Report: {report.get('report_path', '')}")
    lines.append("")

    print("\n".join(lines))


def main(argv: List[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Omnislash industry benchmark")
    parser.add_argument(
        "--output",
        default=os.environ.get("OMNISLASH_BENCH_REPORT", ""),
        help="Report JSON path (default: $OMNISLASH_BENCH_REPORT or state/industry_benchmark_report.json)",
    )
    args = parser.parse_args(argv)

    repo = REPO_ROOT
    out = args.output.strip()
    report_path = Path(out) if out else repo / "state" / "industry_benchmark_report.json"
    if not report_path.is_absolute():
        report_path = repo / report_path
    report_path.parent.mkdir(parents=True, exist_ok=True)

    started = time.time()
    s1 = run_standard_1_owasp(seed=7)
    s2 = run_standard_2_differential_replay(repo)
    s3 = run_standard_3_tail_latency(repo)
    s4 = run_standard_4_scope_ssrf(repo)
    elapsed = time.time() - started

    report = {
        "schema": "omnislash.industry_benchmark.v1",
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "elapsed_sec": round(elapsed, 3),
        "stdlib_only": True,
        "standards": {
            "owasp": s1,
            "differential_replay": s2,
            "tail_latency": s3,
            "scope_ssrf": s4,
        },
        "report_path": str(report_path),
    }

    report_path.write_text(json.dumps(report, indent=2, sort_keys=False) + "\n")
    print_summary(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
