#!/usr/bin/env python3
"""Generate omnislash daemon jobs from targets_verified.json.

Defensive planning only: drops honeypot/high deception-risk targets, keeps
scope fail-closed, and carries baseline metadata for runtime deception checks.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Dict, List

# Optional Echelon 2 knowledge base
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)
try:
    from research.knowledge_base import DEFAULT_VAULT_PATH, find_keys_for_stack, load_vault
except Exception:  # pragma: no cover - optional dependency path
    DEFAULT_VAULT_PATH = os.path.join("state", "zero_day_vault.json")
    def load_vault(path=DEFAULT_VAULT_PATH): return {"version": 1, "keys": []}
    def find_keys_for_stack(vault, tech_stack): return []


CACHE_HEADER_HINTS = {"x-cache", "cf-cache-status", "age", "via", "vary", "cache-control"}
REVERSE_PROXY_HINTS = {"nginx", "envoy", "haproxy", "aws alb", "alb", "apache traffic server", "ats", "squid"}
CDN_HINTS = {"cloudflare", "akamai", "cloudfront", "fastly", "varnish", "cdn"}


def load_targets(path: str) -> List[Dict[str, Any]]:
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        obj = json.load(f)
    if isinstance(obj, list):
        return [x for x in obj if isinstance(x, dict)]
    if isinstance(obj, dict):
        if isinstance(obj.get("targets"), list):
            return [x for x in obj["targets"] if isinstance(x, dict)]
        return [obj]
    return []


def is_excluded(target: Dict[str, Any]) -> bool:
    if target.get("is_honeypot") is True:
        return True
    if str(target.get("deception_risk", "")).lower() == "high":
        return True
    score = target.get("confidence_score")
    if isinstance(score, (int, float)) and score <= -5:
        return True
    return False


def _norm_tech(target: Dict[str, Any]) -> List[str]:
    tech = target.get("tech") or []
    if isinstance(tech, str):
        tech = [tech]
    out = []
    for t in tech:
        if not t:
            continue
        out.append(str(t).strip())
    for k in [target.get("webserver"), target.get("cdn_name")]:
        if k:
            out.append(str(k).strip())
    # dedupe case-insensitively
    seen = set()
    deduped = []
    for t in out:
        lk = t.lower()
        if lk in seen:
            continue
        seen.add(lk)
        deduped.append(t)
    return deduped


def has_cache_signals(target: Dict[str, Any]) -> bool:
    ch = target.get("cache_headers") or {}
    if isinstance(ch, dict):
        for k in ch.keys():
            if str(k).lower() in CACHE_HEADER_HINTS:
                return True
    tech = " ".join(_norm_tech(target)).lower()
    return any(h in tech for h in CDN_HINTS)


def has_h2_support(target: Dict[str, Any]) -> bool:
    # Heuristic: modern CDN/reverse proxy or explicit http2/h2 in tech.
    tech = " ".join(_norm_tech(target)).lower()
    if "h2" in tech or "http2" in tech or "http/2" in tech:
        return True
    # CDNs and common proxies often support H2; planner is conservative but useful.
    return any(h in tech for h in ["cloudflare", "akamai", "cloudfront", "fastly", "nginx", "envoy", "haproxy"])


def has_reverse_proxy_downgrade(target: Dict[str, Any]) -> bool:
    tech = " ".join(_norm_tech(target)).lower()
    if any(h in tech for h in REVERSE_PROXY_HINTS):
        return True
    if "h2->h1" in tech or "downgrade" in tech:
        return True
    return False


def wants_upgrade_desync(target: Dict[str, Any]) -> str:
    """Return upgrade type if target shows WebSocket/gRPC/H2C indicators, else empty."""
    tech = " ".join(_norm_tech(target)).lower()
    ports = [int(p) for p in (target.get("known_ports") or []) if str(p).isdigit()]
    if any(k in tech for k in ["grpc", "h2c"]):
        return "grpc"
    if any(k in tech for k in ["websocket", "ws://", "wss://", "socket.io"]):
        return "websocket"
    if any(p in ports for p in [8080, 8443, 9000]):
        # nonstandard ports - try websocket by default, grpc also possible
        if any(p in ports for p in [50051, 9000]):
            return "grpc"
        return "websocket"
    return ""


def _target_addr(target: Dict[str, Any]) -> str:
    host = str(target.get("target") or target.get("host") or "").strip()
    port = 443
    ports = target.get("known_ports") or []
    if isinstance(ports, list) and 443 in ports:
        port = 443
    elif isinstance(ports, list) and 80 in ports:
        port = 80
    return f"{host}:{port}"


def _render_template(value: Any, bindings: Dict[str, str]) -> Any:
    """Fill playbook placeholders without touching any other field."""
    if isinstance(value, str):
        out = value
        for key, replacement in bindings.items():
            out = out.replace("{{%s}}" % key, str(replacement))
        return out
    if isinstance(value, list):
        return [_render_template(item, bindings) for item in value]
    if isinstance(value, dict):
        return {k: _render_template(v, bindings) for k, v in value.items()}
    return value


def _playbook_bindings(target: Dict[str, Any]) -> Dict[str, str]:
    host = str(target.get("target") or target.get("host") or "").strip()
    exploit = (
        target.get("exploit_host")
        or target.get("exploit_server")
        or target.get("collaborator_host")
        or ""
    )
    return {
        "TARGET_ADDR": _target_addr(target),
        "TARGET_HOST": host,
        "EXPLOIT_HOST": str(exploit).strip(),
        "TARGET_PATH": str(target.get("path") or "/").strip() or "/",
        "OUTER_PATH": str(target.get("outer_path") or "/").strip() or "/",
    }


def _base_job(name: str, target: Dict[str, Any], probe: str, tls: str) -> Dict[str, Any]:
    host = str(target.get("target") or target.get("host") or "").strip()
    addr = _target_addr(target)
    return {
        "name": name,
        "enabled": True,
        "target": {"addr": addr, "host": host, "path": "/"},
        "tls": tls,
        "probe": probe,
        "attempts": 2,
        "until_success": True,
        "interval": "10s",
        "timeout": "15s",
        "idle": "2s",
        "retry_delay": "1s",
        "metadata": {
            "baseline": target.get("baseline", {}),
            "deception_risk": target.get("deception_risk", "low"),
            "confidence_score": target.get("confidence_score"),
            "origin_ips": target.get("origin_ips", []),
        },
    }


def plan_target(target: Dict[str, Any], critical_endpoints: List[str] = None, vault: Dict[str, Any] = None) -> List[Dict[str, Any]]:
    critical_endpoints = list(critical_endpoints or target.get("critical_endpoints") or [])
    if is_excluded(target):
        return []
    host = str(target.get("target") or target.get("host") or "").strip()
    if not host:
        return []
    jobs: List[Dict[str, Any]] = []
    tech = _norm_tech(target)

    # Echelon 2: curated Universal Keys / playbooks from the vault.
    if vault:
        for k in find_keys_for_stack(vault, tech):
            technique = str(k.get("technique") or "raw-replay").lower()
            meta = k.get("metadata") or {}
            if technique == "h2-cl":
                # A curveball playbook needs an exploit host to render its
                # smuggled absolute-form request. Without one it is skipped;
                # the normal planner still runs.
                if not has_h2_support(target):
                    continue
                bindings = _playbook_bindings(target)
                if not bindings["EXPLOIT_HOST"]:
                    continue
                overrides = _render_template(k.get("job_overrides") or {}, bindings)
                if not isinstance(overrides, dict):
                    continue
                overrides.pop("target", None)
                overrides.pop("name", None)
                j = _base_job(f"{host}-h2-cl-playbook", target, "h2-cl", str(k.get("tls") or "h2"))
                j.update(overrides)
            else:
                j = _base_job(f"{host}-universal-key", target, "raw-replay", "h1")
                j["raw_payload_b64"] = k.get("raw_payload_b64", "")
                j["success_contains"] = str(meta.get("success_contains", ""))
                j["attempts"] = 1
                j["until_success"] = True
            j["metadata"]["universal_key"] = {
                "id": k.get("id"),
                "tech_stack_hash": k.get("tech_stack_hash"),
                "mutation_type": k.get("mutation_type"),
                "protocol_edge": k.get("protocol_edge"),
                "technique": technique,
                "provenance": k.get("provenance", ""),
                "case_id": meta.get("case_id", ""),
                "template": meta.get("template", ""),
                "gittins_index": 9999.0,
            }
            j["metadata"]["gittins_index"] = 9999.0
            jobs.append(j)
            ut = wants_upgrade_desync(target)
            if ut:
                uj = _base_job(f"{host}-upgrade-desync", target, "upgrade-desync", "h1")
                uj["upgrade_type"] = ut
                uj["attempts"] = 1
                jobs.append(uj)
            return jobs

    # Cache/tunnel mapping
    if has_cache_signals(target):
        cj = _base_job(f"{host}-cache-poison", target, "cache-poison", "h1")
        cj["success_finding"] = "cache_poisoned"
        jobs.append(cj)
    if has_cache_signals(target) and has_h2_support(target):
        j = _base_job(f"{host}-h2-tunnel", target, "h2-tunnel", "h2")
        j["poison_path"] = "/"
        j["gadget_path"] = "/resources?cb=omnislash"
        j["success_contains"] = "omnislash"
        j["success_finding"] = "cache_poisoned"
        jobs.append(j)

    # Reverse proxy / downgrade mapping
    if has_reverse_proxy_downgrade(target):
        # H2.1 downgrade if H2-capable front
        if has_h2_support(target):
            j = _base_job(f"{host}-smuggle-h2-downgrade", target, "smuggle", "h2")
            j["variant"] = "h2-downgrade"
            j["victim_method"] = "GET"
            j["victim_path"] = "/"
            jobs.append(j)
        j2 = _base_job(f"{host}-smuggle-chain", target, "smuggle-chain", "h1")
        j2["victim_method"] = "POST"
        j2["victim_path"] = "/"
        jobs.append(j2)

    # Critical API endpoints -> h2race with limited attempts
    eps = list(dict.fromkeys([str(e).strip() for e in critical_endpoints if str(e).strip()]))
    if eps:
        for i, ep in enumerate(eps[:3]):  # limited
            j = _base_job(f"{host}-h2race-{i+1}", target, "h2race", "h2")
            j["path"] = ep if ep.startswith("/") else "/" + ep
            j["count"] = 20
            j["attempts"] = 1  # limited attempts
            j["until_success"] = False
            jobs.append(j)

    # Upgrade-desync for WebSocket/gRPC/H2C or nonstandard ports.
    ut = wants_upgrade_desync(target)
    if ut:
        uj = _base_job(f"{host}-upgrade-desync", target, "upgrade-desync", "h1")
        uj["upgrade_type"] = ut
        uj["attempts"] = 1
        jobs.append(uj)

    # If nothing matched but target is clean and web, add conservative smuggle-chain only for reverse proxies? no - avoid noise.
    # Keep fail-closed: no jobs if no clear signal.
    return jobs


def build_daemon_config(
    targets: List[Dict[str, Any]],
    omnislash_config: str = "config.json",
    log_file: str = "omnislashd-audit.jsonl",
    vault: Dict[str, Any] = None,
) -> Dict[str, Any]:
    jobs: List[Dict[str, Any]] = []
    allow_hosts: List[str] = []
    seen_hosts = set()
    for t in targets:
        if is_excluded(t):
            continue
        host = str(t.get("target") or t.get("host") or "").strip()
        if not host:
            continue
        t_jobs = plan_target(t, t.get("critical_endpoints") or [], vault=vault)
        if t_jobs:
            jobs.extend(t_jobs)
            if host not in seen_hosts:
                seen_hosts.add(host)
                allow_hosts.append(host)
            for ip in t.get("origin_ips") or []:
                ip = str(ip).strip()
                if ip and ip not in seen_hosts:
                    seen_hosts.add(ip)
                    allow_hosts.append(ip)
    cfg: Dict[str, Any] = {
        "omnislash_config": omnislash_config,
        "proxies": "",
        "log_file": log_file,
        "poll_interval": "2s",
        "concurrency": 1,
        "exit_on_success": False,
        "control_addr": "127.0.0.1:7777",
        "jobs": jobs,
        "generated_scope": {
            "allow_hosts": allow_hosts,
            "allow_private": False,
        },
    }
    return cfg


def main(argv=None):
    ap = argparse.ArgumentParser(description="Generate omnislash daemon jobs.json from targets_verified.json")
    ap.add_argument("--in", dest="inp", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--omnislash-config", default="config.json")
    ap.add_argument("--log-file", default="omnislashd-audit.jsonl")
    ap.add_argument("--only-diff", action="store_true", help="Only plan targets marked as new/changed (_diff) or from diff scanner output")
    ap.add_argument("--previous", default="", help="Optional previous targets_verified.json for internal diff when --only-diff is set")
    ap.add_argument("--vault", default=DEFAULT_VAULT_PATH, help="Zero-day vault JSON path")
    args = ap.parse_args(argv)

    targets = load_targets(args.inp)
    if args.only_diff:
        if args.previous:
            prev = load_targets(args.previous)
            prev_map = {str(t.get("target") or t.get("host") or "").lower(): json.dumps(t, sort_keys=True, default=str) for t in prev}
            filtered = []
            for t in targets:
                k = str(t.get("target") or t.get("host") or "").lower()
                if k not in prev_map or prev_map[k] != json.dumps(t, sort_keys=True, default=str):
                    filtered.append(t)
            targets = filtered
        else:
            marked = [t for t in targets if t.get("_diff") in {"new", "changed"}]
            if any("_diff" in t for t in targets):
                targets = marked
    vault = load_vault(args.vault)
    cfg = build_daemon_config(
        targets,
        omnislash_config=args.omnislash_config,
        log_file=args.log_file,
        vault=vault,
    )
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2, ensure_ascii=False)
        f.write("\n")
    print(json.dumps({
        "jobs": len(cfg["jobs"]),
        "allow_hosts": cfg["generated_scope"]["allow_hosts"],
        "only_diff": bool(args.only_diff),
        "vault_keys": len(vault.get("keys", [])),
    }, ensure_ascii=False))


if __name__ == "__main__":
    main()