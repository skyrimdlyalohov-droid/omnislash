#!/usr/bin/env python3
"""Bridge confirmed omnislash daemon findings into Caido Replay/notes.

Reads daemon JSONL audit, filters confirmed non-unverified findings, and
creates a Caido Replay/session note via GraphQL. Byte-exact probes still run
direct via Dialer/Session; this bridge only forwards metadata/raw request hints
for manual replay in Caido with the same exit proxy label.
"""

from __future__ import annotations

import argparse
import json
import os
import time
from typing import Any, Dict, Iterable, List, Set

from caido_client import CaidoClient


CONFIRMED_FINDINGS = {
    "smuggle_confirmed",
    "cache_poisoned",
    "gadget_reflected",
    "gadget_stop",
    "unkeyed_header",
    "h2_tunnel_confirmed",
    "race_confirmed",
    "desync_confirmed",
    "universal_key_confirmed",
    "upgrade_desync_confirmed",
    "neighbor_shift",
}


def is_confirmed_kind(kind: str) -> bool:
    """Every high-confidence gadget_* verdict is a confirmed cache/header gadget."""
    kind = str(kind or "").strip().lower()
    return kind in CONFIRMED_FINDINGS or kind.startswith("gadget_")


def replay_host(target: str) -> str:
    """Strip scheme and port so Replay gets a host, not an addr."""
    value = str(target or "").strip()
    if "://" in value:
        value = value.split("://", 1)[1]
    value = value.rstrip("/")
    if value.startswith("["):
        end = value.find("]")
        if end >= 0:
            return value[1:end] or "target"
    if value.count(":") == 1:
        value = value.split(":", 1)[0]
    return value.rstrip(".") or "target"


def replay_path(path: str) -> str:
    value = str(path or "").strip()
    if not value:
        return "/"
    return value if value.startswith("/") else "/" + value


def load_jsonl(path: str) -> List[Dict[str, Any]]:
    items = []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except Exception:
                continue
            if isinstance(obj, dict):
                items.append(obj)
    return items


def load_adaptive_artifacts(path: str) -> Dict[str, Dict[str, Any]]:
    """Index ``omnislash.minimal-artifact/v1`` records by host."""
    if not path:
        return {}
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        obj = json.load(f)
    if isinstance(obj, dict):
        items = obj.get("artifacts") or obj.get("minimal_artifacts") or []
        if not items and obj.get("schema") == "omnislash.minimal-artifact/v1":
            items = [obj]
    elif isinstance(obj, list):
        items = obj
    else:
        items = []
    index: Dict[str, Dict[str, Any]] = {}
    for art in items:
        if not isinstance(art, dict):
            continue
        host = str(art.get("host") or art.get("target") or "").strip().lower()
        if not host:
            continue
        index[host] = art
        index[host.split(":")[0]] = art
    return index


def attach_adaptive_artifact(
    record: Dict[str, Any],
    finding: Dict[str, Any],
    artifacts: Dict[str, Dict[str, Any]],
) -> Dict[str, Any]:
    if not artifacts or finding.get("minimal_artifact"):
        return finding
    candidates = [
        str(record.get("target") or ""),
        str(finding.get("host") or ""),
        str(finding.get("target") or ""),
    ]
    for host in candidates:
        host = host.strip().lower()
        if not host:
            continue
        artifact = artifacts.get(host) or artifacts.get(host.split(":")[0])
        if artifact:
            enriched = dict(finding)
            enriched["minimal_artifact"] = artifact
            return enriched
    return finding


def is_unverified(record: Dict[str, Any], finding: Dict[str, Any]) -> bool:
    if record.get("unverified") is True:
        return True
    if finding.get("unverified") is True:
        return True
    # quarantine markers from filters
    filt = record.get("_omnislash_filter") or finding.get("_omnislash_filter") or {}
    if isinstance(filt, dict) and filt.get("verified") is False:
        return True
    return False


def confirmed_findings(record: Dict[str, Any]) -> List[Dict[str, Any]]:
    if not record.get("success"):
        return []
    out = []
    for f in record.get("findings") or []:
        if not isinstance(f, dict):
            continue
        kind = str(f.get("kind", ""))
        if not is_confirmed_kind(kind):
            continue
        if is_unverified(record, f):
            continue
        out.append(f)
    return out


def finding_key(record: Dict[str, Any], finding: Dict[str, Any]) -> str:
    attr = record.get("attribution") or {}
    proxy = attr.get("proxy", "") if isinstance(attr, dict) else ""
    return "|".join([
        str(record.get("time", "")),
        str(record.get("job", "")),
        str(record.get("target", "")),
        str(finding.get("kind", "")),
        str(proxy),
    ])


def build_replay_payload(record: Dict[str, Any], finding: Dict[str, Any]) -> Dict[str, Any]:
    attr = record.get("attribution") or {}
    proxy = attr.get("proxy", "") if isinstance(attr, dict) else ""
    result = record.get("result") or {}
    responses = result.get("responses") or [] if isinstance(result, dict) else []
    exchanges = (result.get("exchanges") or []) if isinstance(result, dict) else []
    # Keep the byte-exact writes so a confirmed gadget can be replayed in Caido
    # instead of being reduced to a response hint.
    raw_exchange = []
    for ex in exchanges[:16]:
        if not isinstance(ex, dict):
            continue
        raw_exchange.append({
            "seq": ex.get("seq"),
            "raw": str(ex.get("raw", ""))[:4000],
        })
    raw_request_hint = raw_exchange[0]["raw"] if raw_exchange else ""
    raw_hint = ""
    if responses and isinstance(responses[0], dict):
        raw_hint = str(responses[0].get("raw", ""))[:4000]
    host = replay_host(record.get("host") or record.get("target") or "")
    path = replay_path(record.get("path"))
    kind = str(finding.get("kind", "") or "finding")
    # The daemon computes the same name before handing the record over; keep
    # the fallback for records that came from the dashboard or an older audit.
    title = str(record.get("replay_tab") or f"[OMNISLASH] {host}{path} - {kind}")
    return {
        "title": title,
        "replay_tab": title,
        "host": host,
        "path": path,
        "target": record.get("target"),
        "proxy_label": proxy,
        "proxy_pin_header": "X-Omnislash-Proxy",
        "finding": finding,
        "record": {
            "time": record.get("time"),
            "job": record.get("job"),
            "probe": record.get("probe"),
            "tls": record.get("tls"),
            "host": host,
            "path": path,
            "replay_tab": title,
            "success": record.get("success"),
            "statuses": record.get("statuses", []),
        },
        "raw_response_hint": raw_hint,
        "raw_request_hint": raw_request_hint,
        "raw_exchange": raw_exchange,
        "minimal_artifact": finding.get("minimal_artifact"),
        "note": "Replay via Caido with same exit IP by setting gateway.proxy_pin_header to proxy_label.",
    }


def send_to_caido(client: CaidoClient, payload: Dict[str, Any]) -> Dict[str, Any]:
    """Best-effort: create a replay session or store note. Schema varies by Caido version."""
    # Try replay session creation; fallback to generic note mutation/query.
    mutations = [
        (
            """
            mutation CreateReplay($name: String!, $host: String!, $path: String!) {
              createReplaySession(input: {name: $name, host: $host, path: $path}) {
                session { id name }
              }
            }
            """,
            {
                "name": payload["title"],
                "host": str(payload.get("host") or replay_host(payload.get("target", ""))),
                "path": str(payload.get("path") or "/"),
            },
        ),
        (
            """
            mutation($input: CreateReplaySessionInput!) {
              createReplaySession(input: $input) { id }
            }
            """,
            {"input": {"name": payload["title"]}},
        ),
    ]
    last_err = None
    for q, vars in mutations:
        try:
            return {"ok": True, "data": client.graphql(q, vars), "payload": payload}
        except Exception as e:
            last_err = str(e)
    # Fallback: return payload for manual import / UI note.
    return {"ok": False, "error": last_err, "payload": payload}


def process_records(
    records: Iterable[Dict[str, Any]],
    client: CaidoClient,
    seen: Set[str] = None,
    artifacts: Dict[str, Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    seen = seen if seen is not None else set()
    out = []
    for rec in records:
        for finding in confirmed_findings(rec):
            finding = attach_adaptive_artifact(rec, finding, artifacts or {})
            key = finding_key(rec, finding)
            if key in seen:
                continue
            seen.add(key)
            payload = build_replay_payload(rec, finding)
            out.append(send_to_caido(client, payload))
    return out


def watch_file(
    path: str,
    client: CaidoClient,
    interval: float = 2.0,
    once: bool = False,
    artifacts: Dict[str, Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    seen: Set[str] = set()
    offset = 0
    results: List[Dict[str, Any]] = []
    while True:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                f.seek(offset)
                chunk = f.read()
                offset = f.tell()
        except FileNotFoundError:
            chunk = ""
        if chunk.strip():
            lines = [l for l in chunk.splitlines() if l.strip()]
            recs = []
            for line in lines:
                try:
                    obj = json.loads(line)
                    if isinstance(obj, dict):
                        recs.append(obj)
                except Exception:
                    pass
            results.extend(process_records(recs, client, seen, artifacts=artifacts))
        if once:
            break
        time.sleep(interval)
    return results


def main(argv=None):
    ap = argparse.ArgumentParser(description="Bridge omnislash daemon confirmed findings to Caido Replay")
    ap.add_argument("--audit", required=True, help="daemon JSONL audit file")
    ap.add_argument("--url", default=os.environ.get("CAIDO_URL", "http://127.0.0.1:8080/graphql"))
    ap.add_argument("--pat", default=os.environ.get("CAIDO_PAT", ""))
    ap.add_argument("--watch", action="store_true")
    ap.add_argument("--interval", type=float, default=2.0)
    ap.add_argument("--adaptive-artifacts", default="", help="JSON artifacts from GroupTestSplitter/ddmin")
    ap.add_argument("--out", default="", help="optional output JSON report")
    args = ap.parse_args(argv)

    client = CaidoClient(url=args.url, pat=args.pat)
    artifacts = load_adaptive_artifacts(args.adaptive_artifacts)
    results = watch_file(args.audit, client, interval=args.interval, once=not args.watch, artifacts=artifacts)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2, ensure_ascii=False)
            f.write("\n")
    print(json.dumps({"processed": len(results), "ok": sum(1 for r in results if r.get("ok"))}, ensure_ascii=False))


if __name__ == "__main__":
    main()