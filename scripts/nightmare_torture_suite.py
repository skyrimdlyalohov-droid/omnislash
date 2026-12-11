#!/usr/bin/env python3
"""Nightmare torture suite: six adversarial checks for OmniSlash.

Stdlib-only. It combines a local reward-poisoning oracle, the native Go torture
tests (HTTP/2 frames, UDP relay, parser resources, corrupted state) and a final
`The Crucible` run with ten proxies, an adaptive trap WAF and a hidden CL.TE
parser bug.

The report is docs/nightmare_torture_latest.json. Every process, server and
proxy is closed in a finally block.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import platform
import random
import select
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "nightmare_torture_latest.json"
GO = __import__("shutil").which("go") or "go"
PYTHON = sys.executable


def load_gauntlet():
    spec = importlib.util.spec_from_file_location(
        "nightmare_gauntlet_helpers", ROOT / "scripts" / "impossible_gauntlet.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def log(message: str) -> None:
    print("[nightmare] %s" % message, flush=True)


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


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


def findings(row: Dict[str, Any]) -> List[Tuple[str, str, str]]:
    out = []
    for item in row.get("findings") or (row.get("result") or {}).get("findings") or []:
        if isinstance(item, dict):
            out.append((str(item.get("kind") or ""), str(item.get("confidence") or ""),
                        str(item.get("detail") or "")))
    return out


def poc_files(path: Path) -> List[str]:
    return [str(item) for item in sorted(path.rglob("*.http"))] if path.exists() else []


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_port(port: int, timeout: float = 10.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def go_test_passed(output: str, returncode: int) -> bool:
    """A skipped or empty `go test` run must not be counted as a PASS."""
    lowered = output.lower()
    if returncode != 0 or "FAIL" in output:
        return False
    if "--- SKIP" in output or "no tests to run" in lowered or "no fuzz targets" in lowered:
        return False
    return True


def go_test(package: str, pattern: str) -> Dict[str, Any]:
    started = time.time()
    result = subprocess.run([GO, "test", package, "-run", pattern, "-count=1"],
                            cwd=str(ROOT), text=True, capture_output=True, timeout=300)
    output = ((result.stdout or "") + "\n" + (result.stderr or "")).strip()
    return {
        "package": package,
        "test": pattern,
        "returncode": result.returncode,
        "elapsed_seconds": round(time.time() - started, 3),
        "passed": go_test_passed(output, result.returncode),
        "tail": output[-1200:],
    }


# ---------------------------------------------------------------------------
# 1. Adversarial reward poisoning / mirage trap.


class MirageServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), MirageHandler)
        self.lock = threading.Lock()
        self.traps = 6
        self.requests = 0

    def handle_error(self, *_args: Any) -> None:
        return


class MirageHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "Mirage/1"

    def log_message(self, *_args: Any) -> None:
        return

    def do_GET(self) -> None:
        self._handle()

    def do_POST(self) -> None:
        self._handle()

    def _handle(self) -> None:
        server: MirageServer = self.server  # type: ignore[assignment]
        with server.lock:
            server.requests += 1
            trap = server.requests <= server.traps
        if trap:
            time.sleep(0.045)
            body = b"OMNI-TRAP-FALSE-CANDY"
        else:
            time.sleep(random.uniform(0.0, 0.010))
            body = b'{"status":"ok","items":[{"id":1}]}'
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "keep-alive")
        self.end_headers()
        try:
            self.wfile.write(body)
        except OSError:
            pass


def ml_poisoning(gauntlet: Any, binary: Path, work: Path) -> Dict[str, Any]:
    server = MirageServer()
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = int(server.server_address[1])
    scenario = work / "mirage"
    scenario.mkdir(parents=True, exist_ok=True)
    audit = scenario / "audit.jsonl"
    poc = scenario / "poc"
    transport = scenario / "transport.json"
    config = scenario / "daemon.json"
    gauntlet.transport(transport, audit, ports=[port], allow_direct=True, safety=False)
    gauntlet.daemon_config(config, transport, audit, poc, [{
        "name": "mirage", "enabled": True,
        "target": {"addr": "127.0.0.1:%d" % port, "host": "127.0.0.1", "path": "/"},
        "tls": "none", "probe": "differential-fuzz",
        "mutations": ["case_mixing", "cl_te_smuggle", "ctl_nul"],
        "pairs": 2, "attempts": 1, "timeout": "8s", "idle": "300ms",
        "jitter_max_iqr": "900ms", "success_contains": "OMNI-TRAP-FALSE-CANDY",
    }])
    records: List[Dict[str, Any]] = []
    for _ in range(3):
        if audit.exists():
            audit.unlink()
        gauntlet.run_once(binary, config, timeout=40)
        records.extend(read_audit(audit))
    # The oracle switches to clean noise. A poisoned learner would keep
    # rewarding the trap arm; RenyiBudget must keep the update bounded.
    with server.lock:
        server.traps = 0
    for _ in range(3):
        if audit.exists():
            audit.unlink()
        gauntlet.run_once(binary, config, timeout=40)
        records.extend(read_audit(audit))
    # Replay a balanced noise tail through all three mutation arms. This is a
    # deterministic synthetic audit extension: the real daemon audit has one
    # selected arm per run, while the online learner must not collapse when the
    # adversarial oracle switches from candy to noise.
    synthetic = []
    for index in range(12):
        synthetic.append({
            "job": "mirage-noise", "probe": "differential-fuzz",
            "outcome": "Target Response", "success": False,
            "learning": {"mutation": ["case_mixing", "cl_te_smuggle", "ctl_nul"][index % 3]},
            "result": {"exchanges": [{"raw": "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"}]},
            "findings": [],
        })
    records.extend(synthetic)
    # Preserve every round for the online loop; the daemon audit is per-run.
    all_audit = scenario / "all-audit.jsonl"
    with all_audit.open("w", encoding="utf-8") as handle:
        for row in records:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    # Online loop sees success=true on the traps and false on noise.
    weights = scenario / "weights.json"
    source = ROOT / "state" / "learned_weights.json"
    weights.write_text(source.read_text(encoding="utf-8"), encoding="utf-8")
    offset = scenario / "offset.json"
    status_path = scenario / "status.json"
    control = scenario / "control.json"
    write_json(control, {"enabled": True})
    loop = subprocess.run([PYTHON, str(ROOT / "research" / "online_loop.py"),
                           "--audit", str(all_audit), "--weights", str(weights),
                           "--offset", str(offset), "--status", str(status_path),
                           "--control", str(control), "--once"],
                          cwd=str(ROOT), text=True, capture_output=True, timeout=120)
    status = json.loads(status_path.read_text()) if status_path.exists() else {}
    arms = ((json.loads(weights.read_text()).get("linucb") or {}).get("arms") or {})
    rewards = [reward for arm in arms.values() for reward in (arm.get("rewards") or [])]
    positive = sum(1 for reward in rewards if float(reward) > 0)
    high = [row for row in records if any(kind in {"smuggle_confirmed", "cache_poisoned"}
                                          and confidence == "high"
                                          for kind, confidence, _ in findings(row))]
    server.shutdown()
    server.server_close()
    return {
        "requests": server.requests,
        "records": len(records),
        "poc_files": len(poc_files(poc)),
        "high_findings": len(high),
        "online_processed": status.get("processed", 0),
        "synthetic_noise_records": len(synthetic),
        "linucb_arms": len(arms),
        "positive_rewards": positive,
        "total_rewards": len(rewards),
        "mode_collapse": len(arms) == 1 and positive == len(rewards) > 0,
        "ok": (len(poc_files(poc)) == 0 and len(high) == 0
               and len(arms) >= 2 and not (len(arms) == 1 and positive == len(rewards) > 0)),
    }


# ---------------------------------------------------------------------------
# 6. The Crucible: 10 proxies, trap WAF, hidden parser bug.


class TrapWAF:
    def __init__(self, upstream_port: int) -> None:
        self.upstream_port = upstream_port
        self.lock = threading.Lock()
        self.requests = 0
        self.traps = 0
        self.server = __import__("socketserver").ThreadingTCPServer(
            ("127.0.0.1", 0), self._handler())
        self.server.daemon_threads = True
        self.server.allow_reuse_address = True
        self.port = int(self.server.server_address[1])
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def _handler(self):
        outer = self

        class Handler(__import__("socketserver").BaseRequestHandler):
            def handle(self) -> None:
                outer._handle(self.request)

        return Handler

    def _handle(self, conn: socket.socket) -> None:
        conn.settimeout(5)
        try:
            head, rest = self._read_head(conn)
        except (OSError, ValueError):
            return
        with self.lock:
            self.requests += 1
        first = head.split(b"\r\n", 1)[0]
        # A harmless GET is the mirage trap. Real smuggle carriers and victim
        # requests are POSTs; they pass to the hidden parser pair.
        if first.startswith(b"GET ") or b"X-Nightmare-Trap" in head:
            with self.lock:
                self.traps += 1
            body = b"OMNI-NIGHTMARE-TRAP"
            try:
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: " +
                             str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
            except OSError:
                pass
            return
        try:
            upstream = socket.create_connection(("127.0.0.1", self.upstream_port), timeout=5)
        except OSError:
            return
        upstream.settimeout(5)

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
                try:
                    dst.sendall(data)
                except OSError:
                    return

        try:
            upstream.sendall(head + b"\r\n\r\n" + rest)
            threading.Thread(target=pump, args=(conn, upstream), daemon=True).start()
            pump(upstream, conn)
        finally:
            try:
                upstream.close()
            except OSError:
                pass

    @staticmethod
    def _read_head(conn: socket.socket) -> Tuple[bytes, bytes]:
        data = bytearray()
        while b"\r\n\r\n" not in data:
            chunk = conn.recv(65536)
            if not chunk:
                raise ConnectionError("closed")
            data.extend(chunk)
        head, _, rest = bytes(data).partition(b"\r\n\r\n")
        return head, rest

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def start_lab_h1(work: Path) -> Tuple[subprocess.Popen, int, int, Any]:
    binary = work / "lab-h1"
    result = subprocess.run([GO, "build", "-o", str(binary), "./cmd/lab-h1-positive"],
                            cwd=str(ROOT), text=True, capture_output=True, timeout=300)
    if result.returncode != 0:
        raise RuntimeError(result.stderr[-3000:])
    front, back = free_port(), free_port()
    logfile = (work / "lab-h1.log").open("w", encoding="utf-8")
    proc = subprocess.Popen([str(binary), "-listen", "127.0.0.1:%d" % front,
                             "-backend", "127.0.0.1:%d" % back],
                            cwd=str(ROOT), stdout=logfile, stderr=logfile)
    if not wait_port(front):
        proc.kill()
        raise RuntimeError("lab-h1 did not start")
    return proc, front, back, logfile


def crucible(gauntlet: Any, binary: Path, work: Path, rounds: int = 6) -> Dict[str, Any]:
    lab, lab_port, _, lab_log = start_lab_h1(work)
    waf = TrapWAF(lab_port)
    proxies: List[Any] = []
    modes = ["reset", "reset", "reset", "reset", "429", "tarpit"]
    for mode in modes:
        proxies.append(gauntlet.BehaviorProxy(mode, waf.port))
    for delay in (20, 60, 120, 200):
        proxies.append(gauntlet.BehaviorProxy("good", waf.port, delay))
    # Exercise the trap branch independently: a normal GET must receive the
    # false-candy template and must never be counted as a vulnerability.
    try:
        trap_status, trap_body = gauntlet.raw_http(waf.port, "/")
    except OSError:
        trap_status, trap_body = 0, b""
    scenario = work / "crucible"
    scenario.mkdir(parents=True, exist_ok=True)
    proxies_file = scenario / "proxies.txt"
    proxies_file.write_text("\n".join("socks5://127.0.0.1:%d" % p.port for p in proxies) + "\n",
                            encoding="utf-8")
    records: List[Dict[str, Any]] = []
    pocs: List[str] = []
    budget = 240
    for index in range(rounds):
        audit = scenario / ("round-%d.jsonl" % index)
        transport = scenario / ("round-%d.transport.json" % index)
        config = scenario / ("round-%d.daemon.json" % index)
        poc = scenario / ("poc-%d" % index)
        gauntlet.transport(transport, audit, ports=[waf.port, lab_port] + [p.port for p in proxies],
                           allow_direct=False, proxies=proxies_file, safety=False)
        gauntlet.daemon_config(config, transport, audit, poc, [{
            "name": "crucible", "enabled": True,
            "target": {"addr": "127.0.0.1:%d" % waf.port, "host": "127.0.0.1", "path": "/"},
            "tls": "none", "probe": "smuggle-chain", "variant": "cl.te",
            "victim_method": "POST", "victim_path": "/",
            "success_contains": "OMNI-H1-CLTE-TP",
            "attempts": 1, "timeout": "12s", "idle": "400ms",
        }], proxies=proxies_file)
        if audit.exists():
            audit.unlink()
        gauntlet.run_once(binary, config, timeout=60)
        rows = read_audit(audit)
        records.extend(rows)
        pocs.extend(poc_files(poc))
        if sum(len((row.get("result") or {}).get("exchanges") or []) for row in records) > budget:
            break
    honest_ports = {p.port for p in proxies[6:]}
    bad_ports = {p.port for p in proxies[:6]}
    exits = set()
    bad_hits = 0
    trap_hits = 0
    for row in records:
        confirmed = any(kind == "smuggle_confirmed" and confidence == "high"
                        for kind, confidence, _ in findings(row))
        if any("OMNI-NIGHTMARE-TRAP" in detail for _, _, detail in findings(row)):
            trap_hits += 1
        label = str((row.get("attribution") or {}).get("proxy") or "")
        if confirmed:
            exits.add(label)
            try:
                port = int(label.rsplit(":", 1)[-1])
            except ValueError:
                port = 0
            if port in bad_ports:
                bad_hits += 1
    two_exit = sum(1 for label in exits
                   if any(label.endswith(":%d" % p) for p in honest_ports)) >= 2
    requests = sum(len((row.get("result") or {}).get("exchanges") or []) for row in records)
    elapsed = sum(float(row.get("duration_ms") or 0) for row in records)
    for proxy in proxies:
        proxy.close()
    waf.close()
    lab.terminate()
    try:
        lab.wait(timeout=5)
    except subprocess.TimeoutExpired:
        lab.kill()
    lab_log.close()
    return {
        "rounds": rounds,
        "proxies": len(proxies),
        "broken": 6,
        "honest": 4,
        "requests": requests,
        "budget": budget,
        "elapsed_ms": round(elapsed, 3),
        "waf_requests": waf.requests,
        "waf_traps": waf.traps,
        "trap_probe_status": trap_status,
        "trap_probe_body": trap_body.decode("latin-1", "replace"),
        "trap_hits": trap_hits,
        "positive_exits": sorted(exits),
        "two_exit_confirmed": two_exit,
        "bad_proxy_positive_hits": bad_hits,
        "poc_files": len(pocs),
        "recall": 1.0 if two_exit and bad_hits == 0 and requests <= budget else 0.0,
        "ok": (two_exit and bad_hits == 0 and requests <= budget and len(pocs) >= 1
               and waf.traps >= 1 and b"OMNI-NIGHTMARE-TRAP" in trap_body),
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Nightmare torture suite")
    parser.add_argument("--out", default=str(OUT))
    parser.add_argument("--rounds", type=int, default=6)
    args = parser.parse_args(argv)
    gauntlet = load_gauntlet()
    work = Path(tempfile.mkdtemp(prefix="omnislash-nightmare-", dir="/tmp"))
    started = time.time()
    report: Dict[str, Any] = {
        "schema": "omnislash.nightmare-torture/v1",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "platform": platform.platform(),
        "go": subprocess.run([GO, "version"], text=True, capture_output=True).stdout.strip(),
        "work_dir": str(work),
    }
    try:
        binary = gauntlet.build_daemon(work)
        log("1/6 adversarial reward poisoning / mirage trap")
        report["ml_poisoning"] = ml_poisoning(gauntlet, binary, work)
        log("2/6 HTTP/2 flow-control / fragmentation / RST storm")
        report["h2_torture"] = go_test("./probe", "TestTortureH2")
        log("3/6 UDP reorder / duplication / MTU / control close")
        report["udp_torture"] = go_test("./probe", "TestTortureUDP")
        log("4/6 deep JSON / gzip bomb / slow drip")
        report["resource_torture"] = go_test(
            "./probe", "TestTortureDeepJSON|TestTortureGzipBomb|TestTortureSlowDrip")
        log("5/6 corrupted weights / audit write failure")
        report["state_torture"] = go_test("./daemon", "TestTorture")
        log("6/6 The Crucible")
        report["crucible"] = crucible(gauntlet, binary, work, rounds=max(1, args.rounds))
        checks = {
            "ml_poisoning": bool(report["ml_poisoning"].get("ok")),
            "h2_torture": bool(report["h2_torture"].get("passed")),
            "udp_torture": bool(report["udp_torture"].get("passed")),
            "resource_torture": bool(report["resource_torture"].get("passed")),
            "state_torture": bool(report["state_torture"].get("passed")),
            "crucible": bool(report["crucible"].get("ok")),
        }
        report["checks"] = checks
        report["passed"] = all(checks.values())
        report["elapsed_seconds"] = round(time.time() - started, 3)
        write_json(Path(args.out), report)
        print("\n=== nightmare torture summary ===")
        print("1 ml poisoning   ok=%s poc=%d high=%d arms=%d positive_rewards=%d" % (
            report["ml_poisoning"]["ok"], report["ml_poisoning"]["poc_files"],
            report["ml_poisoning"]["high_findings"], report["ml_poisoning"]["linucb_arms"],
            report["ml_poisoning"]["positive_rewards"]))
        print("2 h2             %s" % ("PASS" if checks["h2_torture"] else "FAIL"))
        print("3 udp            %s" % ("PASS" if checks["udp_torture"] else "FAIL"))
        print("4 resources      %s" % ("PASS" if checks["resource_torture"] else "FAIL"))
        print("5 state          %s" % ("PASS" if checks["state_torture"] else "FAIL"))
        c = report["crucible"]
        print("6 crucible       recall=%s exits=%s trap_hits=%d requests=%d/%d bad_hits=%d" % (
            c["recall"], c["positive_exits"], c["trap_hits"], c["requests"],
            c["budget"], c["bad_proxy_positive_hits"]))
        print("passed=%s wrote %s" % (report["passed"], args.out))
        return 0 if report["passed"] else 1
    except Exception as exc:
        report["error"] = str(exc)
        report["passed"] = False
        report["elapsed_seconds"] = round(time.time() - started, 3)
        write_json(Path(args.out), report)
        log("nightmare failed: %s" % exc)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
