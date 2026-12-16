# Transport audit — 2026-12-10

All checks used real sockets. The local SOCKS5 relay was `brook socks5`
(TCP CONNECT + RFC 1928 UDP ASSOCIATE). Lab targets: Nginx 18080, H1 CL.TE
positive 18090, TLS H2 positive 18443, H3 vulnerable translator 9443.

## 1. Proxy pool

| File | Entries | TCP CONNECT OK | UDP ASSOCIATE OK |
|---|---:|---:|---:|
| `proxies.txt` | 265 | 13 | 0 |
| `proxies_new.txt` | 76 | 8 | 0 |
| `docs/vkvideo-bugbounty/recon/proxies.checked.txt` | 14 | 2 | 0 |
| `proxies.example.txt` | 4 | not audited | not audited |
| `runs/active/proxies-live.txt` | 68 | not audited | not audited |

`cmd/proxy-audit` used `example.com:80` for TCP and a DNS query to
`1.1.1.1:53` for UDP. The current lists are HTTP proxies, so **UDP ASSOCIATE
is 0/355**; H3 needs a dedicated SOCKS5 UDP-capable pool.

Configs:

- `config.json`: `allow_direct=false`, `trust_tier=strict`, `global_rps=1`,
  `per_host_min_interval=400ms`, but scope contains `mt.avito.ru`,
  `pro32.avito.ru`, `crypto.com` — **not an authorized scope for this audit**.
- `examples/daemon/config.active-research.json`: `allow_direct=false`,
  `trust_tier=strict`, scope `replace.with.authorized.example`,
  `resolve_locally=false`.
- `examples/daemon/config.lab.json`, `lab/omnislash/config.json`: lab-only,
  `allow_direct=true`, private 127.0.0.1 scope.

## 2. End-to-end through a pinned SOCKS5

H1 `smuggle-chain` through `omnislash daemon` (one pinned session):

```json
{"job":"audit-h1-positive","target":"127.0.0.1:18090","probe":"smuggle-chain",
 "tls":"none","success":true,"duration_ms":801.132,
 "attribution":{"proxy":"socks5://127.0.0.1:1080","verified":true},
 "findings":[{"kind":"smuggle_confirmed","confidence":"high",
              "detail":"response 2 contained \"OMNI-H1-CLTE-TP\" after a cl.te chain"}],
 "outcome":"Target Response"}
```

PoC: `benchdata/run/poc/audit-h1-positive_*.http` (raw `Content-Length: 6` +
`Transfer-Encoding: chunked` + `0\r\n\r\nG`).

H2 `h2-cl` through `omnislash daemon`:

```json
{"job":"audit-h2-cl","target":"127.0.0.1:18443","probe":"h2-cl","tls":"h2",
 "success":true,"duration_ms":0.641,
 "attribution":{"proxy":"socks5://127.0.0.1:1080","verified":true},
 "findings":[{"kind":"h2_cl_confirmed","confidence":"high",
              "detail":"marker \"OMNI-H2-CL-TP\" appeared in the poison stream response on attempt 1"}],
 "outcome":"Target Response"}
```

PoC: `benchdata/run/poc/audit-h2-cl_*.http` (binary H2 frames, finding header).

H3 `h3-cl` through the same SOCKS5 (`cmd/h3-probe -proxy`):

```json
{"probe":"h3-cl","duration_ms":216.2,
 "attribution":{"proxy":"socks5://127.0.0.1:1080","verified":true},
 "findings":[{"kind":"h3_cl_desync","confidence":"high"},
              {"kind":"h3_cl_desync","confidence":"high"},
              {"kind":"h3_te_desync","confidence":"high"}]}
```

## 3. Fail-closed

- Dead proxy, H3: `h3-probe: dial proxy: dial tcp 127.0.0.1:1080: connect: connection refused` (exit 1).
- Dead proxy, H2 daemon: `outcome=Proxy Failed`, `error=... no proxy available (1 total, 1 excluded)`.
- Empty pool, `allow_direct=false`: `error: daemon: proxies: ... proxy list is empty` (startup abort).
- Out-of-scope target: `error=probe: dial for payload: probe: dial example.com:80: scope: port 80 is not in allow_ports`, `outcome=Proxy Failed`; no dial.
- UDP control close: `TestUDPProxyConnFailsWhenControlCloses` PASS (`ErrUDPControlClosed`).

No direct fallback was observed in any case.

## 4. Goroutines and fds

One pinned Session, H1 + H2 + H3 concurrent through the local SOCKS5:

```json
{
  "before": {"fds": 7, "goroutines": 1},
  "during": {"fds": 9, "goroutines": 8},
  "after":  {"fds": 7, "goroutines": 1}
}
```

Peak `during` is the sampler maximum; after `Session.Close()` + 1 s the
transport returns to the pre-session baseline. No goroutine or fd leak.

## Update 2026-12-11 — integration gaps closed

The audit above found four wiring gaps; the following changed afterwards:

- `omnislash daemon` now runs `Validator.ValidateBatch` on file-loaded proxies in
  `strict` tier. A strict file pool without `scraper.validation` is refused at
  startup; a dead proxy is rejected before any job, as verified with
  `socks5://127.0.0.1:9` → `accepted=0 rejected=1` → `ErrNoProxies`.
- Probe responses now feed `Pool.RecordTargetStatus` from `probe.Runner` and
  the H3 path. A local 429 target produced
  `target cooling down after repeated blocks` and `WAF Blocked` in the audit.
- H3 pins a UDP-capable proxy explicitly (`Dialer.NewUDPSession`). In a mixed
  pool `socks5://127.0.0.1:1081` + `socks5+udp://127.0.0.1:1080` with
  round-robin strategy, the job ran on the UDP exit instead of skipping.
- `SniperTier` latency samples no longer include the whole validation wall
  time, and `DialSniperContext`/`AcquireSniper` are wired through
  `RunnerSet.Confirm` for high-confidence cross-exit confirmation.
- `Attribution.Verified` now requires an observed egress IP, so an unvalidated
  relay reports `verified:false` instead of claiming verification.

Local DNS resolution remains deliberate anti-rebinding behaviour; it is not a
leak-control knob.
