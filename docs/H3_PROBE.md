# HTTP/3 frame-level probe (stage 1)

Scope: real QUIC handshake and a byte-exact HTTP/3 frame probe. QPACK is
**static-table only**: the client SETTINGS advertises
`SETTINGS_QPACK_MAX_TABLE_CAPACITY=0` and `SETTINGS_QPACK_BLOCKED_STREAMS=0`.
There is no dynamic table, eviction or blocked-stream handling at this stage.

## Transport policy

- `Session.ListenPacket` / `Dialer.ListenPacket` pins one SOCKS5 UDP ASSOCIATE
  and scope-checks the target; the probe never opens a raw UDP socket in the
  production path.
- `probe.NewQUICConfig()` keeps `InitialPacketSize=1200` and
  `DisablePathMTUDiscovery=true` so a relay that drops ICMP cannot black-hole a
  larger first flight.
- TLS uses the `bogdanfinn/utls` QUIC fork with ALPN `h3`.

## Probe FSM

`H3DifferentialProbe` runs:

```
baseline (GET)  ->  candidate (mutated HEADERS/DATA)  ->  victim (GET + nonce)
```

The candidate carries a unique `x-omni-h3-candidate` canary. The victim carries
a different `x-omni-h3-victim` nonce and never sends the candidate canary. A
finding requires cross-stream evidence:

- the victim response contains the candidate canary, or
- the candidate response contains the victim nonce, or
- more than one HEADERS block appears on one stream.

A candidate `400/403/429/501` with a clean victim is `target_rejected`, not a
desync. A stream reset or connection close caused by a frame-order violation is
also not a finding; the probe reconnects before the next case.

Default mutation cases: duplicate `content-length`, `transfer-encoding`,
`connection`, duplicate `:path`, DATA-before-HEADERS, CRLF in a header value,
and a body shorter than the declared length.

## Local stand

```bash
# Caddy H3 front-end -> HTTP/1.1 origin that records raw bytes
bash lab/run-h3-stand.sh

# keep the containers for manual inspection
bash lab/run-h3-stand.sh --keep
bash lab/run-h3-stand.sh --down
```

Origin raw bytes land in `runs/h3-stand/raw.log`; the probe result is
`runs/h3-stand/probe.json`. The Caddy site uses `tls internal`; the probe runs
with `-insecure` for the lab only.

## Opt-in UDP proxy matrix

Not part of CI. It verifies SOCKS5 UDP ASSOCIATE and a real 1200-byte Initial
through external proxies:

```bash
SOCKS5_UDP_PROXIES="socks5://u:p@host:1080 socks5://host:1080" \
  UDP_TARGET=cloudflare.com:443 \
  lab/udp_proxy_matrix.sh
```

Results are one JSON line per proxy in `runs/udp-proxy-matrix-*.jsonl`.

## Tests

`go test ./probe -run TestH3` covers:

- QUIC handshake over a loopback PacketConn,
- static-only QPACK SETTINGS observed by the server,
- baseline/candidate/victim with a clean victim (`NO_EFFECT`),
- canary leak across streams (one high-confidence finding),
- front-end rejection that must not become a desync finding.

## Non-goals (stage 1)

- No QPACK dynamic table, eviction or blocked streams.
- No claim of a vulnerability or HackerOne report from a frame anomaly.
- No H3 scheduling/priority work.
