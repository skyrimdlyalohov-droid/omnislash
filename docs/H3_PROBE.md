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

### H3.CL desync (`h3-cl` mode)

The differential probe above cannot see the classic H3.CL desync: its
`content-length-longer-than-body` case closes the candidate stream and waits
for the candidate response before sending a victim. A vulnerable translator
blocks waiting for the missing body, so the probe times out and reconnects; the
victim is then sent on a new connection. If the front-end returned 502 the case
is simply ignored, and if it blocked there is no finding at all.

`H3CLProbe` uses the real shape instead:

```
baseline victim (valid)  ->  clean candidate + control victim
                         ->  candidate HEADERS with CL=64 + DATA="short"
                             (stream kept open, no FIN)
                         ->  burst of valid victim streams
                         ->  read victim responses, then the candidate response
```

A finding requires a **valid victim** to differ from its baseline (status or
body), for example `200 -> 400 Bad Request` or a truncated body. A connection
error alone is not a confirmed desync. A clean-candidate control must leave the
victim identical, otherwise the probe reports `h3_control_unstable` and refuses
to claim anything.

The canary is deliberately not the detector: in H3.CL the victim is truncated
or answered with 400/404, and the candidate canary never reaches the victim
response.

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

The same compose file also starts a **positive control**:

- `vuln` is a deliberately broken H3 -> H1 translator (`sandbox/h3/vuln`) that
  forwards `Content-Length` verbatim and keeps one upstream TCP connection.
- `backend-vuln` records its raw H1 bytes in `runs/h3-stand/vuln-raw.log`.
- It listens on `127.0.0.1:9443/udp` next to safe Caddy on `8443`.

The script runs both:

```bash
bash lab/run-h3-stand.sh
```

Observed on the live stand:

```
safe Caddy  H3.CL: findings=0  (all four victims identical to baseline)
vuln        H3.CL: findings=1  h3_cl_desync: victim[3] 200 -> 400
```

The vulnerable origin log shows the glue directly:

```
GET /stand HTTP/1.1
...
Content-Length: 64

shortGET /stand HTTP/1.1
Host: localhost
User-Agent: omnislash
--- 62 bytes ---
-probe/1
...
```

### QUIC stream multiplexing and the victim burst

Candidate and victims are separate bidirectional QUIC streams. Caddy/Envoy may
route each stream through an upstream connection pool, so one victim is **not**
guaranteed to land on the same TCP socket as the candidate. `H3CLProbe` sends a
burst (`VictimBurst`, default 4) of valid victim streams immediately after the
candidate and flags the first one whose response deviates. The positive-control
run above hit `victim[3]`, which is exactly why a single victim is insufficient.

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
