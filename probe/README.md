# probe

Attack modules that run on top of an omnislash connection.

The split is deliberate: **omnislash owns the socket, the probes own the
logic**. A probe receives an already dialed `net.Conn`, usually from a pinned
`Session`, writes bytes with `conn.Write` and reads with its own
`bufio.Reader`. No probe calls `net.Dial`, `net/http` or `http.Client`, so a
probe can neither leak the host IP nor split an experiment across two exit
addresses.

```go
type Probe interface {
	Name() string
	Execute(ctx context.Context, target Target, conn net.Conn) (*Result, error)
}
```

`Result` always contains the evidence, not just a verdict:

| Field | Meaning |
| --- | --- |
| `Attribution` | proxy label and its validated egress IP, resolved from the conn itself |
| `Exchanges` | every byte written, in one entry per `conn.Write` |
| `Responses` | parsed status/headers/body plus the exact raw bytes consumed |
| `Payloads` | the individual requests inside a burst (a burst is often one write) |
| `Burst` | how the batch was emitted: requests, bytes, writes, mode |
| `Findings` | heuristics with an explicit `low`/`medium`/`high` confidence |

## Modules

| Module | Type | Technique |
| --- | --- | --- |
| Smuggling & desync | `SmugglingProbe` | `cl.te`, `te.cl`, `te.te`, `h2.downgrade`; one variant per connection |
| Smuggling confirmation | `SmuggleChainProbe` | plants a CL.TE prefix on one socket, sends the victim on the next (front-end closes clients, back-end connection stays poisoned) |
| Race H1 | `RaceProbe` | single-packet attack: `single_write`, `writev`, `last_byte` |
| Race H2 | `H2RaceProbe` | last-frame synchronization: all HEADERS first, all END_STREAM DATA in one write |
| H2 request tunnelling | `H2TunnelProbe` | CRLF in `:path`; front-end over-reads the tunnelled HTTP/1.1 response; cache poisoning verified with a normal GET |
| WAF bypass / fuzzing | `GadgetProbe` + `Gadgets()` | duplicate and obfuscated framing headers, one gadget per rotated session |
| Cache poisoning | `CachePoisonProbe` | poisoner then victim on one connection (cache stickiness) |
| Rate-limit bypass | `RaceProbe` + `Runner.Fanout` | synchronized bursts in parallel across pool IPs |
| WebSocket handshake | `WebSocketProbe` | documented `ErrNotImplemented` stub, see below |

### Library substitutions

Three libraries named in the original design are not usable as Go packages, so
the logic lives in this package instead of behind a fake import:

* `github.com/DonatoReis/racey` does not exist publicly. The single-packet
  logic is `sendBurst` in `race.go`: it is ~100 lines and has to know about
  TLS records anyway (`writev` on a `tls.Conn` degrades into one record per
  buffer, which reintroduces the gap the attack removes).
* `github.com/nxenon/h2spacex` is a Python package. `h2race.go` implements the
  same last-frame synchronization with `golang.org/x/net/http2` and `hpack`,
  writing frames directly to the provided conn.
* `github.com/httpsuite/smugglefuzz` does not exist. `gadgets.go` carries a
  small hand-written table of documented parser disagreements. It is a table,
  not a scraped corpus, so every entry can be explained in a report.

`github.com/projectdiscovery/rawhttp` *is* used, but only as a byte renderer:
`render` hands it a `bytes.Buffer`, never the socket. rawhttp preserves header
order, casing, duplicates and whitespace, which `net/http` cannot.

### WebSocket

`gorilla/websocket` performs its own handshake on a connection it dials, so it
cannot adopt a socket that omnislash already owns. Calling it here would either
open a second connection (a different exit IP) or duplicate the handshake. The
compliant path is: render the upgrade request with `render`, write it, read the
`101` with the package reader, then parse frames (`FIN`/opcode/mask/length)
directly. That parser needs its own fixtures for masking, fragmentation and
control frames, so the module ships as an explicit `ErrNotImplemented` rather
than a broken imitation.

## Running

```bash
go run ./examples/probe -probe race   -target api.ipify.org:443 -host api.ipify.org -path '/?format=json' -count 10
go run ./examples/probe -probe smuggle -target example.test:443 -host example.test -path /
go run ./examples/probe -probe h2race  -target example.test:443 -host example.test
go run ./examples/probe -probe gadgets -target example.test:443 -host example.test
```

Every run goes through `Runner`, which creates a pinned session, dials exactly
one connection, executes the probe and closes both. `Runner.Rotate` runs one
probe per fresh session (gadget rotation); `Runner.Fanout` runs the same probe
on independent sessions in parallel (rate-limit bypass across IPs).

Only use these probes against systems you are authorized to test.

## Multi-connection probes

`SmuggleChainProbe` needs two sockets: a front-end can close every client
connection while keeping its back-end socket alive, so the desync planted on
one connection is delivered to the next. It implements `MultiConnProbe` and
receives a `ConnSource` instead of dialing:

```go
type ConnSource interface {
	Dial(ctx context.Context) (net.Conn, error)
}
```

`Runner` builds the source from one pinned `Session`, so all sockets in the
experiment share one proxy and one exit IP. The probe closes what it opens;
`Runner` closes anything left behind. `Execute` on a `MultiConnProbe` returns
`ErrMultiConn` instead of silently falling back to one socket.

## HTTP/2 request tunnelling and cache poisoning

`H2TunnelProbe` targets a front-end that accepts HTTP/2 but downgrades to
HTTP/1.1 without sanitizing the `:path` pseudo-header. A CRLF inside `:path`
ends the outer request early and makes the back-end parse a second request the
front-end never saw:

```
:path = / HTTP/1.1\r\nHost: lab\r\n\r\nGET /resources?<script>... HTTP/1.1\r\nHost: lab\r\nX: x
```

The probe sends it as a `HEAD` request. The main response carries the home
page's `Content-Length`, but the front-end forwards that many bytes from the
back-end stream, so the tunnelled HTTP/1.1 response lands in the first
response body. The tunnel includes the reflected `/resources` gadget plus
large static responses for padding, which keeps `:path` short enough for the
front-end while still exceeding the main `Content-Length`.

The last step is a normal `GET` of the poisoned path. The probe requires the
marker in that cached body and reports `cache_poisoned`; `h2_tunnel_confirmed`
is reported when the raw tunnelled response is visible in the HEAD body. All
frames are written with `x/net/http2` and parsed directly, so a HEAD response
with an unexpected DATA frame is preserved instead of rejected by a client
library's Content-Length validation.

The daemon job is in `examples/daemon/daemon-cache-tunnel.json`; the same
marker plus `success_finding: "cache_poisoned"` means the job only succeeds
after the cache verification, not merely after sending the payload.

The daemon (`omnislash daemon` in `cmd/omnislash`) schedules these probes from JSON and is
demonstrated on the PortSwigger CL.TE lab in `examples/daemon/`.
