# Free SOCKS5 pool and capability routing

## Refresh

```bash
bash scripts/refresh_free_socks5.sh
```

Sources (open GitHub lists):

- `TheSpeedX/PROXY-List` `socks5.txt`
- `monosans/proxy-list` `proxies/socks5.txt`
- `hookzof/socks5_list` `proxy.txt`
- `roosterkid/openproxylist` `SOCKS5_RAW.txt`
- `zloi-user/hideip.me` `socks5.txt`

Outputs (gitignored under `benchdata/free-socks5/`):

- `tcp_only.txt` — `socks5://` endpoints that passed TCP CONNECT only.
- `tcp_udp.txt` — `socks5+udp://` endpoints that passed TCP CONNECT and
  RFC 1928 UDP ASSOCIATE.

## One real run (2026-12-10)

- candidates after merge/dedupe: **6188**
- TCP CONNECT OK: **56**
- UDP ASSOCIATE OK: **2**
- both TCP and UDP: **1**
- `tcp_only.txt`: **55**
- `tcp_udp.txt`: **2**

Free proxies are unstable: a re-check of the two UDP endpoints a few seconds
later returned only one. Re-run the audit before a real batch.

## Routing

`omnislashd` reads the capability from the URL scheme:

- `socks5://...` — TCP-only; eligible for H1/H2.
- `socks5+udp://...` — TCP + UDP; eligible for H3.

If an `h3-cl` job runs against a pool with no `socks5+udp` proxy, the job is
recorded as:

```json
{"job":"h3-skip","success":false,
 "outcome":"Skipped (No UDP Proxy)",
 "error":"probe: no UDP-capable proxy in the pool",
 "attribution":{"verified":false}}
```

It does not increment proxy failures and does not train the model. H1/H2 jobs
continue on the TCP-only pool.

With a `socks5+udp://` proxy the same job runs:

```json
{"job":"h3-skip","success":true,"outcome":"Target Response",
 "attribution":{"proxy":"socks5+udp://127.0.0.1:1080","verified":true},
 "findings":[{"kind":"h3_cl_desync","confidence":"high"},
             {"kind":"h3_cl_desync","confidence":"high"},
             {"kind":"h3_te_desync","confidence":"high"}]}
```

The local `brook` SOCKS5 relay is used for the lab; public free SOCKS5 proxies
must be re-audited and are not a substitute for a paid, stable UDP pool.
