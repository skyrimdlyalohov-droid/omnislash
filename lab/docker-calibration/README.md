# Docker calibration polygon

Local-only, deliberately misconfigured stands used to collect real telemetry
for the OmniSlash math/ML core. Nothing here is imported by the production
daemon, and no production Go/Python core file is changed by this directory.

## Stands

| Port | Service | Purpose |
|---:|---|---|
| 18081 | `haproxy-gunicorn` | HAProxy L4 edge -> lab CL/TE adapter -> real Gunicorn. Exercises `smuggle-chain` CL.TE recall and W2/CUSUM timing. |
| 18082 | `nginx-cache-node` | Nginx `proxy_cache` ignores `X-Forwarded-Host`; Node origin reflects it. Exercises `cache-poison` and unkeyed-header recall. |
| 18083 | `envoy-h2-h1` | Envoy TLS HTTP/2 ingress -> Node HTTP/1.1 origin. Exercises H2 race/timing telemetry; modern Envoy blocks H2.CL by design. |
| 18084 | `clean-caddy` | Caddy control negative with no cache, no smuggling surface, no race. |

## Start / stop

```bash
docker compose -f lab/docker-calibration/docker-compose.yml up -d --build
docker compose -f lab/docker-calibration/docker-compose.yml down -v
```

All host ports are bound to `127.0.0.1`. The compose network has IP masquerade
disabled, so containers can talk to each other and to the host but cannot reach
the internet. (`internal: true` was not used because Docker does not publish
ports on internal networks.)

## Calibration run

```bash
python3 scripts/calibrate_docker_lab.py
```

The script builds `omnislash` (`daemon` subcommand) and `cmd/bench-faultproxy`, runs every stand in a
clean loopback pass and a jitter/loss pass, trains a temporary model from the
collected audit corpus with `research/train_corpus.py`, and writes
`docs/docker_calibration_latest.json`.

## Honest boundaries

* The HAProxy stand keeps a real HAProxy in the path, but the CL/TE divergence
  is produced by the lab adapter (`relay.py`): HAProxy is L4, the adapter parses
  with Content-Length, and real Gunicorn parses with Transfer-Encoding. A
  modern HAProxy in HTTP mode normalizes the ambiguity and would not desync.
* The Nginx stand is a genuine unkeyed-header cache configuration.
* The Envoy stand uses a real TLS H2 ingress; Envoy validates H2 content-length
  and refuses H2.CL, so the report records `h2_cl_confirmed=0` and relies on the
  real downstream H2 race (`race_success`) plus flow/timing findings for its
  recall. This is a measurement, not a claim that Envoy is exploitable.
* The labs are for telemetry/calibration only. Do not expose them publicly and
  do not reuse these configs in production.
