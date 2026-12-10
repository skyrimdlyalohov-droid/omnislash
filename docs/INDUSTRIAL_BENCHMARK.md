# Industrial benchmark — first run

Date: 2026-12-10. Host: Linux, 12th Gen Intel i5-12450H, Go 1.27.4.

External corpora live in `benchdata/external/` and are **gitignored**. Reproduce
with `bash scripts/fetch_bench_corpora.sh`, then
`go test ./probe -run TestExternalCorpusRobustness -v`.

## 1. Corpora

| Corpus | Source | Commit | Cases |
|---|---|---|---|
| h2spec | github.com/summerwind/h2spec | `af83a65` | 204 RFC test cases |
| QIFS | github.com/qpackers/qifs | `da52cd9` | 7 QIF files, 20,685 header fields |
| T-Reqs | github.com/bahruzjabiyev/t-reqs | `b90f97e` | 3 grammar/example payloads |
| smuggler | github.com/defparam/smuggler | `2be871e` | 62 mutations, 31 literal gadgets |
| http2smugl | github.com/neex/http2smugl | `ccdf772` | 27 variants |
| GoTestWAF | github.com/wallarm/gotestwaf | `5daeba0` | 208 payloads |
| WAFFLED | github.com/sa-akhavani/waffled | `ba3ad9b` | 50 publicwww study lines |

Parser/encoder run: 292 payloads through `obfuscation.ParseRequestAST`, 50
through `GrammarCEGISSynthesizer`, 20,685 QPACK encode/decode round-trips.
Result: **0 panics, 0 hangs**.

## 2. Metrics

| Block | TP | FP | TN | FN | Precision | Recall | FPR | Latency |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| 1. RFC/grammar corpora | — | — | — | — | — | — | — | 0 panics/hangs |
| 2. H1/H2/H3 scenarios | 8 | 0 | 29 | 0 | 100% | 100% | 0.0% | H1 p95 305.35 ms; H3 vuln 213 ms; H3 safe 713 ms |
| 3. Docker matrix | — | 0 | 3 | — | — | — | 0.0% | p95 ≈ 323 ms |
| 4. Dynamic/fault | — | 0 | 2 | — | — | — | 0.0% | dynamic/fault jobs low-only |
| 5. Bench/soak | — | — | — | — | — | — | — | p50 7.25 / p95 12.62 / p99 15.38 / p99.9 18.86 ms |

Reproduce Block 2 with `bash scripts/run_h1_matrix.sh` after
`docker compose -f sandbox/docker-compose.stacks.yml up -d`.

Block 2 detail:

Positive controls (all real sockets, no mocks):

- H1: `TestH1PositiveControlCLTE`, `TestH1PositiveControlTECL` — real TCP
  front-end/back-end pair with a CL/TE disagreement = 2 TP.
- H2: `TestH2CLPositiveControl`, `TestH2TEPositiveControl`,
  `TestH2CRLFPositiveControl` — real TLS H2 front-end → raw H1 origin = 3 TP.
- H3: Caddy/vulnerable translator stand = 3 TP
  (`h3_cl_desync` POST, `h3_cl_desync` GET, `h3_te_desync`).

Negative controls:

- 18 H1 jobs (Nginx/HAProxy/Envoy × CL.TE/TE.CL/TE.TE × GET/POST) = 18 TN,
  0 high/medium.
- Caddy H3 (3 vectors) = 3 TN.
- Envoy h2c upgrade = 1 TN (`h2c_upgrade_error` low).
- Safe H2.CL control (mismatched CL rejected with 400) = 1 TN.
- Docker matrix = 3 TN; dynamic origin = 1 TN; TCP fault proxy = 1 TN;
  H3 UDP fault wrapper = 1 TN.

Block 3 detail: `lab/run-incubator.sh` on Nginx/HAProxy/Envoy + Python/Node
backends; 3 differential-fuzz jobs, only `jitter_iqr`/`target_rejected` low,
0 high.

Block 4 detail: real dynamic origin (CSRF/nonce, ±500-byte HTML, 302,
200 `application/json` error) = 1 TN; Go TCP fault proxy (50–300 ms jitter,
3% loss/RST) = 1 TN, only `jitter_gate_error` low. UDP fault wrapper
(`TestH3CLProbeUDPFaultsNoFalsePositive`: 3% loss, 50–200 ms jitter) = 1 TN,
no `h3_cl_desync`/`h3_cl_victim_lost`.

Block 5 detail: `go test -bench=. -benchmem ./...`:
`BenchmarkCUSUMAndHInfHotPath` 11.49 ns/op, **0 B/op, 0 allocs/op**;
`BenchmarkMetaML` 371.8 ns/op, 1 alloc/op. Soak:
126,694 requests, 2,110.73 rps, 0 errors, goroutines 9→9, fds 9→9,
RSS 23.0→28.1 MiB.

## 3. FP/FN analysis

Executed subset: **0 FP, 0 FN**. Every deviation stayed at low confidence:

- `smuggle_chain_unconfirmed` (18 H1 negative jobs): the marker never appeared;
  the probe correctly did not promote it.
- `jitter_iqr` + `target_rejected` (3 differential jobs): timing/status noise on
  normalizing proxies, low only.
- `h2c_upgrade_error` (Envoy): h2c upgrade unsupported by this config, low only.
- `jitter_gate_error` (fault proxy): injected faults, low only.

H3 TP raw bytes are in `docs/oracle-dumps/` and the local
`runs/h3-stand/vuln-raw.log` (gitignored). The detector is
`probe/h3_cl_probe.go` (`runH3CLVector`, `classifyH3Burst`).

## 4. State overwrite

Culprit: `start.sh:122` invoked `lab/calibrate-brain.sh`, which ran
`research/train_corpus.py --runs runs`; that ingested 124 historical audit
files (3,164 examples) and rewrote `state/learned_weights.json` as 146/680.

Fixed in `a2fa5db`:

- `lab/calibrate-brain.sh` defaults to an empty temporary runs dir;
  `CALIBRATE_RUNS=/path` is the explicit opt-in.
- `start.sh` skips calibration when weights exist (`FORCE_CALIBRATE=1`
  overrides).
- A bare `research/train_corpus.py` also uses an empty temp dir.
- `CalibrationGuardTests` enforce both defaults.

Verified: `sha256sum state/learned_weights.json` is unchanged across
`go test ./...` and the research unittest suite; weights remain 50/300.

## 5. Coverage gaps

- H1/H2 positive controls use minimal real Go servers, not Nginx/Envoy
  vulnerable configs. They prove the detectors, not product-specific bugs.
- H2 over Envoy h2c returned an upgrade error; the positive control uses a
  dedicated TLS H2 server.
- Apache httpd, Caddy H1 and Gunicorn were not added to the Docker matrix.
- `tc netem` needs root; a Go TCP fault proxy and an in-process UDP wrapper
  were used instead.
- Block 1 corpora are used for parser/encoder robustness, not full differential
  execution against live servers.
- Caddy H3 safe probe is now ~713 ms (was ~10.2 s) after the 250 ms candidate
  residual deadline; the vulnerable control finishes in ~213 ms.
