# OmniSlash — архитектурный обзор

OmniSlash — это безопасный Go/Python-пайплайн для авторизованного bug-bounty/recon контура: от OSINT-разведки до байт-точных проб, с fail-closed scope, лимитами, аудитом и защитой от deception/tarpit.

> Границы: только in-scope цели, `global_rps <= 4`, circuit breaker, JSONL audit без query/userinfo/body. Нет обхода honeypot/deception/canary/sandbox. Byte-exact probes (`probe/`) идут напрямую через `Dialer/Session`, минуя MITM.

## ASCII-схема потоков

```text
                         +---------------------------+
                         |   OSINT / Enrichment      |
                         | osint/engine.py           |
                         | crt.sh/OTX/Wayback/...    |
                         | Shodan/Censys/httpx/Caido |
                         +-------------+-------------+
                                       |
                                       v
                         targets_verified.json
                         (tech, cache_headers, baseline,
                          origin_ips, is_honeypot,
                          deception_risk, auth_context)
                                       |
                                       v
                         +-------------+-------------+
                         |        Planner            |
                         | osint/planner.py          |
                         | drop honeypot/high-risk   |
                         | map tech -> probe jobs    |
                         | generated_scope.allow_hosts|
                         +-------------+-------------+
                                       |
                                       v
                                jobs.json + scope
                                       |
          +----------------------------+----------------------------+
          |                                                         |
          v                                                         v
+---------+----------+                                   +----------+---------+
| Nuclei / Crawler   |                                   |   omnislashd       |
| (external recon)   |                                   | daemon + scheduler |
+---------+----------+                                   +----------+---------+
          |                                                         |
          | HTTP proxy                                              | byte-exact
          v                                                         v
+---------+----------+                                   +----------+---------+
| Caido (8080)       |                                   | probe/             |
| headless MITM      |                                   | smuggle-chain      |
| passive findings   |                                   | smuggle/h2race/... |
+---------+----------+                                   | Dialer/Session     |
          |                                              | (NO Caido MITM)    |
          | upstream                                     +----------+---------+
          v                                                         |
+---------+---------------------------+                             |
| OmniSlash Gateway (127.0.0.1:3128)  |<----------------------------+
| scope allowlist (fail-closed)       |   normal HTTP via gateway
| global 4 rps / rate limit           |
| circuit breaker [403,429,503]       |
| JSONL audit                         |
| DeceptionFilter (response-side)     |
| proxy_pin_header for Replay         |
+---------+---------------------------+
          |
          v
      Internet / In-scope target

          +-----------------------------------------------------------+
          | Local control plane: stats.listen / daemon control_addr   |
          | GET / embedded Web UI (web/index.html, //go:embed)         |
          | GET /api/dashboard; POST /api/scrape|calibrate|run|        |
          |                     /api/caido/push                        |
          | legacy JSON: /stats /healthz /readyz /status /experience   |
          +-----------------------------------------------------------+

          +-----------------------------------------------+
          | Post-processing                               |
          | nuclei.raw.jsonl -> osint/filter_nuclei.py    |
          | omnislashd-audit.jsonl -> caido_bridge.py    |
          | confirmed non-unverified -> Caido Replay/note |
          | summary.md / summary.json                     |
          +-----------------------------------------------+
```

## Ключевые модули

| Слой | Модуль | Назначение |
|---|---|---|
| L1-L4 Transport | `obfuscation/*`, `transport.go` | TLS fingerprint (uTLS), HTTP/2 consistency, behavioral timing; только в safety-gates |
| Admission/Pool | `admission.go`, `pool.go`, `dialer.go` | Проверка прокси, ротация, `latency_aware`, cooldown/ban |
| Safety | `scope.go`, `circuit.go`, `audit.go`, `gateway.go` | Fail-closed scope, 4 rps, breaker, JSONL audit |
| Deception defense | `deception.go` | Baseline calibration, synthetic 200/tarpit detection, quarantine `unverified` secrets/tokens/paths, cooldown/circuit reaction |
| OSINT | `osint/engine.py` | Discovery+enrichment+scoring, `is_honeypot/deception_risk`, tech/baseline/cache/origin/auth context |
| Planner | `osint/planner.py` | Отбор целей, tech->probe mapping, `jobs.json`, `generated_scope.allow_hosts` |
| Daemon/Probes | `cmd/omnislash` (`daemon`), `daemon/*`, `probe/*` | Byte-exact probes, pinned session, JSONL audit |
| Caido/Nuclei | `osint/caido_client.py`, `osint/filter_nuclei.py`, `osint/caido_bridge.py` | Recon chain, filtering, confirmed findings -> Replay |
| Orchestration | `lab/run-pipeline.sh`, `Makefile` | Единый цикл и артефакты `runs/<ts>_<target>/` |
| Control UI | `ui.go`, `web/web.go`, `web/index.html` | Встроенный SPA-дашборд на stats/control-порту, action API `/api/*`, legacy JSON без изменений |

## Пример сценария запуска

```bash
# 1) Полный пайплайн (in-scope домен)
make pipeline TARGET=example.com PIPELINE_ARGS="--skip-nuclei --caido-url http://127.0.0.1:8080/graphql"

# или напрямую
bash lab/run-pipeline.sh --target example.com \
  --httpx-json ./runs/httpx.json \
  --caido-auth ./runs/caido-export.json \
  --skip-nuclei

# 2) Артефакты
# runs/<timestamp>_example.com/
#   targets_verified.json
#   jobs.json
#   omnislash.config.json
#   omnislash-audit.jsonl
#   omnislashd-audit.jsonl
#   caido-bridge.json
#   summary.json / summary.md

# 3) Локальный E2E smoke (без интернета)
bash lab/e2e_smoke_test.sh
```

## Echelon 1 (Meta-Controller + Differential Radar)

| Модуль | Файл | Назначение |
|---|---|---|
| Thompson Sampling | `pool.go` (`strategy: "thompson"`) | Beta($\alpha,\beta$) выбор прокси по успехам/неудачам и latency stability penalty |
| NCD deception | `deception.go` | `NormalizedCompressionDistance` (zlib): dynamic tarpit `<0.25`, structural anomaly `>0.6` |
| Telemetry | `probe/telemetry.go` | Jitter-Gate IQR>25ms, 1D Kalman, cache-buster, pair order, last-byte sync/TTFB |
| Mutator | `probe/mutator.go` | Grammar mutations (control bytes, unpaired CR/LF, space before colon, CL/TE), `tech_stack_hash` |
| Differential fuzz | `probe/differential_fuzz.go`, `daemon/*` | `probe: "differential-fuzz"`, fresh conn per hypothesis, anti-contamination, early stop on `neighbor_shift` |
| Oracle | Go `probe/cegis_online.go` | Baseline/canary/poison/victim classification |
| Meta-controller | Go decision layer | Gittins index, Wald SPRT, Kelly allocation |
| Diff radar | `osint/diff_scanner.py` | `targets_verified.json` vs `state/targets_prev.json`, only new/changed |
| Verifier | Go attribution (`daemon/outcome.go`) | Per-proxy attribution and confidence |
| Notifier | `osint/notifier.py` | Telegram `OMNI_TG_TOKEN/OMNI_TG_CHAT_ID`, Caido Replay push on `confidence_score>=85` |
| Radar run | `lab/run-radar.sh`, `make radar` | Diff -> only-diff plan -> omnislashd -> verify -> notify |

```bash
# Echelon 1 radar
make radar TARGET=example.com RADAR_ARGS="--skip-notify"
```

## Echelon 2 (Zero-Marginal-Cost Incubator & Global Projection)

| Модуль | Файл | Назначение |
|---|---|---|
| Local stack matrix | `sandbox/docker-compose.stacks.yml` | Локальные связки `Nginx/Envoy/HAProxy -> Python/Node` для фаззинга без интернета |
| Incubator | `lab/run-incubator.sh`, `make incubate` | `omnislashd differential-fuzz` против `127.0.0.1`, `trust_tier: trusted`, узкий scope |
| Knowledge base | `research/knowledge_base.py`, `state/zero_day_vault.json` | Universal Keys: `raw_payload_b64`, `mutation_type`, `protocol_edge`, `tech_stack_hash` |
| Planner integration | `osint/planner.py` (offline only) | При совпадении `tech_stack_hash` ставит `raw-replay` Universal Key; без Python WAF/adaptive/learning решений |
| WAF inference | Go `obfuscation/grammar_cegis.go` | Grammar and profile decisions live in Go |
| Upgrade-desync | `probe/ws_grpc.go`, `daemon/*`, `osint/planner.py` | `probe: "upgrade-desync"` (WebSocket/gRPC/H2C upgrade), авто-активация по WS/gRPC/портам 8080/8443/9000 |

```bash
# Локальный инкубатор (нулевая стоимость)
make incubate INCUBATE_ARGS="--skip-docker"
```

## Echelon 3 (Two-Tier Pool, N×M Matrix, Layer Differential)

| Модуль | Файл | Назначение |
|---|---|---|
| Stratified pool | `proxy.go`, `pool.go`, `dialer.go` | `SniperTier` только при `http_parsing` admission, IQR `<20ms`, ≥3 latency samples и отсутствии бана за 1h; `InfantryTier` — весь остальной трафик; `AcquireSniper`/`DialSniperContext` не деградируют до Infantry |
| Tail-latency cut | `proxy.go`, `dialer.go` | rolling P90; для Infantry handshake обрывается на `max(1.5*P90, 300ms)`, Sniper не ограничивается этим потолком |
| Matrix scheduler | `daemon/matrix_scheduler.go` | `Targets × Proxies` fan-out, строгий `per_host_min_interval` 3s + гауссов джиттер, окно параллелизма на хост, AIMD: `+1` на чистый ответ, `floor(W/2)` и кулдаун на `429/403/503`/аномалию |
| Layer spectrometer / DDT / normalization | Go `obfuscation/grammar_cegis.go` | Маркеры слоёв, metadata DDT и normalization-проверки |

## Echelon 4 (State Reconstruction, Game Arbitrage, Minimal Artifacts)

| Модуль | Файл | Назначение |
|---|---|---|
| State graph / chain synthesis | Go `probe/smuggle_chain.go` | Chain construction |
| Weibull/Kelly scorer | Go decision layer | Impact/age/Kelly ranking |
| ddmin / MDL | Go probe helpers | Deterministic delta debugging |
| Minimal artifact | `osint/notifier.py`, `osint/caido_bridge.py` | External handoff utilities only; no Python engine decisions |

## Adaptive Probing (O(log2 N), Syndrome Decoding)

| Модуль | Файл | Назначение |
|---|---|---|
| Adaptive probing | Go `probe/runner.go` | Probe scheduling and budgets |
| Caido handoff | `osint/caido_bridge.py`, `osint/notifier.py` | External utilities only |
| Radar flow | `lab/run-radar.sh` | Diff -> planner -> `omnislash daemon`; все probe-запуски идут через `omnislashd`/`Dialer/Session` с обычными safety-инвариантами |

## Autonomous response-shape learning (no Docker)

| Модуль | Файл | Назначение |
|---|---|---|
| Response-shape primitives | `research/offline_primitives.py` | Offline-only shape/skeleton/tracker helpers used by the corpus trainers; Go owns runtime classification |
| Offline learning | `research/train_corpus.py`, `research/offline_primitives.py` | Deterministic warmup from `runs/*` and local simulations; no runtime loop |
| Online hot-reload | Go `daemon/online.go` | Reads `state/learned_weights.json` produced by the offline trainer; no Python worker |
| Parameter inference | Go decision layer | Gadget-path and boundary inference |
| Holdout | `research/train_corpus.py` | Deterministic per-host split; exact host/tech observations beat the global prior |
| Native calibration | `lab/calibrate-brain.sh`, `make calibrate`, `research/train_corpus.py` | Offline JSONL audits `runs/*` + local negative examples + H2→H1/CL.TE simulations; writes `state/learned_weights.json` |
| Dashboard telemetry | `ui.go`, `web/index.html` | `holdout_accuracy`/`examples` из весов, vault stacks/keys, findings journal с `confidence_score`/NCD, action API; online-панель показывает состояние файлов, а `/api/learning/feedback` больше не пишет веса — метки идут через офлайн `train_corpus` |
| Planner integration | `osint/planner.py` (offline only) | Vault universal-key replay only |

Curated `solution-derived` сиды остаются видимыми в `/experience` как
`seed_*`, но не являются источником для автономного вывода параметров. Во время
калибровки хосты lab instance попадают в holdout и не обучают модель на самом
себе; inference работает на tech-stack/глобальных признаках и локальных
симуляциях.

Расширенный цикл не требует Docker: вход — все аудиты `runs/*`, локальные
пары прокси+бэкенд на `127.0.0.1` (Go `net/http` + Python `http.server`),
контрастирующие примеры (успешный queue shift против parser-reject/clean
baseline) и явные негативы, включая WAF-stub Cloudflare/Akamai/AWS WAF/QRATOR/Nginx
и чистый шум. Разделение детерминировано по
хосту/lab ID и строго: хост из holdout не участвует в обучении. Число примеров
сохраняется в `state/learned_weights.json` как top-level `examples`, поэтому
дашборд показывает реальный объём выборки, а не только число ячеек;
точность — из `holdout.metrics.accuracy`.

## Embedded Web UI (локальный дашборд)

`web/index.html` — ванильный HTML/CSS/JS SPA, встраиваемый через `//go:embed`
(`web/web.go`) и регистрируемый `RegisterUI` (`ui.go`). Страница отдаётся на
`GET /` на `stats.listen` (по умолчанию `127.0.0.1:9090`) и на `control_addr`
демона, если он настроен. Legacy JSON `/stats`, `/healthz`, `/readyz`,
`/status`, `/experience` сохраняются.

| Маршрут | Назначение | Граница |
|---|---|---|
| `GET /api/dashboard` | pool (sniper/infantry/cooldown/avg IQR), brain (holdout accuracy, examples), vault (stacks/keys), scope, findings, status/experience | только локальный control-порт |
| `POST /api/scrape` | нативный scrape + hot-swap пула | `501`, если скрапер не подключён |
| `POST /api/calibrate` | `lab/calibrate-brain.sh`: калибровка Brain из `runs/*` + локальных примеров | без Docker; пишет `state/learned_weights.json` |
| `POST /api/caido/push` | отправка выбранных подтверждённых finding'ов через `osint/caido_bridge.py` | Caido URL только localhost по умолчанию (`OMNISLASH_CAIDO_HOSTS`), PAT через env `CAIDO_PAT` |
| `POST /api/run` | один scoped-запуск (`adaptive`, `h2-cl`, `smuggle-chain`, `raw-replay`) | fail-closed `scope.allow_hosts` + `Scope.CheckTarget`, иначе `403` |

В журнал попадают только подтверждённые (`*_confirmed`) и не-`unverified`
находки с `confidence_score`/NCD; записи с `unverified` отфильтровываются.
Quick Run валидирует хост по allowlist (включая `*.domain`) и резолвит/пинит
цель до запуска pinned-сессии. `make release` собирает `bin/omnislash` и
`bin/omnislash` (сабкоманды `serve`, `gateway`, `daemon`) со встроенным UI, поднимает сервис на эфемерном loopback-порту
и проверяет `GET /`, `/stats` и `/api/dashboard` перед остановкой.

## Что проверяется тестами

```bash
go test ./... -count=1
go vet ./...
python3 -m unittest discover -s osint -p "test_*.py"
python3 -m unittest discover -s research -p "test_*.py"
bash lab/e2e_smoke_test.sh
git diff --check
```

## Security boundaries

- **Fail-closed scope**: цели вне allowlist/CIDR/ports отклоняются.
- **Rate/circuit**: global 4 rps, stop statuses `[403,429,503]`, breaker cooldown.
- **Audit**: JSONL, без query/userinfo/body.
- **Deception defense**: детект/карантин/блокировка; секреты `unverified` не переиспользуются автоматически.
- **Probe integrity**: smuggling/desync/race идут через `Dialer/Session` без Caido MITM.
- **Control UI**: только локальный порт; Quick Run fail-closed по `scope.allow_hosts` + `Scope.CheckTarget`; Caido — localhost-only по умолчанию, PAT — через окружение дочернего процесса.
- **No evasion**: нет обхода honeypot/deception/canary/sandbox, нет out-of-scope сканирования.

## HTTP/3 (stage 1: frame-level, static QPACK)

| Модуль | Файл | Назначение |
|---|---|---|
| QUIC transport | `probe/quic_config.go`, `probe/h3_transport.go` | `Session.ListenPacket` + `quic-go-utls`, `InitialPacketSize=1200`, MTU discovery off |
| Frame probe | `probe/h3_probe.go` | baseline -> candidate -> victim на одном QUIC-соединении, canary в candidate, victim nonce, raw HEADERS/DATA |
| H3.CL probe | `probe/h3_cl_probe.go` | CL больше DATA, candidate-стрим без FIN, burst victim-стримов, сравнение victim с baseline; positive control в `sandbox/h3/vuln` |
| QPACK | `github.com/quic-go/qpack` | только static table, `SETTINGS_QPACK_MAX_TABLE_CAPACITY=0`, без dynamic table |
| Local stand | `sandbox/h3/`, `lab/run-h3-stand.sh` | Caddy H3 -> HTTP/1.1 origin с записью сырых байтов |
| Opt-in matrix | `lab/udp_proxy_matrix.sh`, `cmd/udp-probe` | SOCKS5 UDP ASSOCIATE + 1200-byte Initial через внешние прокси, вне CI |

## Guardrail

`scripts/check_no_python_runtime.sh` запускается в CI и падает, если Go/шелл/
Makefile ссылается на удалённый Python-движок или запускает Python-подпроцесс
вне двух разрешённых утилит: loopback `research/semantic_service.py` и внешний
`osint/caido_bridge.py`.
