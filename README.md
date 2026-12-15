# Omnislash

**Платформа для управляемых и проверяемых исследований HTTP-десинхронизации.**

Omnislash — транспорт и каркас экспериментов для AppSec-исследований. Он даёт
автору пробы байт-точный, атрибутированный сокет, а каждое наблюдение превращает
в проверяемое доказательство. Цель: чтобы результат опыта можно было объяснить
разбором HTTP, а не утечкой реального IP, детерминированным `ClientHello` на Go
или молчаливой нормализацией запроса промежуточным прокси.

> **Только для авторизованного тестирования.** Используйте только на системах,
> которыми вы управляете или на которые имеете письменное разрешение. Если scope
> не ваш — не запускайте.

## Что это такое

Коротко: **omnislash владеет сокетом, пробы владеют логикой**.

- `Dialer` / `Session` выбирают один прокси **до** handshake и закрепляют его за
  экспериментом на время TTL. Один опыт = один выходной IP.
- `probe/` получает уже установленный `net.Conn`, сам пишет байты через
  `conn.Write` и сам читает ответ. Внутри проб нет `net.Dial`, `net/http` и
  `http.Client`.
- `omnislashd` планирует задания из JSON, выполняет попытки, пишет JSONL-аудит
  и (опционально) передаёт наблюдения в обучающий контур.
- `research/online_loop.py` читает аудит с сохранённого offset, обновляет веса и
  публикует кандидатов. Он не придумывает новые приёмы: только переставляет уже
  объявленные оператором варианты, мутации и длины.
- `omnislash serve` поднимает loopback CONNECT-прокси и дашборд. Он не является
  открытым прокси.

**Три инварианта:**

1. **Байты на проводе == байты, которые собрала проба.**
2. **Один опыт == один прокси == один атрибутированный выход.**
3. **Вердикт слабее доказательства:** сначала сырой обмен, потом классификация.

## Архитектура

```text
источники прокси
      │
      ▼
scrape → admission (CONNECT + TLS + эхо N байт / проверка конфликтующего фрейминга)
      │
      ▼
проверенный пул → Dialer → Session (один выход на TTL)
                              │
                     utls-handshake на уже
                     установленном proxy-соединении
                              │
                     сырой net.Conn → probe/
                              │
                     JSONL-аудит + Attribution
                              │
                     online_loop.py → веса / кандидаты
```

### Транспорт

| Компонент | Что делает |
|---|---|
| `Pool` | Держит прокси, проверяет их доступность, применяет strategy и cooldown. |
| `Dialer` | Создаёт `Session`, никогда не делает fallback на прямой dial. |
| `Session` | Один выбранный прокси на TTL; после истечения — `ErrSessionExpired`. |
| `Admission` | Отсекает прокси, которые буферизуют, переписывают фрейминг, роняют соединение или подменяют сертификат. |
| `Scope` | Fail-closed allowlist; проверка до обращения к прокси, локальное разрешение имён. |

Ключевые инварианты:

- `allow_direct: false` по умолчанию; в `trust_tier: strict` прямой выход запрещён.
- Прокси, который умер после CONNECT, даёт ошибку соединения, а не тихий прямой запрос.
- Адреса из scope проверяются локально; приватные и metadata-адреса запрещены.
- Fingerprint-профили (`chrome_133`, `safari_ios`, `okhttp`, …) задаются явно; неизвестное имя — ошибка конфигурации.

### Слой проб (`probe/`)

Проба получает `net.Conn`, поэтому она физически не может отправить части запроса
с разных IP. `rawhttp` рендерит строки запроса в `bytes.Buffer`, `x/net/http2` +
`hpack` кодируют кадры H2 — но сокет получает только сама проба.

`Result` хранит доказательства, а не только verdict:

| Поле | Смысл |
|---|---|
| `Attribution` | Метка прокси и проверенный exit IP, снятые с самого соединения. |
| `Exchanges` | Каждая запись `conn.Write` с байтами. |
| `Responses` | Статус/заголовки/тело и точные сырые байты ответа. |
| `Payloads` | Отдельные запросы внутри burst. |
| `Findings` | Эвристики с явной уверенностью `low` / `medium` / `high`. |

Основные модули:

| Модуль | Назначение |
|---|---|
| `SmugglingProbe` | `cl.te`, `te.cl`, `te.te`, `h2.downgrade`; один вариант на соединение. |
| `SmuggleChainProbe` | CL.TE-префикс на одном сокете, victim — на следующем. |
| `DifferentialFuzzProbe` | Парные замеры clean/mutated с jitter-gate и TTFB-остатками. |
| `RaceProbe` / `H2RaceProbe` | Синхронизация последнего байта / последнего кадра. |
| `H2TunnelProbe` | CRLF в `:path`, туннелирование HTTP/1.1 через H2. |
| `GadgetProbe`, `CachePoisonProbe` | Таблица расхождений парсеров и проверка отравления кэша. |
| `RawReplayProbe` | Воспроизведение байт-точного payload из base64/hex. |

Для multimode-проб `Runner` создаёт `ConnSource` из **одной** закреплённой сессии.

### Доказательства и безопасность

- **Fail-closed Scope**: проверка до dial и перед экспортом PoC (`daemon/poc.go` блокирует запись `.http` вне `allow_hosts`).
- **PoC export**: только при наличии значимых finding'ов; секреты редактируются.
- **Аудит**: JSONL без query/userinfo/секретов.
- **Обучение**: `Proxy Failed` не обучает; `WAF Blocked` / `Target Rejected` — слабая отрицательная улика; `Target Response` — полная улика только при атрибутированном проверенном прокси.
- **Двухвыходное подтверждение**: кандидат становится исполняемым заданием только после подтверждения с двух независимых атрибутированных выходов.

## Математический и обучающий контур

Три слоя разделены по цене ошибки: hot path не ждёт батчевой статистики, пост-анализ
не меняет байты, обучающий контур не придумывает новые приёмы.

### Hot path (O(1), 0 allocs)

- `CUSUMTracker` (`pool_cusum.go`) — односторонний аккумулятор Page–Хинкли.
- `HInfFilter` (`pool_cusum.go`) — скалярный дискретный H∞-фильтр.

### Пост-анализ

| Метод | Где | Назначение |
|---|---|---|
| W²-разложение (location/scale/shape) | `probe/stats_robust.go` | Разделение джиттера прокси и асимметричного хвоста парсера. |
| Anytime-valid CS (e-value / Ville) | `probe/anytime_cs.go` | Ранняя остановка при фиксированном σ. |
| TDA (Vietoris–Rips, H¹, F₂) | `probe/causality_tda.go` | Топологическая сводка delay-cloud. |
| Koopman DMD | `probe/dynamics_tropical.go` | Оценка фазы/антифазы для pacing split-write. |
| Hadamard / OMP | `probe/gadget_search.go` | Разреженный поиск пар заголовков. |
| Bell CHSH | `probe/smuggle_chain.go` | Двухкапсульная проверка с запасом 2σ. |

### Обучающий контур (`research/`, stdlib-only, без сети)

- **Online loop** (`research/online_loop.py`): tail JSONL-аудита, классификация исходов, обновление весов, публикация кандидатов.
- **Offline warmup** (`research/train_corpus.py`): детерминированный корпус из архивных прогонов + синтетических сценариев; fit ExperienceLearner/MPS/CFR+/SCM/DMRG и proof builders.
- **Meta-ML** (`research/meta_ml.py`, `probe/meta_ml.go`): GBDT + Isolation Forest по 18 телеметрическим признакам; JSON — источник истины для Go inference.
- **ConfounderFilter** (`research/train_corpus.py`): изоляция nuisance-направлений (clean-noise, route-miss-noise) от сигнала аномалии.
- **RegressionGate**: fail-closed барьер — неудачная регрессия не перезаписывает веса.
- **Thompson Sampling / Beta posterior**: приоритизация мутаций по объявленным кандидатам.

> Примечание: контур самообучения активно развивается. Текущий коммит включает
> ConfounderFilter и Scope-gated PoC export; дальнейшая консолидация (PU-learning,
> ортогональная проекция, единый Log-Bayes Factor) ведётся инкрементально с
> сохранением зелёных тестов.

## Что считать доказанным, а что — нет

1. **Повторы одного паттерна — не независимые подтверждения.** Нужны разные атрибутированные exit-адреса и разные ветки доказательства.
2. **Timing — улика, а не приговор.** `200 → 501` с отрицательным остатком — слабый сигнал без байт-уровневого FE-состояния.
3. **`Engine_Fault` — не FE.** Ошибка движка/прокси уходит в cooldown, не в finding.
4. **403 нужно читать по контексту.** Это может быть WAF, а не бан прокси.
5. **STOP-правило.** `429`/`503`/повторный `403` в окне — остановить прогон и анализировать.
6. **Финальная верификация — ручная.** PoC проверяют реплеем в локальном инструменте.

## Быстрый старт

Все режимы работают только с тем, что вы контролируете.

### Локальный стенд (loopback, без прокси)

```bash
cp config.example.json config.json
make build
make daemon-build
bash lab/run-lab.sh --fallback
bash lab/e2e_smoke_test.sh
./bin/omnislashd -config examples/daemon/daemon.json -once
```

### Сфокусированный протокольный скан (один проверенный exit на опыт)

```bash
./bin/omnislash scrape -config config.json -proxies proxies.txt -write proxies.checked.txt
./bin/omnislashd -config runs/active/daemon.focused.json -full-auto
./bin/omnislash serve -config config.json -proxies proxies.checked.txt
```

`serve` поднимает loopback gateway (`127.0.0.1:3128`), дашборд и stats
(`127.0.0.1:9090`). Без проверенного прокси strict-конфигурация отказывает в dial.

### Авторизованный бизнес-логический аудит

```bash
python3 osint/caido_ingest.py -i session.har --output runs/active/daemon.bizlogic.json \
  --scope config.json --template examples/daemon/daemon-bizlogic.template.json
export OMNI_TOKEN_A=... OMNI_TOKEN_B=... OMNI_COOKIE_A=... OMNI_COOKIE_B=...
./bin/omnislashd -config runs/active/daemon.bizlogic.json -once
```

## CLI и локальные API

```text
omnislash check|scrape|fetch|serve|healthcheck
omnislashd -config <daemon.json> [-once] [-job NAME] [-orchestrator] [-playbook FILE]
```

Локальные слушатели (`serve` / `omnislashd`): `/stats`, `/metrics`, `/status`,
`/healthz`, `/readyz`, `/experience`, `/api/dashboard`, `/api/learning/status`,
`/api/learning/toggle`, `/api/learning/feedback`, `/api/run`, `/api/caido/push`.

`/metrics` отдаёт Prometheus-совместимые gauge/counter по пулу, circuit breaker,
scraper и статусу meta-ML модели без per-proxy labels. В режиме `omnislashd`
`/stats` дополнительно содержит `model_status` (manifest, `model_id`, статус
загрузки лесов).

`/api/run` fail-closed: без scope и прохождения allowlist запрос не уйдёт.

## UDP / QUIC транспорт

`Session.ListenPacket(ctx, "udp", "host:port")` поднимает RFC 1928
`UDP ASSOCIATE` через запиненный SOCKS5-прокси и возвращает `net.PacketConn`
для QUIC. `Dialer.ListenPacket` делает то же самое через короткоживущую
сессию.

- ассоциация принимает и отправляет пакеты только на один target, проверенный
  `Scope` при создании; `WriteTo` на другой адрес возвращает
  `ErrUDPAddressMismatch`;
- ответы принимаются только с адреса relay, сторонние пакеты отбрасываются;
- если `BND.ADDR` равен `0.0.0.0`, loopback, RFC 1918/ULA или пришёл домен,
  relay берётся с IP контрольного TCP-соединения (без второго DNS-запроса);
  публичный `BND.ADDR` сохраняется;
- контрольный TCP-сокет мониторится: его закрытие даёт `ErrUDPControlClosed`,
  а не ожидание QUIC idle timeout;
- HTTP/HTTPS CONNECT-прокси не умеют UDP и возвращают `ErrUDPUnsupported` —
  direct fallback не выполняется;
- контрольный TCP-сокет ассоциации живёт до `PacketConn.Close()`;
- глобальный rate limit и `per_host_min_interval` применяются один раз на
  ассоциацию, а не на каждый датаграмм;
- QUIC-проба использует `InitialPacketSize=1200` и
  `DisablePathMTUDiscovery=true`: SOCKS5 UDP relay не передаёт ICMP
  Packet Too Big, поэтому DPLPMTUD выше 1200 байт — чёрная дыра.

## Ключи конфигурации

| Ключ | Смысл |
|---|---|
| `trust_tier`, `allow_direct` | Полная адмиссия + запрет прямого выхода по умолчанию. |
| `strategy` | `round_robin`, `random`, `least_used`, `sticky`, `thompson`, `latency_aware`. |
| `scope.*` | Fail-closed allowlist, локальный DNS, запрет private/metadata. |
| `health.*`, `cooldown.*`, `http.ban_statuses` | Живучесть пула и баны. |
| `rate_limit.global_rps`, `per_host_min_interval` | Общий лимит и минимальный интервал. |
| `safety.*` | Stop-статусы, бюджет, cooldown, deception filter. |
| `audit.path` | JSONL-доказательства без query/userinfo/секретов. |
| `probe.mutation_enabled`, `probe.mutation_mode` | Opt-in raw-мутация с обязательным Scope. |
| `cegis` (job) | Opt-in online CEGIS для `smuggle-chain`: кандидаты идут через ту же pinned-сессию, 400/501 отбрасываются. |

## Проверка

```bash
go vet ./...
env -u HTTPS_PROXY -u HTTP_PROXY -u ALL_PROXY -u NO_PROXY -u no_proxy \
  go test -race ./... -count=1
python3 -m unittest discover -s research -p 'test_*.py'
python3 -m unittest discover -s osint -p 'test_*.py'
bash lab/e2e_smoke_test.sh
python3 scripts/load_soak.py   # p99/RSS/goroutines/fds + proxy/circuit gate
```

## Структура репозитория

| Путь | Назначение |
|---|---|
| `cmd/omnislash`, `cmd/omnislashd` | CLI и демон. |
| `probe/` | Байтовые пробы и анализаторы. |
| `daemon/` | Планировщик, онлайн-цикл, PoC export, API. |
| `research/` | Offline/online обучение, proof builders (stdlib-only). |
| `session/` | CRDT-капсулы и управление сессиями. |
| `obfuscation/` | TLS/record split, buffer probing, E-graph JSON. |
| `playbooks/` | Прайоры с provenance. |
| `lab/` | Локальные loopback-лаборатории. |
| `docs/` | Архитектурные заметки и runbooks. |

## Дополнительно

- [MANIFESTO.md](MANIFESTO.md) — что проект делает и чего делать не будет.
- [ARCHITECTURE.md](ARCHITECTURE.md) — инварианты, сведённые к коду и тестам.
- [probe/README.md](probe/README.md) — модули проб и их границы.
- [examples/daemon/README.md](examples/daemon/README.md) — лабораторные конфигурации.
- [docs/local-loopback-run.md](docs/local-loopback-run.md) — воспроизводимый loopback-прогон.
- [lab/docker-calibration/README.md](lab/docker-calibration/README.md) — Docker-полигон для калибровки math/ML на реальных серверах.
- [lab/haproxy-webrick/README.md](lab/haproxy-webrick/README.md) — локальный loopback-стенд HAProxy → WEBrick (T11↔S42, CVE-2023-40225).
- [docs/architecture-interview-guide.md](docs/architecture-interview-guide.md) — разбор архитектуры.

## Лицензия

MIT; см. [LICENSE](LICENSE).
