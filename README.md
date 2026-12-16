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
- `omnislash daemon` планирует задания из JSON, выполняет попытки, пишет JSONL-аудит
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

## Кейс: HTTP Garden — локальная мини-победа

> **Короткая версия: весь HTTP Garden не пройден.** Это ограниченный,
> воспроизводимый локальный результат: 15-звенная blind-подматрица (0
> подтверждённых находок), отдельная 82-job кампания с **2 подтверждёнными
> `high` / `cross-user` находками `smuggle_confirmed`** (`nginx_proxy → aiohttp`,
> `squid → aiohttp`) и отдельный стенд `HAProxy → WEBrick` (T11↔S42,
> CVE-2023-40225) с итогом **PASS** по всем 5 сценариям и контролям. Это не
> production exploit и не полное покрытие upstream HTTP Garden.

### Что такое HTTP Garden и что именно проверялось

[HTTP Garden](https://github.com/narfindustries/http-garden) — коллекция
HTTP-серверов и прокси, собранных в Docker-образы, плюс каталог известных
расхождений парсеров (`TROPHIES.md`). В локальной копии upstream
(`commit b417e806c1b15e8ea0b9312f81a91fbdcbc7a83e`, 45 каталогов в `images/`)
прогон ничего не менял.

Проверялась **локальная подматрица** «трансдьюсер → backend» на `127.0.0.1`:

| Параметр | Значение |
|---|---|
| Transducers (6) | `apache_httpd_proxy`, `haproxy`, `lighttpd_proxy`, `nginx_proxy`, `pound`, `squid` |
| Backends (5) | `aiohttp`, `fasthttp`, `gunicorn`, `tornado`, `uvicorn` |
| Связок / портов | 15 links, порты `18101–18115` |
| Пробы на link | `smuggle-chain`, `differential-fuzz`, `gadget(hadamard)` + online CEGIS |
| Аудит | 45 записей (`/tmp/http-garden-blind-audit.jsonl`) |

Ограничения сборки и охвата зафиксированы в отчёте прогона:

- `vinyl` и `openlitespeed_proxy` не собрались из pinned-исходников и были
  заменены на `lighttpd_proxy` и `pound`;
- `envoy_node_hyper` намеренно исключён (тяжёлая сборка);
- `go_stdlib` слушает только TLS/443 и не использовался как HTTP-backend;
- проверена только эта 15-звенная подматрица, а не весь upstream HTTP Garden.

### Два разных прогона (их нельзя смешивать)

| Прогон | Состав | `high` / `medium` | PoC | Итог |
|---|---|---:|---:|---|
| Blind 15-link матрица | 15 links × 3 пробы = 45 jobs, порты `18101–18115`, learning выключен | 0 / 0 (75 `low`) | 0 | подтверждённых находок нет, все 15 links `silent`/low-only |
| 82-job кампания | 82 jobs, порты `18101–18116`, из них 2 CL.0-job (`l06`, `l08`) | 2 `smuggle_confirmed` (`high`) | 2 `.http` (в `/tmp`) | подтверждены 2 связки |

Первый blind-прогон сам по себе **ничего не подтвердил**: в отчёте
`high_findings: 0`, `medium_findings: 0`, `low_findings: 75`, `poc_files: 0`,
replay-набор пуст. Находки с `low` — это `smuggle_chain_unconfirmed`,
`grammar_cegis_candidate`, `jitter_iqr`, `differential_ttfb`,
`gadget_no_signal`, `target_rejected`; они не являются подтверждённой
уязвимостью. Две `high`-находки получены в **отдельной** 82-job кампании, а не
из blind-отчёта.

### Подтверждённые находки (82-job кампания)

Сводка: `job_count: 82`, `audited_jobs: 82`, `missing: []`, `extra: []`,
`order_matches: false` (порядок записей не совпал с конфигом, состав сходится),
`objective_jobs` ровно 2.

| Job | Target | Связка | Вердикт |
|---|---|---|---|
| `l06-nginx_proxy-aiohttp-smuggle-cl0` | `127.0.0.1:18106` | `nginx_proxy → aiohttp` | `smuggle_confirmed`, `request_smuggling`, `high`, `cross-user`, `reproduced`, `objective_met`, `replay_passed`, `poc_allowed` |
| `l08-squid-aiohttp-smuggle-cl0` | `127.0.0.1:18108` | `squid → aiohttp` | те же поля вердикта |

Обе находки — вариант `cl.0` пробы `smuggle-chain`; в `detail` пробы
зафиксировано `victim status 400 vs baseline 200; structure=1.000 MDL=1.000
after smuggling/cl.te-chain chain`. Последовательность статусов в
verdicts-артефакте: `[200, 400, 200, 400]`. `scope: cross-user` — поле
вердикта инструмента; ручной реплей подтверждает воспроизводимый status-desync
на том же endpoint/порту, а не отдельную независимую сессию пользователя.

Байты запросов (одинаковые для обеих связок; carrier + victim):

```http
HEAD / HTTP/1.1
Host: 127.0.0.1
User-Agent: omnislash-probe/1
Content-Length: 4
Connection: keep-alive

BAD
```

```http
GET / HTTP/1.1
Host: 127.0.0.1
User-Agent: omnislash-probe/1
Content-Length: 0
Connection: keep-alive

```

Наблюдаемый эффект: carrier `HEAD` с `Content-Length: 4` и телом `BAD `
получает `200`, а следующий victim-запрос `GET` с `Content-Length: 0` получает
`400` вместо baseline `200`; после этого чистый baseline снова отвечает `200`.
Ручной реплей сырыми байтами (вне `omnislash daemon`) на каждом из портов `18106` и
`18108` — 3/3 запусков: `baseline_victim=200`, `carrier_resp_firstline=200`,
`victim_after=400`, `baseline_after=200`. По обеим находкам экспортированы
PoC-файлы (в `/tmp/http-garden-adaptive/poc/`):
`l06-nginx_proxy-aiohttp-smuggle-cl0_20261215T075748.328427412Z.http` и
`l08-squid-aiohttp-smuggle-cl0_20261215T080309.703661369Z.http`.

### Контроли и их честная оговорка

- **Positive control** `positive-18123-haproxy-old-webrick-old`: подтверждён
  (`smuggle_confirmed`, `high`, `cross-user`, `objective_met/replay_passed/
  poc_allowed`), PoC сгенерирован.
- **Clean / negative** на текущих garden-целях (`18101`, `18104`, `18113`):
  `objective_met: false`, `poc_allowed: false`, `finding_kind: null`.
- **Шумный negative**: `negative-smuggle-18104-nginx-current` в обоих прогонах
  контролей даёт `engine_fault` с `confidence: medium` и `severity: info`
  («smuggle response closed connection (Connection: close) after edge
  rejection; false-positive desync signal»), но без `smuggle_confirmed`,
  `objective_met: false` и без PoC.
  Это сигнал закрытия соединения, а не подтверждённая находка — любые
  поверхностные «desync-сигналы» без replay и контролей считать находками
  нельзя.

### Стенд HAProxy → WEBrick (T11↔S42, CVE-2023-40225)

Отдельный локальный стенд `lab/haproxy-webrick` (подробности —
[lab/haproxy-webrick/README.md](lab/haproxy-webrick/README.md)) воспроизводит
пару багов из `TROPHIES.md`:

- **T11 (HAProxy):** в уязвимой ревизии `7ab4949ef107...` функция
  `h1_parse_cont_len_header` пропускает пустой `Content-Length`, если он идёт
  перед непустым, и пересылает оба заголовка в backend;
- **S42 (WEBrick):** в уязвимой ревизии `649604ef939b...` для нескольких
  `Content-Length` `read_body` делает `", 38".to_i == 0`, поэтому первый
  `Content-Length` трактуется как `0`, а оставшиеся байты — как следующий
  запрос на keep-alive соединении.

PoC использует два независимых TCP-соединения к одному frontend-порту:
attacker отправляет `GET /outer-tN` с пустым `content-length:` и числовым
`content-length: 57`, где тело — блок `POST /evil-tN` с `content-length: 38`;
HAProxy пересылает это в backend по переиспользуемому соединению
(`http-reuse always`). Через 20 мс victim-соединение отправляет `GET /victim-tN`
с `Connection: close`; HAProxy удаляет hop-by-hop `Connection: close` и
отправляет GET victim как 38-байтовое тело `POST /evil-tN`. Victim получает
`200`, но в эхе WEBrick это ответ на `POST /evil-tN` с телом victim-запроса.

Матрица кейсов (все порты только на `127.0.0.1`, pinned revisions в
`evidence/provenance.txt`):

| Кейс | Порт | HAProxy / WEBrick | Испытаний | Cross-user | Итог |
|---|---:|---|---:|---:|---|
| `vuln-vuln` | 18223 | vuln / vuln | 5 | 5/5 (тот же backend peer port) | PASS |
| `webrick-fixed` | 18224 | vuln / fixed | 3 | 0/3 | PASS |
| `haproxy-fixed` | 18225 | fixed / vuln | 3 | 0/3 | PASS |
| `fixed-fixed` | 18226 | fixed / fixed | 3 | 0/3 | PASS |
| `no-reuse` | 18227 | vuln / vuln, `http-reuse never` | 3 | 0/3 | PASS |

`Overall: PASS` (evidence: [evidence/summary.md](lab/haproxy-webrick/evidence/summary.md),
[evidence/provenance.txt](lab/haproxy-webrick/evidence/provenance.txt)).
Ограничения стенда: cross-client эффект требует reuse backend-соединения
(`no-reuse` сохраняет parser desync, но victim чист); это не универсальный
exploit — конкретная pinned-пара, один backend, конкретный конфиг; base images
не закреплены digest'ами; сеть — только loopback; в production-код OmniSlash
ничего не импортируется.

### Границы результата и что не проверено

- **«HTTP Garden пройден» — неверно.** Проверена только локальная 15-звенная
  подматрица и отдельный стенд, а не все цели upstream (45 каталогов `images/`).
- **Blind-матрица сама находок не дала:** 0 `medium`/`high`, 0 PoC, все links
  `silent`; найденные `low`-записи — не подтверждения.
- **Адаптивный контур** (`examples/daemon/http-garden-adaptive.json`,
  `scripts/run-http-garden-adaptive.sh`) — это инструмент запуска кампании;
  его текущий `online_status.json` (`accuracy 0.000754`, `processed 86`,
  `outcomes: Target Rejected: 2`) не является доказательством находок.
- **Артефакты прогонов частично вне git.** В git-репозитории лежат стенд
  `lab/haproxy-webrick` (код, compose, evidence с сырыми JSON), конфиг
  `examples/daemon/http-garden-adaptive.json` и скрипт
  `scripts/run-http-garden-adaptive.sh`. Сырые отчёты, аудит и PoC кампании
  находятся в `/tmp` (`/tmp/http_garden_report.json`,
  `/tmp/opencode/audit-bundle/*`, `/tmp/http-garden-adaptive/*`) и при
  отсутствии этих файлов локально не воспроизводятся из одного `git checkout`.
- **Проверялось:** 82-job кампания — по сводкам, verdicts, ручному реплею и
  PoC-файлам; lab — по `summary.md`, `provenance.txt` и сырым JSON.
  Построчная сверка сырых `audit.jsonl` с `campaign-summary.json` не
  выполнялась.

### Как воспроизвести

Стенд `HAProxy → WEBrick` (Docker + Compose, только `127.0.0.1`):

```bash
cd lab/haproxy-webrick
./run.sh              # сборка, 5 кейсов, evidence, логи, остановка
./run.sh --keep       # оставить контейнеры для ручного изучения
```

Локальная адаптивная кампания по уже поднятой матрице (порты
`127.0.0.1:18101–18116` должны быть доступны; скрипт не редактирует
`/tmp/http-garden` и не трогает production `state/learned_weights.json`):

```bash
make build && make daemon-build
bash scripts/run-http-garden-adaptive.sh
```

Сырые артефакты последнего прогона: `/tmp/http_garden_report.json` (blind),
`/tmp/opencode/audit-bundle/campaign-summary.json`,
`garden-jobs-check-verdicts.json`, `manual-replay.txt`, `controls.json`,
`controls-run2.json` (82-job кампания и контроли),
`/tmp/http-garden-adaptive/{audit.jsonl,online_status.json,poc/}`.

## Быстрый старт

Все режимы работают только с тем, что вы контролируете.

### Локальный стенд (loopback, без прокси)

```bash
cp config.example.json config.json
make build
bash lab/run-lab.sh --fallback
bash lab/e2e_smoke_test.sh
./bin/omnislash daemon -config examples/daemon/daemon.json -once
```

### Сфокусированный протокольный скан (один проверенный exit на опыт)

```bash
./bin/omnislash scrape -config config.json -proxies proxies.txt -write proxies.checked.txt
./bin/omnislash daemon -config runs/active/daemon.focused.json -full-auto
./bin/omnislash serve -config config.json -proxies proxies.checked.txt
```

`serve` поднимает loopback gateway (`127.0.0.1:3128`), дашборд и stats
(`127.0.0.1:9090`). Без проверенного прокси strict-конфигурация отказывает в dial.

### Авторизованный бизнес-логический аудит

```bash
python3 osint/caido_ingest.py -i session.har --output runs/active/daemon.bizlogic.json \
  --scope config.json --template examples/daemon/daemon-bizlogic.template.json
export OMNI_TOKEN_A=... OMNI_TOKEN_B=... OMNI_COOKIE_A=... OMNI_COOKIE_B=...
./bin/omnislash daemon -config runs/active/daemon.bizlogic.json -once
```

## CLI и локальные API

```text
omnislash check|scrape|fetch|serve|healthcheck
omnislash daemon -config <daemon.json> [-once] [-job NAME] [-orchestrator] [-playbook FILE]
```

Локальные слушатели (`serve` / `daemon`): `/stats`, `/metrics`, `/status`,
`/healthz`, `/readyz`, `/experience`, `/api/dashboard`, `/api/learning/status`,
`/api/learning/toggle`, `/api/learning/feedback`, `/api/run`, `/api/caido/push`.

`/metrics` отдаёт Prometheus-совместимые gauge/counter по пулу, circuit breaker,
scraper и статусу meta-ML модели без per-proxy labels. В режиме `daemon`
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
| `cmd/omnislash` | Единый CLI: `serve`, `gateway`, `daemon`, `check`, `scrape`, `fetch`. |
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
- [scripts/run-http-garden-adaptive.sh](scripts/run-http-garden-adaptive.sh) — запуск локальной 82-job кампании HTTP Garden по поднятой матрице.
- [docs/architecture-interview-guide.md](docs/architecture-interview-guide.md) — разбор архитектуры.

## Лицензия

MIT; см. [LICENSE](LICENSE).
