# Omnislash

**Платформа для управляемых и проверяемых исследований HTTP-десинхронизации.**

Omnislash — не «сканер уязвимостей» и не инструмент обхода WAF. Это транспорт
и каркас экспериментов для AppSec-исследований: он даёт автору пробы байт-точный,
атрибутированный сокет, а каждое наблюдение превращает в проверяемое доказательство.
Цель — чтобы результат опыта можно было объяснить разбором HTTP, а не утечкой
реального IP, детерминированным `ClientHello` на Go или молчаливой нормализацией
запроса промежуточным прокси.

Ядро написано на стандартной библиотеке Go плюс `refraction-utls`, `rawhttp` и
`x/net/http2`. Обучающий контур — на стандартной библиотеке Python. Нет Docker,
Node.js, npm и CDN; обучающий контур вообще не обращается к сети. Правила
описаны в [MANIFESTO.md](MANIFESTO.md), инварианты и отрицательные тесты — в
[ARCHITECTURE.md](ARCHITECTURE.md).

---

## 1. Что это такое

Коротко: **omnislash владеет сокетом, пробы владеют логикой**.

- `Dialer` / `Session` выбирают один прокси **до** handshake и закрепляют его за
  экспериментом на время TTL. Опыт = один выходной IP.
- `probe/` получает уже установленный `net.Conn`, сам пишет байты через
  `conn.Write` и сам читает ответ. Внутри проб нет `net.Dial`, `net/http` и
  `http.Client`.
- `omnislashd` планирует задания из JSON, выполняет попытки, пишет JSONL-аудит
  и (опционально) передаёт наблюдения в обучающий контур.
- `research/online_loop.py` читает аудит с сохранённого offset, обновляет веса и
  публикует кандидатов. Он не придумывает новые приёмы: только переставляет
  уже объявленные оператором варианты, мутации и длины.
- Локальный шлюз `omnislash serve` поднимает loopback CONNECT-прокси и дашборд.
  Он не является открытым прокси.

Отсюда три обещания, на которых всё держится:

1. **Байты на проводе == байты, которые собрала проба.**
2. **Один опыт == один прокси == один атрибутированный выход.**
3. **Вердикт слабее доказательства:** сначала сырой обмен, потом классификация.

---

## 2. Как это работает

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
                              │
             (опционально) top-level FSM → следующий выбор мутации
```

### 2.1. Транспорт

| Компонент | Что делает |
|---|---|
| `Pool` | Держит прокси, проверяет их доступность, применяет strategy и cooldown. |
| `Dialer` | Создаёт `Session`, никогда не делает fallback на прямой dial. |
| `Session` | Один выбранный прокси на TTL; после истечения — `ErrSessionExpired`. |
| `Admission` | Отсекает прокси, которые буферизуют, переписывают фрейминг, роняют соединение или подменяют сертификат. |
| `Scope` | Fail-closed allowlist; проверка до обращения к прокси, локальное разрешение имён. |
| `UIOptions` / `Stats` | Локальные JSON-поверхности, дашборд и кнопки управления обучением. |

Ключевые инварианты:

- `allow_direct: false` по умолчанию; в `trust_tier: strict` прямой выход запрещён.
- Прокси, который умер после CONNECT, даёт ошибку соединения, а не тихий прямой запрос.
- Адреса из scope проверяются локально; приватные и metadata-адреса запрещены.
- Проверенный IP закрепляется в CONNECT; `ProxyOf(conn)` возвращает метку прокси и после TLS-handshake.
- Fingerprint-профили (`chrome_133`, `safari_ios`, `okhttp`, …) задаются явно; неизвестное имя — ошибка конфигурации, а не молчаливый fallback. Это контроль воспроизводимости, а не анонимность.

### 2.2. Слой проб

Проба получает `net.Conn`, поэтому она физически не может «половину запроса
отправить с одного IP, а вторую — с другого». Библиотеки всё ещё делают тяжёлую
работу, но не получают сокет: `rawhttp` рендерит строки запроса и дубли/
обфускацию заголовков в `bytes.Buffer`, `x/net/http2` + `hpack` кодируют кадры H2.

`Result` хранит доказательства, а не только verdict:

| Поле | Смысл |
|---|---|
| `Attribution` | Метка прокси и проверенный exit IP, снятые с самого соединения. |
| `Exchanges` | Каждая запись `conn.Write` с байтами. |
| `Responses` | Статус/заголовки/тело и точные сырые байты ответа. |
| `Payloads` | Отдельные запросы внутри burst. |
| `Burst` | Сколько запросов/байт/записей и в каком режиме отправлено. |
| `Findings` | Эвристики с явной уверенностью `low` / `medium` / `high`. |

Основные модули:

| Модуль | Назначение |
|---|---|
| `SmugglingProbe` | `cl.te`, `te.cl`, `te.te`, `h2.downgrade`; один вариант на соединение. |
| `SmuggleChainProbe` | CL.TE-префикс на одном сокете, victim — на следующем (front-end закрывает клиентов, back-end-соединение остаётся отравленным). |
| `DifferentialFuzzProbe` | Парные замеры clean/mutated с jitter-gate и TTFB-остатками. |
| `RaceProbe` / `H2RaceProbe` | Синхронизация последнего байта / последнего кадра. |
| `H2TunnelProbe` | CRLF в `:path`, туннелирование HTTP/1.1 через H2, проверка кэша обычным GET. |
| `GadgetProbe`, `CachePoisonProbe` | Таблица известных расхождений парсеров и проверка отравления кэша. |
| `RawReplayProbe` | Воспроизведение байт-точного payload из base64/hex. |
| `WebSocketProbe` | Явный `ErrNotImplemented`: адаптировать handshake с чужим сокетом нельзя. |

Для multimode-проб (например, `SmuggleChainProbe` и `DifferentialFuzzProbe`)
`Runner` создаёт `ConnSource` из **одной** закреплённой сессии. Все сокеты
эксперимента принадлежат одному прокси и одному exit IP.

### 2.3. Мутатор: что он меняет и чего не делает

Мутация — **аддитивный opt-in слой**, выключенный по умолчанию:

```json
"probe": {
  "max_response_bytes": 2097152,
  "read_timeout": "10s",
  "race_read_timeout": "1500ms",
  "mutation_enabled": true,
  "mutation_mode": "header_folding"
}
```

- Без `probe.mutation_enabled` путь остаётся байт-точным: `Runner.wrapMutation()`
  возвращает `nil`, и проба пишет свои байты как есть.
- Демон включает мутации только когда есть `Scope`. Отсутствие guard — отказ до
  изменения первого байта (`ErrMutationScopeDenied`).
- `PayloadMutator` меняет **только** значения заголовков или строки размера чанка.
  Число и позиции всех `\r\n` сохраняются.
- Базовый payload с «голым» `\r` или `\n` отклоняется: переписывать такой фрейминг
  значило бы угадывать вместо измерения. Отказ мутации — `Engine_Fault`, но не FE.
- Split-write TTFB-пробы (финальный LF отправляется отдельной записью) не
  мутируются: первый фрагмент заканчивается голым CR и не является полным
  HTTP-сообщением. Флаг `RequestHadTE` при этом сохраняется.
- Scratch-буферы пула очищаются и возвращаются на каждой ветке; panic в hot path
  превращается в `util.ErrPrecisionLost`.

Доступные режимы:

| Режим | Что делает |
|---|---|
| `header_folding` | OWS внутри CL/TE становится tab или двойной пробел. |
| `case_mixing` | Случайный регистр имён CL/TE; первая буква переключается всегда. |
| `chunk_extensions` | Хвостовой hex-параметр в строке размера чанка или в TE. |
| `boundary_shift` | Направленное изменение CL на ±1 и параметр TE; знак берётся из reward. |
| `elite_crossover` | Перенос фрейминговых значений из двух подтверждённых паттернов. |

`boundary_shift` и `elite_crossover` выбираются FSM, а не собственным ротатором
мутатора. Elite-пул хранит максимум два паттерна; мутатор только читает копии
и никогда не запускает эволюционный цикл сам.

### 2.4. Парсерный FSM и top-level FSM

`ParserStateMachine` классифицирует **сырые** байты ответа с учётом того, был ли
в запросе `Transfer-Encoding`. Он не использует `net/http` и не читает больше
переданных байт.

| Состояние | Что означает | Сила |
|---|---|---|
| `SyncOK` | Ответ соответствовал ожидаемому фреймингу. | Нейтральный факт. |
| `FE_Closed_BE_Waiting` | Front-end закрыл соединение, пока back-end ждал тело. | Сильный байт-уровневый verdict. |
| `WAF_Blocked` | 403/429 с сигнатурой WAF или чистый 429. | Слабое отрицание. |
| `Timing_Desync` | Только парный TTFB-сигнал. | Слабый verdict, никогда не переводит в `CONFIRMED`. |
| `Engine_Fault` | Локальный сбой, timeout, precision loss, паника FSM. | Не доказательство цели, не обучает. |

Приоритет при агрегации нескольких соединений (одна попытка, общий `Result`):

```text
FE_Closed_BE_Waiting > WAF_Blocked > Timing_Desync > SyncOK > Engine_Fault
```

Это важно: неудачный сокет не стирает настоящий verdict, полученный на другом
сокете, но и локальный сбой не может выдать себя за десинк.

Верхний FSM включается только флагом:

```bash
./bin/omnislashd -config runs/<lab>/daemon.json -once -orchestrator
```

Без `-orchestrator` работает обычный аудит и обучающий контур; FSM не запускается.

Strict-переходы:

```text
INIT → PROBE_BOUNDARY → MUTATE_FRAMING → VERIFY_VICTIM → CONFIRMED
                                ↑                │
                                └────неудача verify ─┘
```

- Переход вперёд без доказательства возвращает `ErrOrchestratorState`.
- `Timing_Desync` не продвигает FSM в `VERIFY_VICTIM`.
- `FE_Closed_BE_Waiting` продвигает ветку только при `SignalQuality.Strong()`.
- Неудачная верификация — это разрешённый back edge в `MUTATE_FRAMING`, а не пропуск фазы.

### 2.5. Дифференциальные замеры

`DifferentialFuzzProbe`:

1. Прогоняет jitter-gate (5 ping-замеров через ту же сессию). Если IQR выше
   порога, попытка завершается с `jitter_gate_reject` и не даёт verdict.
2. На каждую пару открывает **свежее соединение** через тот же `ConnSource`:
   clean-запрос и мутированный запрос. Порядок пар перемешивается.
3. Замеряет TTFB, прогоняет остатки через фильтр Калмана и накапливает
   **знаковые** остатки в `Welford.ObserveSigned` (знак важен: «быстрее» и
   «медленнее» — разные сигналы).
4. Сравнивает clean-ответ с базовой линией по статусу и NCD; при структурном
   сдвиге рано останавливается (`neighbor_shift`).
5. Считает `z = (mean_mutated - mean_clean) / std_mutated` и при
   `|z| >= SignalZThreshold` (2.0) добавляет `Timing_Desync`.

Практический урок: в прогонах с raw mutation оставляли только
`cl_te_duplicate` и `te_obfuscation`, чтобы не смешивать разные сигнатуры в
одной паре. Пакет из десяти пар `200 → 501` с `z ≈ -5.5` — это сильный
timing-сигнал, но **всё равно** не байт-уровневое подтверждение.

### 2.6. Обучение и награда

`RewardFor()` — единственная валюта между FSM, мутатором и learner:

| Наблюдение | Reward | Эффект |
|---|---|---|
| `Engine_Fault` | 0, `Stop` | Исключается из обучения, proxy cooldown. |
| `WAF_Blocked` | −0.5, β +0.5 | Слабое отрицание. |
| Статус 400 | −0.1, β +0.1 | Парсер уже отверг синтаксис; бюджет тратить не стоит. |
| `Timing_Desync`, `|Z| >= 2` | +0.25, α +0.25 | Слабое обучение, без продвижения. |
| `Timing_Desync`, `|Z| < 2` | 0, `timing_noise` | Ничего не меняет. |
| Тихий 301/302 без status shift | −0.15, β +0.15 | Очередь не сдвинулась. |
| `FE_Closed_BE_Waiting` + strong signal | +2.0, α +2.0, `Elite` | Подтверждённая аномалия, продвигается в elite. |
| `FE_Closed_BE_Waiting` + weak signal | −0.25, β +0.25, `Stop` | Ветка свернута. |

Горячая ячейка posterior — `tech:<hash>|state:<PHASE>|family:<name>`. При
наличии `BetaProvider` FSM делает один Thompson-sample по объявленным мутациям;
нет ячейки — остаётся детерминированный ranking. Epsilon-greedy по умолчанию:
`epsilon=0.12`, `min=0.02`, `decay=0.995`; один roll на попытку общий для всех
этапов ранжирования, поэтому исследование не складывается в ~22%.

Обучающий контур различает классы исходов:

- `Proxy Failed` — не обучает и не становится кандидатом.
- `WAF Blocked` / `Target Rejected` — слабая отрицательная улика (`strength=0.25`).
- `Target Response` — полная улика только при атрибутированном, проверенном прокси.

Кандидат становится исполняемым заданием только после подтверждённого сдвига,
реального dial address и **двух независимых атрибутированных выходов**. Один и
тот же exit не может подтвердить сам себя.

---

## 3. Что считать доказанным, а что — нет

Это главный урок, собранный по итогам рабочих прогонов.

1. **Повторы одного паттерна — не независимые подтверждения.** Шесть
   `FE_Closed_BE_Waiting` подряд на одном CL.TE и трёх прокси — это один
   паттерн с шестью записями, а не шесть находок. Для независимости нужны
   разные атрибутированные exit-адреса и разные ветки доказательства.
2. **Timing — улика, а не приговор.** `200 → 501` с отрицательным остатком
   говорит «очередь сдвинулась», но не показывает, кто именно в цепочке разошёлся.
   Такой verdict остаётся `timing_noise` / слабым сигналом, если нет
   байт-уровневого FE-состояния.
3. **`Engine_Fault` — это не FE.** Отказ мутатора, timeout, паника FSM или
   обрыв локального соединения классифицируются как ошибка движка и уходят в
   cooldown прокси, но не в finding.
4. **403 нужно читать.** В `ban_statuses` 403 может быть WAF-вердиктом на
   конкретном пути, а не баном прокси. Для тихой работы рекомендуется держать `[407, 429]`,
   а 403 интерпретируют по сырому аудиту.
5. **STOP-правило.** Появление `429`, `503` или повторного `403` в окне —
   сигнал остановить прогон и вернуться к анализу, не «прокрутить ещё раз».
6. **Финальная верификация — ручная.** Сгенерированный PoC проверяют реплеем в
   локальном инструменте, не автоматической отправкой: smuggled-часть только
   `GET`, без реальных токенов, с байт-точным `\r\n`, по два варианта на цель.
    Вывод FSM остаётся гипотезой до этого ручного подтверждения.

---

## 4. Архитектура и математический контур

Три слоя разделены по цене ошибки. То, что меняет байты на проводе, не ждёт
батчевой статистики. То, что делает выводы, не меняет байты. То, что хранит
состояние сессии, не блокирует hot path.

### 4.1. Байт-точный стелс-транспорт

| Примитив | Где | Инвариант |
|---|---|---|
| `refraction-utls` | `dialer.go`, `session.go`, `obfuscation/tls.go` | `ClientHello` выбирается именем профиля; неизвестный профиль — ошибка конфигурации, а не молчаливый fallback. |
| `net.Conn` | `probe/` | Проба получает уже установленный сокет; внутри проб нет `net.Dial`, `net/http` и `http.Client`. |
| `TCP_NODELAY` | `dialer_linux.go`, `dialer_other.go` | Nagle выключается до handshake, поэтому split-write не склеивается ядром. |
| `SplitRecordWriter` | `obfuscation/record_splitter.go` | Два отдельных `conn.Write` в точке pivot и задержка антифазы из `KoopmanDMD.PhaseDelay()`. |
| `RingBufferBisector` | `obfuscation/buffer_probe.go` | Бинарный поиск границы буферизации апстрима по компоненте `ShapeSq` W²-разложения. |

Сырой обмен пишется в `Result.Exchanges` и `Result.Responses` до любой
классификации: verdict всегда слабее доказательства.

### 4.2. Изоляция hot-path от пост-анализа

**Hot path** — один RTT-сэмпл, O(1), без срезов и аллокаций:

- `CUSUMTracker` (`pool_cusum.go`) — односторонний аккумулятор Page–Хинкли
  против устойчивого дрейфа латентности; мягкий cooldown прокси до таймаута.
- `HInfFilter` (`pool_cusum.go`) — скалярный дискретный H∞-фильтр, устойчивый
  к негауссовым выбросам RTT; не обучается на провалах прокси.

Оба работают на каждом ответе и изолированы от батчевых оценок: замер
`BenchmarkCUSUMAndHInfHotPath` — **16.43 ns/op, 0 B/op, 0 allocs/op**.

**Пост-анализ** — только после того, как сырой обмен сохранён:

| Метод | Где | Что решает |
|---|---|---|
| `Wasserstein2Decompose` | `probe/stats_robust.go` | Разложение W²² на location/scale/shape; доминирующий `ScaleSq` = джиттер прокси, большой `ShapeSq` = асимметричный хвост парсера. |
| `AnytimeValidCS` | `probe/anytime_cs.go` | e-value мартингал и confidence sequence (Ville); ранняя остановка за 3–4 пары при фиксированном заранее σ из jitter-gate. |
| `TDA` над $\mathbb{F}_2$ | `probe/causality_tda.go`, `tda_summary.go` | Vietoris–Rips по delay-cloud, H¹-персистентность, приведение граничной матрицы над F₂; `TDASummary` уходит в JSONL и `/stats`. |
| `KoopmanDMD` | `probe/dynamics_tropical.go` | Оценка фазы/антифазы для pacing'а split-write. |
| `Hadamard / OMP` | `probe/gadget_search.go` | 32 кандидата заголовков за `O(log N)` строк Адамара, разреженное восстановление пары. |
| `Bell CHSH` | `probe/smuggle_chain.go` | Две изолированные капсулы, `S > 2` с запасом 2σ; чужие маркеры не принимаются. |

Ни один из этих оценщиков не может изменить байты запроса — они только
аннотируют уже собранное доказательство.

### 4.3. Автономный контур сессий и бизнес-логики

- `session/capsule.go` — δ-CRDT вектор состояния и `singleflight` на
  одноразовых креденшелах: 50+ воркеров делят один ограниченный CRDT без
  блокирующей карты, просроченный refresh отклоняется.
- `probe/bizlogic_access.go` — Kripke–Joyal контрмодели контекстных предикатов
  и Leray–Serre каскад по слоям сервиса.
- `probe/bizlogic_flow.go` — octagon abstract domains (`LearnOctagon`) и
  Myerson trust pacer: интервенции с высоким риском предваряются безопасным префиксом.
- `obfuscation/egraph_json.go` — E-графы для JSON/GraphQL коллизий.
- `research/online_loop.py` (stdlib, без сети) — DMRG/QUBO поиск цепочки
  нарушений и SCM/do-calculus на структурных причинах.

Все перечисленные решатели потребляют уже захваченный трафик и не открывают
сокетов.

### 4.4. Реальные замеры (коммит `a2cf664`, linux/amd64, i5-12450H)

| Бенчмарк | ns/op | B/op | allocs/op |
|---|---:|---:|---:|
| `BenchmarkCUSUMAndHInfHotPath` | 16.43 | 0 | 0 |
| `BenchmarkBellQueueCorrelator` | 3 768 | 16 | 2 |
| `BenchmarkWasserstein2Decompose` | 1 440 | 640 | 5 |
| `BenchmarkKoopmanDMD` | 9 122 | 3 816 | 111 |
| `BenchmarkHadamardOMP32` | 649 083 | 216 026 | 2 261 |
| `BenchmarkComputeTDA/points=16` | 668 023 | 304 157 | 975 |
| `BenchmarkComputeTDA/points=32` | 9 377 469 | 1 084 723 | 7 446 |

Стресс-тесты того же коммита (`probe/math_stress_test.go`,
`research/test_math_stress.py`):

| Сценарий | Результат |
|---|---|
| Bell Monte-Carlo, 3 шума | **FPR = 0.00%** (0/1000 каждый), **TPR = 100%** (100/100) |
| Čeh poisoning | H0 glue 1000/1000, H1 local divergence 1000/1000, canary refusal 1000/1000 |
| W2 / TDA / anytime-CS на плохом прокси | W2 `proxy_noise` 500/500, TDA quiet 500/500, CS останов в среднем за 3.00 шага |
| ASTD D-min CEGIS | PASS |

---

## 5. Быстрый старт: три режима запуска

Все режимы работают только с тем, что вы контролируете. Внешние домены не
используются без документированного scope и письменного разрешения.

### 5.1. Локальный стенд — loopback, без прокси

```bash
cp config.example.json config.json       # сузить scope до своего LAB-ID
make build                               # bin/omnislash
make daemon-build                        # bin/omnislashd
bash lab/run-lab.sh --fallback           # :3000 / :8080, gateway :3128, stats :9090
bash lab/e2e_smoke_test.sh               # офлайн, только loopback
./bin/omnislashd -config examples/daemon/daemon.json -once
```

`lab/omnislash/config.json` уже фиксирует `scope.allow_hosts = 127.0.0.1`,
`allow_ports = [3000, 8080]` и `stats.listen = 127.0.0.1:9090`. Пул прокси
намеренно пуст: `allow_direct: true` разрешает только loopback.

Пример задания для авторизованной лаборатории:

```json
{
  "name": "lab-clte-gpost",
  "target": {
    "addr": "127.0.0.1:3000",
    "host": "127.0.0.1",
    "path": "/"
  },
  "tls": "h1",
  "probe": "smuggle-chain",
  "success_contains": "Unrecognized method GPOST",
  "attempts": 3
}
```

### 5.2. Сфокусированный протокольный скан — один проверенный exit на опыт

```bash
./bin/omnislash scrape -config config.json -proxies proxies.txt -write proxies.checked.txt
./bin/omnislashd -config runs/active/daemon.focused.json -full-auto
./bin/omnislash serve -config config.json -proxies proxies.checked.txt
```

Admission проверяет CONNECT + TLS + точное число байт туда-обратно; `-full-auto`
включает верхний FSM, но `Timing_Desync` не продвигает фазу без байт-уровневого
FE-состояния. `serve` поднимает loopback gateway (`127.0.0.1:3128`), дашборд и
stats (`127.0.0.1:9090`), health/scrape-циклы и онлайн-обучение. Без
проверенного прокси strict-конфигурация отказывает в dial — реальный IP не
утекает.

> Важно: обычный HTTP-режим gateway парсит и пере-сериализует запросы, чтобы
> видеть статусы. Когда важна байт-точность, используйте CONNECT или напрямую
> `Dialer` / `Session`.

### 5.3. Авторизованный бизнес-логический аудит — две капсулы + Caido

```bash
python3 osint/caido_ingest.py -i session.har --output runs/active/daemon.bizlogic.json \
  --scope config.json --template examples/daemon/daemon-bizlogic.template.json
export OMNI_TOKEN_A=... OMNI_TOKEN_B=... OMNI_COOKIE_A=... OMNI_COOKIE_B=...
./bin/omnislashd -config runs/active/daemon.bizlogic.json -once
```

Секреты подтягиваются только из окружения; в шаблоне остаются плейсхолдеры
`${OMNI_TOKEN_A}`, `${OMNI_TOKEN_B}`, `${OMNI_COOKIE_A}`, `${OMNI_COOKIE_B}`.
Изолятор `_omni_cb` добавляется во все капсулы принудительно. Разбор полей и
гарантий — в [docs/architecture-interview-guide.md](docs/architecture-interview-guide.md).

### Поверхности

| Поверхность | Назначение | Граница |
|---|---|---|
| `Dialer` / `Session` | Сырой TCP/TLS из Go-инструментов | Один прокси на сессию, `ProxyOf(conn)`. |
| `probe/` | Смuggling, H2, differential fuzz, replay | Получает `net.Conn`, пишет байты сам. |
| `omnislashd` | Задания, повторы, JSONL-аудит | Одна попытка = одна закреплённая сессия. |
| `omnislash serve` | Локальный CONNECT-шлюз и дашборд | Только loopback, fail-closed scope. |
| `research/online_loop.py` | Потоковый learner | Читает аудит с offset, без сети. |
| `playbooks/` | Прайоры с provenance | Прайор не выдаётся за наблюдение. |

### Ключи конфигурации

| Ключ | Смысл |
|---|---|
| `trust_tier`, `allow_direct` | Полная адмиссия + запрет прямого выхода по умолчанию. |
| `strategy` | `round_robin`, `random`, `least_used`, `sticky`, `thompson`, `latency_aware`. |
| `scope.*` | Fail-closed allowlist, локальный DNS, запрет private/metadata. |
| `health.*`, `cooldown.*`, `http.ban_statuses` | Живучесть пула и баны. |
| `rate_limit.global_rps`, `per_host_min_interval` | Общий лимит и минимальный интервал между сокетами к хосту. |
| `safety.*` | Stop-статусы в скользящем окне, бюджет, cooldown, deception filter. |
| `audit.path` | JSONL-доказательства без query/userinfo/секретов. |
| `scraper.*` | Источники, адмиссия, hot-swap с минимальным размером пула. |
| `gateway.listen`, `stats.listen` | Loopback-слушатели; `""` отключает. |
| `probe.mutation_enabled`, `probe.mutation_mode` | Opt-in raw-мутация с обязательным Scope. |

### CLI и локальный API

```text
omnislash check|scrape|fetch|serve|healthcheck
omnislashd -config <daemon.json> [-once] [-job NAME] [-orchestrator] [-playbook FILE]
```

Слушатели `serve` / `omnislashd` открывают `/stats`, `/status`, `/healthz`,
`/readyz`, `/experience`, `/api/dashboard`, `/api/learning/status`,
`/api/learning/toggle`, `/api/learning/feedback`, `/api/run`, `/api/caido/push`.
`/api/run` fail-closed: без scope и прохождения allowlist запрос не уйдёт.
Отсутствующий backend выдаёт `501`, а не фейковый успех.

---

## 6. Почему это работает

Механизм десинхронизации простой: два HTTP-уровня по-разному трактуют границу
тела запроса. Один считает `Content-Length`, другой — `Transfer-Encoding`, и
«лишние» байты остаются в буфере общего back-end-соединения. Следующий запрос
попадает уже в другое состояние парсера.

Чтобы это наблюдение было достоверным, нужно устранить все остальные причины
«странного ответа»:

- **Не дать библиотеке переписать запрос.** Поэтому пробы пишут сырые байты, а
  `rawhttp` работает только как рендерер.
- **Не дать прокси переписать фрейминг.** Поэтому admission в режиме `connect`
  проверяет сертификат и долгоживущий туннель, а в режиме `http_parsing` —
  точное число байт туда-обратно для запроса с конфликтующим фреймингом.
  Отрицательные фикстуры (буферизация, реврайт, drop, MITM) отсекают прокси,
  который умеет «похоже отвечать», но искажает байты.
- **Не перемешать выходы.** Поэтому сессия закрепляет один прокси, а каждая
  запись аудита хранит его метку и проверенный IP.
- **Отделить WAF и шум от парсера.** Поэтому `WAF_Blocked`, `Timing_Desync`,
  `Engine_Fault` и `FE_Closed_BE_Waiting` — разные классы с разной силой.
- **Не дать обучению выдумывать приёмы.** Поэтому learner переставляет только
  объявленные кандидаты, а исполняемое задание требует двух независимых exit-адресов.
- **Не подтверждать на слабом сигнале.** Поэтому TTL-замеры проходят
  jitter-gate, остатки знаковые, порог `|Z| >= 2`, а повышение фазы требует
  `SignalQuality.Strong()`.

Проще говоря: omnislash не «находит баг за вас». Он делает эксперимент
воспроизводимым и честно отделяет «у цели разошлись парсеры» от «у нас дрогнул
тайминг, упал прокси или сработал WAF».

---

## 7. Проверка

```bash
go vet ./...
env -u HTTPS_PROXY -u HTTP_PROXY -u ALL_PROXY -u NO_PROXY -u no_proxy \
  go test -race ./... -count=1
python3 -m unittest discover -s research -p 'test_*.py'
python3 -m unittest discover -s osint -p 'test_*.py'
bash lab/e2e_smoke_test.sh
make release
git diff --check
```

Набор тестов покрывает ротацию handshake через один CONNECT-прокси, атрибуцию
после TLS, тишину при мёртвом прокси, строгий парсер fingerprint, калибровку
до первого зонда, обнаружение tarpit, общий epsilon roll, классификацию
исходов, исключение proxy failure, слабые сигналы, знаковые остатки Welford,
барьер двух выходов, fault-safe FSM и запрет пропуска фаз. Все лабораторные
фикстуры — loopback; внешняя сеть тестам не нужна.

## Дополнительно

- [MANIFESTO.md](MANIFESTO.md) — что проект делает и чего делать не будет.
- [ARCHITECTURE.md](ARCHITECTURE.md) — инварианты, сведённые к коду и тестам.
- [probe/README.md](probe/README.md) — модули проб и их границы.
- [examples/daemon/README.md](examples/daemon/README.md) — лабораторные конфигурации.
- [playbooks/README.md](playbooks/README.md) — происхождение прайоров.
- [lab/README.md](lab/README.md) — авторизованные локальные лаборатории.
- [docs/local-loopback-run.md](docs/local-loopback-run.md) — воспроизводимый прогон
  целиком на `127.0.0.1` с примерами JSONL и `/stats`.
- [docs/architecture-interview-guide.md](docs/architecture-interview-guide.md) —
  разбор шести файлов и три задачи для код-ревью/лайвкодинга.
- [docs/avito-triage.md](docs/avito-triage.md) — ретроспективный триаж архивных прогонов.

MIT; см. [LICENSE](LICENSE). Используйте только на системах, которыми вы
управляете или на которые имеете письменное разрешение. Если scope не ваш —
не запускайте.
