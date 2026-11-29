# Локальный сквозной прогон на `127.0.0.1`

Рецепт ниже не обращается к внешним доменам, не использует публичные прокси и
не трогает уже запущенный локальный Caido. Все служебные файлы лежат во
временной директории; порты выбираются свободными (в примере — 3000, 3001,
3128, 7779, 9090).

## 1. Подготовка

```bash
cd /home/veter/test-project
unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy
TMP="$(mktemp -d /tmp/opencode/omnislash-loopback.XXXXXX)"
mkdir -p "$TMP/bin" "$TMP/logs"
go build -trimpath -o "$TMP/bin/omnislash" ./cmd/omnislash
go build -trimpath -o "$TMP/bin/omnislashd" ./cmd/omnislashd
go build -trimpath -o "$TMP/bin/fallback-target" ./lab/fallback-target
```

Транспортный конфиг: `trust_tier=trusted`, `allow_direct=true`,
`scope.enabled=true`, `scope.allow_hosts=["127.0.0.1"]`,
`scope.allow_ports=[3000,3001]`, `scope.allow_private=true`,
`scraper.enabled=false`, health отключён. Путь к файлу прокси должен
**не существовать** — пул намеренно пустой.

## 2. Цели и шлюз

```bash
"$TMP/bin/fallback-target" -addr 127.0.0.1:3000 -name juice &
python3 mock-3001.py &   # clean 200; +30 ms и увеличенный body при Transfer-Encoding
"$TMP/bin/omnislash" serve \
  -config "$TMP/transport.json" -proxies "$TMP/no-proxies.txt" \
  -no-health -listen 127.0.0.1:3128 -stats 127.0.0.1:9090 &
curl --noproxy '*' -fsS http://127.0.0.1:9090/stats
```

`mock-3001.py` добавляет широкий джиттер (IQR ≈ 15–25 мс) и 30 мс только на
мутированный запрос. Широкий заранее зарегистрированный σ нужен, чтобы
последовательный тест не останавливался на третьей паре и Layer-4 TDA успел
получить ≥4 выборок.

## 3. Демон

В конфиге демона три джоба: `local-diff-tda` (протокольный радар,
`robust_alpha=1e-6`, `anomaly_shift_ms=1000`, `pairs=8`), `user_a` и `user_b`
(две капсулы с `_omni_cb`, включённый `bizlogic`). Секреты задаются только в
окружении:

```bash
export OMNI_TOKEN_A=... OMNI_TOKEN_B=... OMNI_COOKIE_A=... OMNI_COOKIE_B=...
"$TMP/bin/omnislashd" -config "$TMP/daemon.json" -once
```

Для дашборда демон дополнительно поднимает control-порт:

```bash
"$TMP/bin/omnislashd" -config "$TMP/daemon.json"
curl --noproxy '*' -fsS http://127.0.0.1:7779/healthz
curl --noproxy '*' -fsS http://127.0.0.1:7779/stats
```

## 4. Что было получено

Фрагмент JSONL-аудита (`tda_summary` promotion из `result.tda_summary`):

```json
{
  "job": "local-diff-tda",
  "probe": "differential-fuzz",
  "tda_summary": {
    "points": [[52.361, 47.388, 52.722], [47.388, 52.722, 37.039]],
    "pairs": [
      {"birth": 23.899, "death": 35.929, "persistence": 12.030},
      {"birth": 23.899, "death": 35.929, "persistence": 12.030}
    ],
    "beta0": 1, "beta1": 0,
    "max_persistence": 12.030,
    "noise_threshold": 38.056,
    "samples": 8
  }
}
```

Разложение W²² пишется в `findings[].detail` (объект `W2Breakdown` в JSON не
сериализуется):

```json
{
  "kind": "differential_ttfb_robust",
  "confidence": "low",
  "detail": "hl_ms=41.548 w1_ms=35.613 w2sq=1369.692 shape=0.004 skew=3.065 source=backend_tail rho=0.983 log_e=4.042 n=3"
}
```

Бизнес-метрики двух капсул (только scores; raw-запросы и заголовки в аудит не
попадают):

```json
{
  "capsule": "user_b",
  "isolator": "4e7b0d92a1f6c835",
  "exchanges": 8,
  "pair_count": 8,
  "commutativity": {
    "score": 0.579984, "mdl": 1.0, "jsd": 0.371383, "w2_shape": 0.0
  },
  "access_findings": [
    {"kind": "BOLA", "confidence": "medium", "score": 0.579984, "mdl": 1.0,
     "jsd": 0.371383, "w2_shape": 0.0, "bdm": 0.634434}
  ],
  "blind_oracle": {"mutual_info": 0, "clusters": 0, "discriminate": false}
}
```

Ответ демона `/stats` на control-порту (порт шлюза `/stats` отдаёт только
счётчики пула):

```json
{
  "generated_at": "2026-11-29T18:37:42.969189039+05:00",
  "jobs": [{"name": "local-diff-tda", "last_run": "2026-11-29T18:37:30.658961474+05:00"}],
  "tda_summary": {"samples": 8, "beta0": 1, "beta1": 0,
                  "max_persistence": 17.07377417301493, "pairs": 4},
  "bizlogic": {"capsule": "user_a", "pair_count": 8,
               "commutativity": {"score": 0.399984, "mdl": 0.6, "jsd": 0.371383}}
}
```

## 5. Остановка

```bash
kill -TERM "$GW_PID" "$DAEMON_PID" "$MOCK_PID" "$TARGET_PID"
pgrep -af 'omnislashd|omnislash serve|fallback-target|mock-3001' || true
ss -ltnp | grep -E ':(3000|3001|3128|7779|9090)\b' || true
```
