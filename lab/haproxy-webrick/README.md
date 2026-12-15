# HAProxy -> WEBrick: локальный стенд T11 <-> S42 (CVE-2023-40225)

Локальный, воспроизводимый только на `127.0.0.1` стенд для пары из
`/tmp/http-garden/TROPHIES.md`:

- transducer bug 11 (`TROPHIES.md:650-659`) — HAProxy пересылает пустой
  `Content-Length`, если он идёт перед непустым;
- server bug 42 (`TROPHIES.md:484-492`) — WEBrick трактует первый пустой
  `Content-Length` как `0` и игнорирует последующий непустой.

Стенд показывает не только расхождение парсеров, но и эффект на **отдельное
TCP-соединение клиента**, запрос которого попадает в переиспользуемое
backend-соединение HAProxy -> WEBrick. Это лабораторный аргумент для
инженерного разбора, а не заявление об универсальной эксплуатации.

## Что именно воспроизводится

### 1. Причина на стороне HAProxy

В уязвимой ревизии `7ab4949ef107a7088777f954de800fe8cf727796`
(`src/h1.c:30-93`, upstream:
<https://github.com/haproxy/haproxy/blob/7ab4949ef107a7088777f954de800fe8cf727796/src/h1.c#L30-L93>)
функция `h1_parse_cont_len_header` обходит значение заголовка циклом
`while (++word.ptr < e)`. Для пустого значения цикл не выполняется, ошибка не
возвращается, `H1_MF_CLEN` не выставляется. Следующий `Content-Length` с числом
разбирается как обычный заголовок, задаёт `body_len`, но пустой заголовок
остаётся в списке и уходит в backend.

Фикс `6492f1f29d738457ea9f382aca54537f35f9d856`
(<https://github.com/haproxy/haproxy/commit/6492f1f29d738457ea9f382aca54537f35f9d856>)
добавляет явную проверку пустого заголовка/значения (`src/h1.c:40-44` в
исправленной ревизии) и отклоняет такой запрос.

### 2. Причина на стороне WEBrick

В уязвимой ревизии `649604ef939b2daa781a1c7736233e246002106c` gem сообщает
версию `1.8.1`:

- `lib/webrick/httprequest.rb:318-322`: `self['content-length']` для нескольких
  значений возвращает `value.join(", ")`, то есть строку вида `", 38"`;
- `lib/webrick/httprequest.rb:511-528`, строка 519: `read_body` использует
  `@remaining_size ||= self['content-length'].to_i`. В Ruby `", 38".to_i == 0`,
  поэтому первый запрос считается запросом без тела, а оставшиеся байты
  разбираются как следующий запрос на keep-alive соединении.

Фикс WEBrick PR #120 (`a115427168367909b95474e7173cdc5088ec6149`,
<https://github.com/ruby/webrick/pull/120>) добавляет в `read_header`
проверку нескольких/некорректных `Content-Length` и отвечает `400 Bad Request`
(`lib/webrick/httprequest.rb:483-489` в исправленной ревизии).

> Обе ревизии WEBrick — уязвимая и исправленная — печатают `webrick 1.8.1`.
> Ревизия проверяется по label `org.opencontainers.image.revision` в
> `evidence/provenance.txt`, а не по строке версии gem.

### 3. Эффект на отдельного клиента

PoC использует два независимых TCP-соединения к одному frontend-порту:

1. **Attacker connection** отправляет `GET /outer-tN` с двумя заголовками:
   пустым `content-length:` и числовым `content-length: 57` (для `t0..t4`).
   Тело запроса — 57-байтовый блок заголовков `POST /evil-tN` с
   `content-length: 38`.
2. HAProxy считает 57 байт телом outer-запроса, пересылает в backend оба
   заголовка `Content-Length` и этот 57-байтовый блок.
3. WEBrick отвечает `200` на `GET /outer-tN` (первый `Content-Length` даёт
   `to_i == 0`), затем разбирает следующий запрос `POST /evil-tN` и ждёт
   38 байт тела.
4. Через 20 мс отдельное соединение **victim connection** отправляет
   `GET /victim-tN` с `Connection: close`. HAProxy берёт то же переиспользованное
   backend-соединение (`http-reuse always`), удаляет hop-by-hop
   `Connection: close` и пересылает 38 байт
   `GET /victim-tN HTTP/1.1\r\nhost: lab\r\n\r\n` — ровно как тело
   `POST /evil-tN`.

В результате victim получает `200`, но в JSON-эхе WEBrick это ответ на
`POST /evil-tN`, а `body` содержит собственный GET victim-запроса. В логах
WEBrick для positive-кейса есть `GET /outer-tN` и `POST /evil-tN 200`, а
отдельного `GET /victim-tN` в этом же окне нет (в `no-reuse` он появляется,
потому что там victim идёт отдельным backend-соединением).
Инструментация `webrick/garden.rb` возвращает `peer_addr`/`peer_port`; в
positive-кейсе у attacker и victim одинаковый backend peer port при разных
frontend local port, что и фиксируется проверкой `backend_peer_port_same`.

## Матрица версий и контролей

Все host-порты опубликованы только на `127.0.0.1`.

| Порт | HAProxy | WEBrick | Режим PoC | Назначение |
|---:|---|---|---|---|
| 18223 | `7ab4949ef107...` (vuln) | `649604ef939b...` (vuln) | `positive` | Позитивный кейс, 5 испытаний |
| 18224 | `7ab4949ef107...` (vuln) | `a11542716836...` (fixed) | `reject` | Негативный контроль: фикс WEBrick |
| 18225 | `6492f1f29d73...` (fixed) | `649604ef939b...` (vuln) | `reject` | Негативный контроль: фикс HAProxy |
| 18226 | `6492f1f29d73...` (fixed) | `a11542716836...` (fixed) | `reject` | Негативный контроль: оба фикса |
| 18227 | `7ab4949ef107...` (vuln) | `649604ef939b...` (vuln) | `no-reuse` | Контроль: `http-reuse never` на backend |

Последний прогон (подробности в `evidence/summary.md`):

| Кейс | Испытаний | Ожидание выполнено | Cross-user эффект | Один backend peer port |
|---|---:|---:|---:|---:|
| `vuln-vuln` | 5 | 5 | 5 | 5 |
| `webrick-fixed` | 3 | 3 | 0 | 0 |
| `haproxy-fixed` | 3 | 3 | 0 | 0 |
| `fixed-fixed` | 3 | 3 | 0 | 0 |
| `no-reuse` | 3 | 3 | 0 | 0 |

- В `webrick-fixed` атакующий получает `400` от WEBrick (через HAProxy), а
  victim — чистый `200 GET /victim-tN`.
- В `haproxy-fixed` и `fixed-fixed` атакующий получает `400` уже от HAProxy, а
  victim — чистый `200 GET /victim-tN`.
- В `no-reuse` атакующий всё ещё получает `200 /outer-tN` (parser desync
  сохраняется; в логах WEBrick виден `POST /evil-tN` с `400 invalid body size`
  из-за недочитанного тела), но victim попадает в другое backend-соединение и
  получает чистый `200 GET /victim-tN`; `backend_peer_port_same=0`. Это
  показывает, что для наблюдаемого cross-client эффекта в данном стенде
  существенен reuse, а не только сам факт parser differential.

## Запуск

Требования: Docker + Compose, Python 3.10+ (stdlib only; для сборки образов
нужен доступ к GitHub и Debian-пакетам, сам прогон PoC — только loopback).

```bash
cd lab/haproxy-webrick

# сборка, позитивный кейс, все контроли, provenance, логи, затем остановка
./run.sh

# оставить контейнеры запущенными для ручного изучения
./run.sh --keep

# изменить число испытаний
TRIALS_POS=5 TRIALS_NEG=3 ./run.sh

# остановить контейнеры после --keep
docker compose -f docker-compose.yml down -v
```

`run.sh` возвращает `0`, только если baseline `GET` и все ожидания во всех
пяти кейсах выполнены. `poc.py` отказывается работать с любым хостом, кроме
`127.0.0.1`, `localhost`, `::1`.

Ручной запуск одного кейса:

```bash
python3 poc.py --host 127.0.0.1 --port 18223 --mode positive \
  --trials 5 --label vuln-vuln \
  --output evidence/vuln-vuln.json --markdown evidence/vuln-vuln.md
```

## Evidence

`evidence/` содержит результат последнего прогона:

- `vuln-vuln.json` и остальные `*.json` — сырые байты запросов и ответов в
  base64 (`request_b64`, `response_b64`), SHA-256, длины, расшифрованные
  `echo`-поля, локальные порты клиентов, `peer_addr`/`peer_port`, `checks` и
  `summary`;
- `*.md` — читаемая сводка по каждому кейсу;
- `summary.md` — итоговая таблица;
- `provenance.txt` — container id, image id, commit label, версии HAProxy/Ruby/
  WEBrick и build-опции HAProxy;
- `container-logs.txt` — логи HAProxy и WEBrick из контейнеров.

Ключевые проверки в JSON:

- `separate_frontend_connections` — у attacker и victim разные локальные порты
  frontend-соединений;
- `backend_peer_port_same` — в эхе обоих запросов совпадает backend peer port
  (одно TCP-соединение HAProxy -> WEBrick);
- `victim_poisoned` — victim получил `POST /evil-tN` с телом, равным
  пересланному GET victim;
- `cross_user_effect` — выставлен только при одновременном выполнении
  `separate_frontend_connections`, `attacker_outer_ok`, `victim_poisoned` и
  `backend_peer_port_same`.

## Ограничения и честные границы

- **Только lab/owned systems.** Стенд не обращается к внешним целям и не
  предназначен для WAF/IDS evasion или скрытности; это соответствует
  `MANIFESTO.md:5-10,12-23,64-65` и `ARCHITECTURE.md:62-66`.
- **Cross-client эффект требует reuse backend-соединения.** Показан захват
  следующего запроса, который HAProxy направил в то же соединение с backend.
  Без reuse (`no-reuse`) эффект на victim в этом стенде не наблюдается.
- **Не универсальный exploit.** Продемонстрирован desync на pinned паре
  HAProxy/WEBrick с конкретным конфигом (`http-reuse always`,
  `option http-buffer-request`, один backend). Не проверялись другие
  конфигурации, TLS/HTTP/2, балансировка на несколько backend и реальное
  приложение с аутентификацией/сессиями; echo-сервер лишь показывает, какой
  запрос разобрал WEBrick.
- **Версии исходников pinned, но base images не закреплены digest'ами.**
  `Dockerfile.haproxy` использует `debian:bookworm-slim`,
  `Dockerfile.webrick` — `ruby:3.3-slim-bookworm`; source-коммиты и версии
  runtime проверяются в `provenance.txt`. Полная bit-for-bit воспроизводимость
  сборки не заявлена.
- **Сеть стенда.** Порты слушают только `127.0.0.1`, у compose-сети отключён
  IP masquerade; сборка образов требует доступа к GitHub/apt, но во время
  прогона PoC внешние цели не используются. Конфигурация HAProxy не должна
  переноситься в production.
- **Ничего не импортируется в production-код OmniSlash.** Стенд не требует
  изменений Go/Python core: его файлы находятся в `lab/haproxy-webrick/`,
  плюс в корневой `README.md` добавлена ссылка на этот README. Фактические
  изменения в рабочем дереве вне стенда в этот отчёт не входят.
