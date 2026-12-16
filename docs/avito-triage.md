# Avito B2B: offline-триаж 15 кандидатов

Документ фиксирует итог разбора архивных артефактов `runs/avito-b2b-*`.
**Живые запросы в рамках этого триажа не выполнялись.** Все выводы получены
только из сохранённых JSONL и модульных тестов.

## 1. Граница и метод

- Источники: `runs/avito-b2b-mutation-fsm/{audit.jsonl,audit-final2.jsonl}`,
  `runs/avito-b2b-pass1..pass7/*.jsonl`. Каталог `runs/active/*` не использовался.
- Изоляция на момент разбора: `pgrep -af "omnislash daemon"` — пусто,
  `pgrep -a caido-cli` — только `PID 9610 ./caido-cli --no-open --no-sync`
  (не трогался).
- Отбор кандидатов воспроизводим: уникальный `target`, у которого есть хотя бы
  один `finding` с `confidence` `medium` или `high`. Таких ровно 15.
  Нумерация C1..C15 ниже — по числу таких finding, затем по имени хоста.
  В более ранней ручной нумерации «#8» был `rocketchat-test`; здесь он C10.
- Проверка границы доверия: офлайн-реплей архивных обменов через пару
  `BellQueueCorrelator` + `InternalACLOracle` (`/tmp/opencode/avito-replay`),
  который **не устанавливает соединений** — все байты берутся из архива.

## 2. Матрица триажа

| ID | Хост | Сигнал из архива | Статусы | Вердикт |
|----|------|------------------|---------|---------|
| C1 | `mt.avito.ru` | `desync_confirmed` ×14, `engine_fault` ×23 | 200 / 400 / 200 | зацепка, не подтверждено |
| C2 | `pro32.avito.ru` | `desync_confirmed`, `differential_status` ×45, `Timing_Desync` ×2 | 200 ↔ 501 | зацепка, не подтверждено |
| C3 | `projects.avito.ru` | `space_before_colon` 200→400 | 400/200/200/400 | корзина |
| C4 | `start.avito.ru` | `neighbor_shift` 200→200 | 200×4 | корзина |
| C5 | `jobs.projects.avito.ru` | `space_before_colon` 200→400 | 400/200/… | корзина |
| C6 | `dfas.avito.ru` | `jitter_gate_reject` IQR 555 ms > 400 ms | — | корзина |
| C7 | `ccg-prod.avito.ru` | `Timing_Desync` z=−10.196 | 301×4 | корзина |
| C8 | `mattermost-test.avito.ru` | `Timing_Desync` z=2.470 | 301×4 | корзина |
| C9 | `mydrive.avito.ru` | `Timing_Desync` z=2.253 + `smuggle_chain_unconfirmed` | 301×6 | корзина |
| C10 | `rocketchat-test.avito.ru` | `neighbor_shift` 0→301 | 301×3 | закрыт (артефакт пула) |
| C11 | `support.avito.ru` | `Timing_Desync` z=−2.737 + `smuggle_chain_unconfirmed` | 404×6 | корзина |
| C12 | `webext.avito.ru` | `Timing_Desync` z=2.104 | 301×4 | корзина |
| C13 | `wwwy.avito.ru` | `Timing_Desync` z=−4.131 | 301×4 | корзина |
| C14 | `osiam.avito.ru` | `jitter_gate_reject` IQR 227 ms > 200 ms, dial/TLS errors | — | корзина |
| C15 | `bi-test.avito.ru` | `te_obfuscation` 301→501 | 301/301/501/301 | корзина |

Обоснование корзины (12 строк):

- **C3, C5** — `space_before_colon` (`User-Agent : …`) ожидаемо даёт 400 у
  строгого парсера. Это разбор заголовка, не рассинхронизация очереди; маркеры
  `_omni_cb` остаются в собственных запросах и не появляются в ответах на другие капсулы.
- **C4** — `neighbor_shift` с тем же статусом 200→200: сдвига состояния нет,
  сработала перестановка пар/keep-alive.
- **C6, C14** — шум пула прокси и TLS-fingerprint отказы; ни одного
  прикладного ответа, который можно было бы атрибутировать.
- **C7, C8, C12, C13** — `Timing_Desync` на неизменном статусе 301; отрицательный
  z означает лишь, что мутированный запрос быстрее; джиттер транспорта.
- **C9, C11** — `smuggle_chain_unconfirmed`: маркер `GGET` не появился за 3
  попытки, значит существа цепочки нет.
- **C15** — `501 Unsupported transfer encoding` от прокси при `te_obfuscation`:
  это отказ принять кодирование, а не ответ другого пользователя.

## 3. Пара-контур на двух зацепках

Результат офлайн-реплея (`go run /tmp/opencode/avito-replay`):

```
baseline 403 BDM=0.6227
mt:     BDM 0.4251/0.5477/0.4251, JSD vs 403 = 0.8134/1.0000/0.8134
        CHSH S=2.000 violated=false margin=0.000
        B-маркеров нет ни в одном из 3 обменов
pro32:  BDM 0.3956/0.3743, JSD vs 403 = 1.0000/0.0000
        CHSH S=2.000 violated=false margin=0.000
        B-маркеров нет ни в одном из 20 обменов
        ACL: bypass не найден на 6 деформациях
coupled control:     S=2.736 violated=true  margin=0.184
independent control: S=0.168 violated=false margin=0.253
```

Интерпретация:

- **C1 `mt`**: `400` — это `api.user.login.blank_pwd.app_error` («Password field
  must not be blank»), т.е. легитимный прикладной ответ на пустой пароль, а не
  чужой ответ. В логах нет ни одного `B_` маркера, поэтому
  `QueueSignatureOutcome` = −1 во всех выборках и `S` ровно 2.000
  (классическая граница, без нарушения). Синтетический
  `ACL bypass status=400 score=0.5875 BDMShift=0.075 JSD=1.0000` **не является**
  байпассом: он получен против вымышленного 403-бейзлайна, которого в архиве
  для `/api/v4/users/login` нет.
- **C2 `pro32`**: все 20 обменов — чередование 200 (JSON конфигурации приложения)
  и 501 (`Unsupported transfer encoding`). 501 — ответ слоя трансляции на
  деформацию `Transfer-Encoding`, а не сдвинутый ответ соседней капсулы.
  ACL-оракул не нашёл байпасса ни на одной из 6 деформаций.
- Санбокс-контроль показывает, что сам контур работоспособен: сцеплённая
  очередь даёт нарушение с запасом 0.184, независимый шум — нет.
  Тогда отсутствие нарушения на архиве означает отсутствие сцепления в данных,
  а не поломку измерителя.

Дополнительно (`go test ./probe/ -count=1`) PASS:
`TestStatusZeroIsTransportNotNeighborShift`,
`TestBellQueueCorrelatorSeparatesCouplingFromNoise`,
`TestBrownianBridgeSyncPinsEndpointAndIsolatesCapsuleTags`,
`TestInternalACLOracleDetectsMaskedBypassViaBDMAndJSD`.

## 4. C10 `rocketchat-test`: почему закрыт

`neighbor_shift 0→301` возник из старого пула прокси: ответ с `status=0`
означал «транспорт не вернул HTTP-ответ», а не сдвинутый ответ соседа.
Фикс зафиксирован в `77514c2` (Add five-layer diagnostic contour …),
регрессионный тест `TestStatusZeroIsTransportNotNeighborShift` проходит
на текущем HEAD. Повторного 0→301 в более поздних проходах нет. Кандидат
закрыт как артефакт инфраструктуры.

## 5. Итог

- Из 15 кандидатов: **12 в корзину**, **2 зацепки без подтверждения**
  (C1, C2), **1 закрыт как артефакт** (C10).
- Граница доверия по доступным архивным данным **не пробита**: нет ни одного
  ответа, который можно было бы приписать второй капсуле; CHSH не нарушен;
  ACL-байпасса нет.
- Выплата/баунти-отчёт по этим данным **необоснованны**. Для реального
  подтверждения нужен живой A/B-прогон, но только при документально
  подтверждённом скоупе и на собственной изолированной инфраструктуре —
  не через чужие анонимные прокси, поскольку request smuggling по своей
  природе может задеть чужие запросы, проходящие через те же соединения.
- Единственное изменение в рабочем дереве — этот документ; `git push` не
  выполнялся; HEAD `a2cf664` (`main...origin/main [ahead 1]`).
