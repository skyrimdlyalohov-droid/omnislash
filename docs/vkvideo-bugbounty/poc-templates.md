# Шаблоны доказательств (ручная проверка)

Все примеры — шаблоны. Подставляй только свои аккаунты/токены. Секреты редактируй перед отправкой.

## 1. Базовый HTTP/curl шаблон

```bash
# Negative control / baseline
curl -sS -i --max-time 15 \
  -X GET 'https://TARGET/path' \
  -H 'User-Agent: Mozilla/5.0 (X11; Linux x86_64) BugBounty-Manual/1.0' \
  -H 'Accept: application/json' \
  -H 'Authorization: Bearer <REDACTED_OWN_TOKEN_A>'

# Test case
curl -sS -i --max-time 15 \
  -X GET 'https://TARGET/path?param=value' \
  -H 'User-Agent: Mozilla/5.0 (X11; Linux x86_64) BugBounty-Manual/1.0' \
  -H 'Accept: application/json' \
  -H 'Authorization: Bearer <REDACTED_OWN_TOKEN_A>'
```

Фиксируй: статус, ключевые заголовки, релевантный фрагмент тела, время, разницу с контролем.

## 2. IDOR/BOLA (только свои аккаунты A/B)

```bash
# Account A requests own object
curl -sS -i 'https://api.vkvideo.ru/<endpoint>/<OWN_ID_A>' \
  -H 'Authorization: Bearer <REDACTED_A>'

# Account A requests own object B (should be denied)
curl -sS -i 'https://api.vkvideo.ru/<endpoint>/<OWN_ID_B>' \
  -H 'Authorization: Bearer <REDACTED_A>'
```

Доказательство: явная разница ответов + подтверждение, что B принадлежит твоему аккаунту B. Никаких чужих ID.

## 3. SSRF (минимальный, безопасный impact-доказательный)

> Только если есть гипотеза внутреннего ресурса VK. XSPA во внешние сети не принимается. Не использовать запрещённые SSRF-прокси.

```bash
# Baseline: harmless controlled URL you own/allowed control endpoint (if program allows) or invalid URL
curl -sS -i 'https://TARGET/<endpoint>' \
  -H 'Authorization: Bearer <REDACTED_OWN>' \
  --data-urlencode 'url=<CONTROL_VALUE>'

# Test: candidate internal target - ONLY when justified and safe
# Document full request/response; do not exfiltrate sensitive data.
```

В отчёте: что именно доказывает обращение к внутреннему ресурсу VK, какой ответ виден (полный/частичный), почему это не внешний XSPA.

## 4. Server-side injection (минимальный PoC)

> RCE/SQLi/LFI/LFR/SSTI: только минимальный PoC. Не выходить за пределы без разрешения VK.

```bash
# SQLi time-based MINIMAL example (only if safe and authorized)
# Measure baseline vs injected; keep rate low.
curl -sS -o /dev/null -w 'code=%{http_code} time=%{time_total}\n' \
  'https://TARGET/<endpoint>?id=<SAFE_VALUE>'

curl -sS -o /dev/null -w 'code=%{http_code} time=%{time_total}\n' \
  'https://TARGET/<endpoint>?id=<SAFE_VALUE_INJECTION_SLEEP>'
```

Для LFI/LFR — только минимально необходимое подтверждение (например `/etc/passwd` или `hostname`) и только если это прямо нужно для доказательства; не читать внутренние файлы/секреты.

## 5. CSRF/XSS доказательство

- **CSRF:** показать state-changing запрос без валидного anti-CSRF/Origin проверки, в браузере, на своём аккаунте. Скрин/видео до/после.
- **XSS:** показать выполнение в реальном браузере (alert/DOM proof) и контекст; приложить raw request/response. Без self-XSS/CSP-blocked без выполнения.

## 6. Пакет доказательств

```text
evidence/
  001_baseline.har or 001_baseline.http
  002_poc.http
  003_poc.curl.txt
  004_screenshot.png / video.mp4
  notes.md (redacted)
```

Редактируй: `Authorization`, cookies, session, PII, приватные ID, внутренние токены. Сохраняй оригиналы локально, не коммить секреты.
