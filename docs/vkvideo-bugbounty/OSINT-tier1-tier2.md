# OSINT — VK Video Tier1/Tier2 (пассивный, 2026-12-02)

> Только пассивный сбор (DNS/CT). Никакого активного сканирования/флуда. Перед тестированием любого хоста сверяйся со скоупом программы.

## Scope (из правил)

- **Tier1:** `vkvideo.ru`, `m.vkvideo.ru`, `api.vkvideo.ru`
- **Tier2:** `live.vkvideo.ru`, `api.live.vkvideo.ru`

## DNS (A/host resolution, getent)

| Host | Observed A records |
|---|---|
| `vkvideo.ru` | 87.240.129.133, 93.186.225.194, 87.240.132.72, 87.240.132.78, 87.240.137.164 |
| `m.vkvideo.ru` | 87.240.132.67, 87.240.132.78, 87.240.132.72, 93.186.225.194, 87.240.129.133 |
| `api.vkvideo.ru` | 87.240.137.207, 87.240.137.208, 87.240.190.75, 87.240.137.206, 87.240.137.130 |
| `live.vkvideo.ru` | 89.221.236.4 |
| `api.live.vkvideo.ru` | 89.221.236.4 (CNAME/alias observed alongside live.vkvideo.ru in getent output) |

## Certificate Transparency (crt.sh, passive)

In-scope names observed in certs: `vkvideo.ru`, `*.vkvideo.ru`, `m.vkvideo.ru`, `*.m.vkvideo.ru`, `api.vkvideo.ru`, `live.vkvideo.ru`, `*.live.vkvideo.ru`.

**Observed but NOT in listed Tier1/Tier2 scope (verify before any testing):**
- `proxy.vkvideo.ru`
- `proxy-test.vkvideo.ru`

Also seen in SANs on shared VK certs: `*.vk.com` certs include vkvideo names — not a separate test target.

## Notes

- `api.vkvideo.ru` appeared on certs also as `api.vkvideo.ru` / `*.api.vk.ru` SAN in older CT entries; confirm actual endpoint ownership/scope before testing.
- `live.vkvideo.ru` and `api.live.vkvideo.ru` currently resolve to same IP (89.221.236.4) — possible shared frontend; treat as separate logical targets but same infra risk for rate/stop rules.
- No active HTTP probing performed in this OSINT pass beyond DNS/CT lookups.

## Suggested next in-scope steps (manual, ≤10 rps, own accounts)

1. Capture your own browser/HAR on Tier1 (`vkvideo.ru`, `m.vkvideo.ru`, `api.vkvideo.ru`) while logged into your own account; extract endpoints/object IDs.
2. Prioritize IDOR/BOLA on `api.vkvideo.ru` with own A/B accounts.
3. Check upload/publish/edit flows for owner binding (own accounts only).
4. Only after manual baseline: targeted raw/H2 differential tests with Omnislash, one endpoint at a time, stop on 429/503.

## Light active recon (2026-12-02, 10 req total, 1s delay, GET/HEAD only)

| Target | Status | Notes |
|---|---:|---|
| `https://vkvideo.ru/` | 418 | `server: kittenx`, `x-frontend`, `x-trace-id`, `server-timing`; no body. Likely bot/expectation gate - needs browser-like flow/cookies from own session. |
| `https://m.vkvideo.ru/` | 418 | Same kittenx/front pattern. |
| `https://api.vkvideo.ru/` | 404 | `application/json`, len 54. `/method/`, `/v1/`, `/video/` also 404 same size - needs real API paths from own HAR. |
| `https://live.vkvideo.ru/` | 200 | Large HTML app shell. References `api.live.vkvideo.ru`, `auth.live.vkvideo.ru` oauth endpoints, embed/app paths. |
| `https://api.live.vkvideo.ru/` | 404 | `text/plain`, len 0. `/api/`, `/api/v1/`, `/v1/`, `/v2/` also 404 - needs real endpoints from own HAR. |

## Observed in-scope attack surface hints

- `api.vkvideo.ru` (Tier1) — JSON API; likely object IDs for videos/playlists/users/catalog; prime for IDOR/BOLA with own A/B.
- `api.live.vkvideo.ru` (Tier2) — API backend for live; auth via `auth.live.vkvideo.ru` OAuth flows (auth host scope needs confirmation).
- `live.vkvideo.ru` (Tier2) — web app, OAuth redirect/embed endpoints; CSRF/state-changing flow review on own account.
- `vkvideo.ru` / `m.vkvideo.ru` (Tier1) — 418 on bare GET; likely requires normal browser session/cookies; test via own browser-captured requests, not blind fuzz.

## Not observed / needs own HAR

Real endpoint paths, parameters, object ID formats, auth headers/cookies, upload/publish flows, GraphQL/REST schemas. Provide redacted HAR from your own session to map safely.

## Unauth checks (robots, light endpoints, 2026-12-02)

| Check | Result | Note |
|---|---|---|
| `vkvideo.ru/robots.txt` | 200 | Disallows: `away.php`, `/login`, `/liked,/history,/my,/subscriptions,/watch-later`, `?q=*`, `clips/hashtag/*`; Allows: `video-*`, `video*_*`, `video_*.php`; Sitemap: `https://vkvideo.ru/sitemap.xml` |
| `m.vkvideo.ru/robots.txt` | 200 | Similar to desktop + `/like*` disallow, extra Clean-param |
| `api.vkvideo.ru/robots.txt` | 200 | `Allow: /video_rss.php*`, `Disallow: /` |
| `api.vkvideo.ru/video_rss.php` (no params) | 404 JSON `{"error":{"error_code":3,"error_msg":"Not found"}}` | Endpoint exists in policy; likely needs valid params - do not blind-fuzz, get from own HAR/browser |
| `api.vkvideo.ru` OPTIONS | 404, no ACAO reflection | No obvious CORS misconfig on root |
| `live.vkvideo.ru/robots.txt` | 200 | Disallows app/settings, community, analytics, studio, embed, purchase, utm params; Sitemap present |
| `api.live.vkvideo.ru/robots.txt` | 200 (empty body) | No hints |

## Unauth vuln hypothesis (needs manual confirmation, own account where required)

- **IDOR/BOLA on `api.vkvideo.ru`**: highest value, but needs real object IDs from own A/B sessions. No blind guessing.
- **Public endpoint param handling (`video_rss.php`, video pages)**: possible injection/reflection/SSRF only if params identified from legit traffic; test minimally, manually.
- **live.vkvideo.ru embed/oauth redirect flows**: open redirect only reportable with security impact (token theft) per VK rules; `away.php` excluded. Manual browser flow required.
- **H1/H2 desync on frontends (kittenx)**: Omnislash-strong, but needs carefully chosen benign endpoint + byte-exact PoC + negative control; do not run broad.
- **No obvious unauth CORS/missing-header quick win** observed in light checks; live.vkvideo.ru sets HSTS, XFO DENY, XCTO nosniff, Referrer-Policy.
