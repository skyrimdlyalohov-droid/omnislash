#!/usr/bin/env bash
# Защита от случайного запуска через "source start.sh"
if [[ "${BASH_SOURCE[0]}" != "${0}" ]]; then
  echo "ОШИБКА: не запускайте через 'source'. Используйте: bash start.sh"
  return 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR" || exit 1

LOG_FILE="$ROOT_DIR/omnislash-start.log"
MAX_LOG_BYTES="${OMNI_LOG_MAX_BYTES:-52428800}"  # 50 MiB
RUN_DIR="$ROOT_DIR/.run"
MAIN_PID=$$
TOKEN_FILE="$ROOT_DIR/.gateway-token"
PID_FILE="$RUN_DIR/omnislash.pid"
DAEMON_PID_FILE="$RUN_DIR/omnislashd.pid"

mkdir -p "$RUN_DIR"
chmod 700 "$RUN_DIR" 2>/dev/null || true

# A random bearer token protects the loopback gateway from other local
# processes. The file is 0600 and the token is never echoed.
if [ ! -s "$TOKEN_FILE" ]; then
  umask 077
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 32 > "$TOKEN_FILE"
  else
    head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$TOKEN_FILE"
  fi
fi
chmod 600 "$TOKEN_FILE" 2>/dev/null || true

# Stop only processes whose executable is exactly our binary. This replaces
# pkill -x, which could terminate an unrelated binary with the same name.
stop_by_exe() {
  local name="$1" want pid exe
  want="$(readlink -f "$ROOT_DIR/bin/$name" 2>/dev/null || true)"
  [ -n "$want" ] || return 0
  for p in /proc/[0-9]*; do
    pid="${p#/proc/}"
    [ "$pid" = "$$" ] && continue
    exe="$(readlink -f "$p/exe" 2>/dev/null || true)"
    [ "$exe" = "$want" ] || continue
    kill -TERM "$pid" 2>/dev/null || true
  done
}

# Truncate at startup to bound cross-run growth; a watchdog snapshots and
# truncates during a long run.
: > "$LOG_FILE"
chmod 600 "$LOG_FILE" 2>/dev/null || true

die() {
  echo ""
  echo "[!] СБОЙ: $1"
  echo "Последние строки лога ($LOG_FILE):"
  tail -n 20 "$LOG_FILE" 2>/dev/null || true
  echo ""
  read -rp "Нажмите Enter, чтобы закрыть..." _
  exit 1
}

echo "=== [1/4] Проверка Go и сборка (ограничение потоков для защиты RAM) ==="
command -v go >/dev/null 2>&1 || die "Go не установлен или не в PATH"
GOMAXPROCS=2 make build daemon-build >>"$LOG_FILE" 2>&1 || die "Ошибка компиляции Go (см. $LOG_FILE)"

echo "=== [2/4] Подготовка config.json ==="
if [ ! -f config.json ]; then
  cp config.example.json config.json || die "Не найден config.example.json"
fi

python3 - <<'PY' >>"$LOG_FILE" 2>&1 || die "Ошибка Python при обновлении config.json"
import json, os

with open("config.json", "r", encoding="utf-8") as f:
    cfg = json.load(f)

cfg["strategy"] = "thompson"
cfg.setdefault("health", {})["enabled"] = True
cfg["health"]["concurrency"] = 25
cfg.setdefault("scraper", {})["enabled"] = True
cfg["scraper"]["concurrency"] = 32
cfg["scraper"].setdefault("prefilter", {})["concurrency"] = 600
cfg.setdefault("audit", {})["enabled"] = True
cfg.setdefault("stats", {})["listen"] = "127.0.0.1:9090"
cfg.setdefault("gateway", {})["listen"] = "127.0.0.1:3128"
try:
    with open(".gateway-token", "r", encoding="utf-8") as tf:
        token = tf.read().strip()
    if token:
        cfg["gateway"]["token"] = token
except OSError:
    pass

safety = cfg.setdefault("safety", {})
safety["enabled"] = True
deception = safety.setdefault("deception", {})
deception["enabled"] = True
deception["quarantine_secrets"] = True
deception["semantic_service"] = True
deception["semantic_required"] = True  # fail-closed: без скелета не деградируем молча
deception["semantic_addr"] = "127.0.0.1:8000"

cfg.setdefault("probe", {})["mutation_enabled"] = True

target = os.environ.get("OMNI_TARGET", "").strip()
if target:
    scope = cfg.setdefault("scope", {})
    scope["enabled"] = True
    hosts = scope.setdefault("allow_hosts", [])
    if target not in hosts:
        hosts.append(target)

with open("config.json", "w", encoding="utf-8") as f:
    json.dump(cfg, f, indent=2, ensure_ascii=False)
PY
# config.json holds the gateway bearer token; never leave it world-readable.
chmod 600 config.json 2>/dev/null || true

echo "=== [3/4] Калибровка весов ==="
if [ -f lab/calibrate-brain.sh ] && { [ ! -f state/learned_weights.json ] || [ "${FORCE_CALIBRATE:-0}" = "1" ]; }; then
  bash lab/calibrate-brain.sh >>"$LOG_FILE" 2>&1 || echo "[!] Калибровка пропущена (детали в $LOG_FILE)"
else
  echo "Калибровка пропущена: state/learned_weights.json уже существует (FORCE_CALIBRATE=1 для перезаписи)"
fi

echo "=== [4/4] Запуск сервисов ==="
PIDS=()
WATCHDOG_PID=""
cleanup() {
  echo ""
  echo "Остановка процессов Omnislash..."
  for pid in "${PIDS[@]}"; do
    kill "$pid" 2>/dev/null || true
  done
  [ -n "$WATCHDOG_PID" ] && kill "$WATCHDOG_PID" 2>/dev/null || true
  rm -f "$PID_FILE" "$DAEMON_PID_FILE" 2>/dev/null || true
  wait 2>/dev/null || true
}
trap cleanup EXIT INT TERM

# Чистим старые зависшие процессы: только свои бинарники, не чужие с тем же именем.
stop_by_exe omnislashd
stop_by_exe omnislash
sleep 0.3

# Bounded log: snapshot + truncate while the process keeps appending.
# Rotation is inlined so the background subshell never depends on function
# inheritance.
log_watchdog() {
  local size
  while :; do
    sleep 30
    kill -0 "$MAIN_PID" 2>/dev/null || exit 0
    size="$(stat -c %s "$LOG_FILE" 2>/dev/null || echo 0)"
    if [ "$size" -ge "$MAX_LOG_BYTES" ]; then
      cp -f "$LOG_FILE" "$LOG_FILE.1" 2>/dev/null || true
      chmod 600 "$LOG_FILE.1" 2>/dev/null || true
      : > "$LOG_FILE"
    fi
  done
}
log_watchdog &
WATCHDOG_PID=$!
PIDS+=("$WATCHDOG_PID")

# File-loaded proxies are an explicit operator decision. serve still runs them
# through the same strict admission funnel as scraper candidates, but open or
# untrusted proxies should come through scraper.sources by default.
# There is no safe way to pass an empty list: /dev/null parses as "proxy list
# is empty" and aborts. A path that does not exist yields fs.ErrNotExist, which
# serve treats as "start with an empty pool" and then fills from scraper.sources.
PROXY_FILE="${OMNI_PROXY_FILE:-proxies.txt}"
PROXY_FLAG=(-proxies /nonexistent/omnislash-empty.txt)
if [ "${OMNI_TRUST_FILE_PROXIES:-0}" = "1" ] && [ -s "$PROXY_FILE" ]; then
  PROXY_FLAG=(-proxies "$PROXY_FILE")
elif [ -s "$PROXY_FILE" ]; then
  echo "[i] $PROXY_FILE ignored: using strict scraper admission instead (set OMNI_TRUST_FILE_PROXIES=1 to override)"
fi

./bin/omnislash serve -config config.json "${PROXY_FLAG[@]}" >>"$LOG_FILE" 2>&1 &
SERVE_PID=$!
PIDS+=($SERVE_PID)
echo "$SERVE_PID" > "$PID_FILE"

sleep 1
if ! kill -0 "$SERVE_PID" 2>/dev/null; then
  die "omnislash serve упал сразу после запуска"
fi

# Active probing is opt-in. Never auto-start the example/lab daemon: it can
# point at an external target and (with trust_tier=trusted) bypass the proxy.
DAEMON_CFG="${DAEMON_CONFIG:-}"
if [ -n "$DAEMON_CFG" ] && [ -f "$DAEMON_CFG" ]; then
  PLAYBOOK_FLAG=()
  if [ -n "${DAEMON_PLAYBOOK:-}" ]; then
    PLAYBOOK_FLAG=(-playbook "$DAEMON_PLAYBOOK")
  fi
  ./bin/omnislashd -config "$DAEMON_CFG" -orchestrator "${PLAYBOOK_FLAG[@]}" >>"$LOG_FILE" 2>&1 &
  DAEMON_PID=$!
  PIDS+=("$DAEMON_PID")
  echo "$DAEMON_PID" > "$DAEMON_PID_FILE"
fi

echo "========================================="
echo "УСПЕШНО ЗАПУЩЕНО!"
echo "Dashboard : http://127.0.0.1:9090"
echo "Gateway   : http://127.0.0.1:3128 (Bearer-токен в .gateway-token)"
echo "Лог работы: tail -f omnislash-start.log"
echo "Нажмите Ctrl+C для выхода."
echo "========================================="

# If the core proxy exits, stop the watchdog/daemon instead of lingering.
wait "$SERVE_PID"
