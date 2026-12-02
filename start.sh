#!/usr/bin/env bash
# Защита от случайного запуска через "source start.sh"
if [[ "${BASH_SOURCE[0]}" != "${0}" ]]; then
  echo "ОШИБКА: не запускайте через 'source'. Используйте: bash start.sh"
  return 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR" || exit 1

LOG_FILE="$ROOT_DIR/omnislash-start.log"
: > "$LOG_FILE"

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
cfg["scraper"]["concurrency"] = 25
cfg["scraper"].setdefault("prefilter", {})["concurrency"] = 32
cfg.setdefault("audit", {})["enabled"] = True
cfg.setdefault("stats", {})["listen"] = "127.0.0.1:9090"
cfg.setdefault("gateway", {})["listen"] = "127.0.0.1:3128"

safety = cfg.setdefault("safety", {})
safety["enabled"] = True
deception = safety.setdefault("deception", {})
deception["enabled"] = True
deception["quarantine_secrets"] = True
deception["semantic_service"] = True
deception["semantic_required"] = False  # безопасно: не уронит скан при таймауте воркера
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

echo "=== [3/4] Калибровка весов ==="
if [ -f lab/calibrate-brain.sh ]; then
  bash lab/calibrate-brain.sh >>"$LOG_FILE" 2>&1 || echo "[!] Калибровка пропущена (детали в $LOG_FILE)"
fi

echo "=== [4/4] Запуск сервисов ==="
PIDS=()
cleanup() {
  echo ""
  echo "Остановка процессов Omnislash..."
  for pid in "${PIDS[@]}"; do
    kill "$pid" 2>/dev/null || true
  done
  wait 2>/dev/null || true
}
trap cleanup EXIT INT TERM

# Чистим старые зависшие процессы на портах 9090/3128, если остались
pkill -x "omnislash" 2>/dev/null || true
pkill -x "omnislashd" 2>/dev/null || true
sleep 0.3

PROXY_FLAG=()
[ -s "proxies.txt" ] && PROXY_FLAG=(-proxies "proxies.txt")

./bin/omnislash serve -config config.json "${PROXY_FLAG[@]}" >>"$LOG_FILE" 2>&1 &
SERVE_PID=$!
PIDS+=($SERVE_PID)

sleep 1
if ! kill -0 "$SERVE_PID" 2>/dev/null; then
  die "omnislash serve упал сразу после запуска"
fi

DAEMON_CFG="${DAEMON_CONFIG:-examples/daemon/daemon.json}"
FIRST_PLAYBOOK="$(ls playbooks/*.json 2>/dev/null | head -n 1 || true)"
PLAYBOOK_FLAG=()
[ -n "$FIRST_PLAYBOOK" ] && PLAYBOOK_FLAG=(-playbook "$FIRST_PLAYBOOK")

if [ -f "$DAEMON_CFG" ]; then
  ./bin/omnislashd -config "$DAEMON_CFG" -orchestrator "${PLAYBOOK_FLAG[@]}" >>"$LOG_FILE" 2>&1 &
  PIDS+=($!)
fi

echo "========================================="
echo "УСПЕШНО ЗАПУЩЕНО!"
echo "Dashboard : http://127.0.0.1:9090"
echo "Gateway   : http://127.0.0.1:3128"
echo "Лог работы: tail -f omnislash-start.log"
echo "Нажмите Ctrl+C для выхода."
echo "========================================="

wait
