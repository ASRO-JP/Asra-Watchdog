#!/bin/bash
# Asra ログ調査システム 起動（モデルサーバー + Web UI）
# 使い方:
#   ./start.sh              常駐起動（ターミナルを閉じても動き続ける。既定）
#   ./start.sh --foreground フォアグラウンド起動（Ctrl-Cで止まる）
#   ./start.sh --demo       デモモードで常駐起動
#   ./start.sh stop         停止
#   ./start.sh status       状態確認
#   ./start.sh restart      再起動
# 常駐するかどうかは設定画面の「ターミナルを閉じても常駐する」でも変えられる
# （config.json の daemon。--foreground / --daemon 指定が優先）。
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE"
WEBUI_PIDFILE="$HERE/webui.pid"
LLAMA_PIDFILE="$HERE/llama.pid"

pid_alive() { [ -f "$1" ] && kill -0 "$(cat "$1" 2>/dev/null)" 2>/dev/null; }

config_value() { # config_value <key> <default>
  python3 - "$HERE/config.json" "$1" "$2" <<'PY' 2>/dev/null || echo "$2"
import json, sys
try:
    with open(sys.argv[1], encoding="utf-8") as f:
        v = json.load(f).get(sys.argv[2], sys.argv[3])
    print(str(v).lower() if isinstance(v, bool) else v)
except Exception:
    print(sys.argv[3])
PY
}

stop_all() {
  local stopped=0 pids=""
  for pf in "$WEBUI_PIDFILE" "$LLAMA_PIDFILE"; do
    if pid_alive "$pf"; then
      pid="$(cat "$pf")"
      pids="$pids $pid"
      # 常駐時は setsid で独立したプロセスグループ。子（webui.py）ごと止める
      kill -TERM -- "-$pid" 2>/dev/null || kill "$pid" 2>/dev/null || true
      stopped=1
    fi
    rm -f "$pf"
  done
  # 実際に止まるまで待つ（更新後の再起動でポート競合しないため）
  for pid in $pids; do
    for _ in $(seq 1 50); do
      kill -0 "$pid" 2>/dev/null || break
      sleep 0.1
    done
    if kill -0 "$pid" 2>/dev/null; then
      kill -KILL -- "-$pid" 2>/dev/null || kill -KILL "$pid" 2>/dev/null || true
    fi
  done
  if [ "$stopped" = 1 ]; then echo "停止しました"; else echo "動いていません"; fi
}

case "${1:-}" in
  stop) stop_all; exit 0;;
  status)
    if pid_alive "$WEBUI_PIDFILE"; then
      echo "常駐中 (webui pid $(cat "$WEBUI_PIDFILE"), 管理画面 http://127.0.0.1:$(config_value port 8765)/)"
    else
      echo "停止中（./start.sh で起動）"
    fi
    pid_alive "$LLAMA_PIDFILE" && echo "llama-server 常駐中 (pid $(cat "$LLAMA_PIDFILE"))" || true
    exit 0;;
  restart) stop_all; sleep 1; shift || true;;
esac

# 常駐 or フォアグラウンド決定（引数 > config.json の daemon > 既定=常駐）
DAEMON="$(config_value daemon true)"
ARGS=()
for a in "$@"; do
  case "$a" in
    --foreground) DAEMON=false;;
    --daemon) DAEMON=true;;
    *) ARGS+=("$a");;
  esac
done

if [ "$DAEMON" = "true" ] && [ "${ASRA_DAEMON_CHILD:-}" != "1" ]; then
  if pid_alive "$WEBUI_PIDFILE"; then
    echo "既に常駐中です (pid $(cat "$WEBUI_PIDFILE"))。止める場合は ./start.sh stop"
    exit 0
  fi
  echo "常駐起動します（ターミナルを閉じても動き続けます。停止: ./start.sh stop）"
  ASRA_DAEMON_CHILD=1 nohup setsid bash "$HERE/start.sh" "${ARGS[@]}" \
    >> "$HERE/watchdog.log" 2>&1 < /dev/null &
  echo $! > "$WEBUI_PIDFILE"
  PORT="$(config_value port 8765)"
  for _ in $(seq 1 30); do
    curl -s -m 2 "http://127.0.0.1:$PORT/api/state" >/dev/null 2>&1 && break
    pid_alive "$WEBUI_PIDFILE" || break
    sleep 1
  done
  if pid_alive "$WEBUI_PIDFILE"; then
    echo "起動しました。管理画面: http://127.0.0.1:$PORT/ （ログ: watchdog.log）"
  else
    echo "起動に失敗しました。watchdog.log を確認してください" >&2
    tail -20 "$HERE/watchdog.log" >&2 || true
    exit 1
  fi
  exit 0
fi

# ---- フォアグラウンド本体（常駐時は上の子プロセスとして動く） ----
# メモリ不足時はホストではなく Watchdog が先に落ちるようにする（子へ継承）
echo 500 > /proc/self/oom_score_adj 2>/dev/null || true
echo $$ > "$WEBUI_PIDFILE"
LLAMA_STARTED=0
cleanup() {
  rm -f "$WEBUI_PIDFILE"
  if [ "$LLAMA_STARTED" = 1 ] && pid_alive "$LLAMA_PIDFILE"; then
    kill "$(cat "$LLAMA_PIDFILE")" 2>/dev/null || true
    rm -f "$LLAMA_PIDFILE"
  fi
}
WEBUI_CHILD=""
STOPPING=0
cleanup() {
  STOPPING=1
  [ -n "$WEBUI_CHILD" ] && kill "$WEBUI_CHILD" 2>/dev/null || true
  rm -f "$WEBUI_PIDFILE"
  if [ "$LLAMA_STARTED" = 1 ] && pid_alive "$LLAMA_PIDFILE"; then
    kill "$(cat "$LLAMA_PIDFILE")" 2>/dev/null || true
    rm -f "$LLAMA_PIDFILE"
  fi
}
trap cleanup EXIT INT TERM

if curl -s -m 2 http://127.0.0.1:8080/health 2>/dev/null | grep -q '"status":"ok"'; then
  echo "llama-server は起動済みです"
else
  # 設定で選ばれたモデル（Q4/Q8）で起動する
  KIND="$(config_value model_kind q4)"
  case "$KIND" in
    q8) MODEL="$(ls "$HERE"/../model/*Q8_0.gguf 2>/dev/null | head -1 || true)";;
    *)  MODEL="$(ls "$HERE"/../model/*Q4_K_M.gguf 2>/dev/null | head -1 || true)";;
  esac
  echo "llama-server を起動します（モデル読み込みに少し時間がかかります）…"
  if [ -n "${MODEL:-}" ]; then
    nohup ./serve.sh "$MODEL" > server.log 2>&1 &
  else
    nohup ./serve.sh > server.log 2>&1 &
  fi
  echo $! > "$LLAMA_PIDFILE"
  LLAMA_STARTED=1
  for _ in $(seq 1 60); do
    curl -s -m 2 http://127.0.0.1:8080/health 2>/dev/null | grep -q '"status":"ok"' && break
    sleep 2
  done
fi
# Web UI が異常終了したら間隔を空けて再起動する（最大5回）。
# 無限再起動でホストに負荷をかけ続けないよう、回数と間隔に上限を置く。
# systemd 経由の場合はユニット側の StartLimit も併せて効く。
RESTART_DELAYS=(5 15 30 60 120)
attempt=0
while true; do
  python3 webui.py "${ARGS[@]}" &
  WEBUI_CHILD=$!
  rc=0
  wait "$WEBUI_CHILD" || rc=$?
  WEBUI_CHILD=""
  if [ "$STOPPING" = 1 ] || [ "$rc" = 0 ]; then
    exit "$rc"
  fi
  if [ "$attempt" -ge "${#RESTART_DELAYS[@]}" ]; then
    echo "Web UI が繰り返し異常終了したため、再起動を止めます（watchdog.log を確認してください）" >&2
    exit "$rc"
  fi
  delay="${RESTART_DELAYS[$attempt]}"
  attempt=$((attempt + 1))
  echo "Web UI が異常終了しました（rc=$rc）。${delay}秒後に再起動します（${attempt}/${#RESTART_DELAYS[@]}回目）" >&2
  sleep "$delay"
  [ "$STOPPING" = 1 ] && exit 0
done
