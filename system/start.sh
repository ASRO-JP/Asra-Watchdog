#!/bin/bash
# Asra ログ調査システム 起動（モデルサーバー + Web UI）
# 初回はセットアップ画面が出る。使い方: ./start.sh [--demo]
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE"

if curl -s -m 2 http://127.0.0.1:8080/health 2>/dev/null | grep -q '"status":"ok"'; then
  echo "llama-server は起動済みです"
else
  echo "llama-server を起動します（モデル読み込みに少し時間がかかります）…"
  nohup ./serve.sh > server.log 2>&1 &
  for _ in $(seq 1 60); do
    curl -s -m 2 http://127.0.0.1:8080/health 2>/dev/null | grep -q '"status":"ok"' && break
    sleep 2
  done
fi
exec python3 webui.py "$@"
