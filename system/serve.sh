#!/bin/bash
# llama-server 起動（GGUFモデルをCPUで常駐）
# 使い方: ./serve.sh [モデルパス] [ポート]
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
if [ -n "${1:-}" ]; then
  MODEL="$1"
else
  # 設定で選ばれたモデル（config.json の model_kind）を優先する
  KIND="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("model_kind","q4"))' "$HERE/config.json" 2>/dev/null || echo q4)"
  case "$KIND" in
    q8) MODEL="$(ls "$HERE"/../model/*Q8_0.gguf "$HERE"/../model/*.gguf 2>/dev/null | head -1 || true)";;
    *)  MODEL="$(ls "$HERE"/../model/*Q4_K_M.gguf "$HERE"/../model/*.gguf 2>/dev/null | head -1 || true)";;
  esac
fi
PORT="${2:-8080}"
LLAMA_SERVER="$(ls "$HERE"/build/bin/llama-server 2>/dev/null || command -v llama-server || ls "$HERE"/../model/work/llama.cpp/build/bin/llama-server 2>/dev/null || true)"
if [ -z "${MODEL:-}" ] || [ ! -f "$MODEL" ]; then
  echo "GGUFモデルが見つかりません: ../model/*.gguf を確認してください" >&2; exit 1
fi
if [ -z "${LLAMA_SERVER:-}" ]; then
  echo "llama-server が見つかりません（llama.cpp をビルドしてください）" >&2; exit 1
fi
echo "model=$MODEL port=$PORT server=$LLAMA_SERVER"
# ctx は8192確保する。4096だとツール結果を数ステップ積んだ時点で
# プロンプトが溢れて llama-server が HTTP 400 を返す（実機で発生）。
# agent.py 側でもツール結果の切り詰め・履歴圧縮・400リトライを行う。
exec "$LLAMA_SERVER" -m "$MODEL" --host 127.0.0.1 --port "$PORT" \
  -c 8192 -t "$(nproc)" --jinja
