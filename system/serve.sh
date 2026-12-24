#!/bin/bash
# llama-server 起動（GGUFモデルをCPUで常駐）
# 使い方: ./serve.sh [モデルパス] [ポート]
#
# メモリ上限対策（2026-12-25 家PCで RSS 6.5GB まで膨張し
# ホスト全体が swap thrash した実績への対策）:
#   - ctx 4096（8192 は KV キャッシュだけで約1.2GB/スロット。
#     agent.py 側で履歴圧縮済みなので 4096 で足りる）
#   - --parallel 1（スロット数ぶん KV が増える。調査は直列化済み）
#   - --cache-ram 0（プロンプトキャッシュが既定で最大8GBまで溜まる）
#   - スレッドは最大4（-t 8 は計算バッファとCPU競合が増えるだけ）
#   - systemd-run --scope で MemoryMax / MemorySwapMax=0 の上限。
#     超えたら Watchdog の llama-server だけが落ち、ホストは守られる。
#   - oom_score_adj を上げ、メモリ不足時は真っ先に自分が落ちる。
# 環境変数で調整可: ASRA_CTX / ASRA_THREADS / ASRA_MEM_MAX（例 4G、0=上限なし）
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
if [ -n "${1:-}" ]; then
  MODEL="$1"
else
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

CTX="${ASRA_CTX:-4096}"
THREADS="${ASRA_THREADS:-}"
if [ -z "$THREADS" ]; then
  THREADS="$(nproc 2>/dev/null || echo 4)"
  [ "$THREADS" -gt 4 ] && THREADS=4
fi
case "$MODEL" in
  *Q8*) MEM_MAX="${ASRA_MEM_MAX:-6G}";;
  *)    MEM_MAX="${ASRA_MEM_MAX:-4G}";;
esac

ARGS=(-m "$MODEL" --host 127.0.0.1 --port "$PORT"
      -c "$CTX" -t "$THREADS" -tb "$THREADS"
      --parallel 1 -b 512 -ub 256 --jinja)
# --cache-ram は新しい llama.cpp のみ。未対応版に渡すと起動自体が
# 失敗するため --help で確認してから付ける。
if "$LLAMA_SERVER" --help 2>&1 | grep -q -- '--cache-ram'; then
  ARGS+=(--cache-ram 0)
fi
# mmap は既定のまま（ページは回収可能）。--mlock は付けない。

# メモリ不足時にホストではなく自分が先に落ちるようにする（子へ継承）
echo 500 > /proc/self/oom_score_adj 2>/dev/null || true

echo "model=$MODEL port=$PORT server=$LLAMA_SERVER ctx=$CTX threads=$THREADS mem_max=$MEM_MAX"

# systemd の scope でメモリ上限を掛ける。使えない環境では上限なしで
# 起動する（その場合は webui.py の自己防衛監視が頼り）。
if [ "$MEM_MAX" != "0" ] && command -v systemd-run >/dev/null 2>&1 \
   && systemd-run --user --scope --quiet true 2>/dev/null; then
  exec systemd-run --user --scope --quiet \
    -p MemoryMax="$MEM_MAX" -p MemorySwapMax=0 \
    "$LLAMA_SERVER" "${ARGS[@]}"
fi
if [ "$MEM_MAX" != "0" ]; then
  echo "警告: systemd-run が使えないためメモリ上限なしで起動します" >&2
fi
exec "$LLAMA_SERVER" "${ARGS[@]}"
