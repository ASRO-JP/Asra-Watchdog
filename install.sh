#!/bin/bash
# Asra Watchdog インストーラ
# 使い方: curl -fsSL https://raw.githubusercontent.com/ASRO-JP/Asra-Watchdog/main/install.sh | bash
# オプション: --dir <path>  --model q4|q8  --daemon/--foreground  --systemd/--systemd-user
#             --no-start  --no-setup  --dry-run
set -euo pipefail

REPO_TARBALL="https://github.com/ASRO-JP/Asra-Watchdog/archive/refs/heads/main.tar.gz"
HF_BASE="https://huggingface.co/ASRO-JP/Asra-Watchdog/resolve/main"
INSTALL_DIR="${ASRA_WATCHDOG_DIR:-$HOME/asra-watchdog}"
SYSTEMD=0; SYSTEMD_USER=0; START=1; DRY=0; SETUP=1; DAEMON_ARG=""; MODEL_KIND="${ASRA_WATCHDOG_MODEL:-}"
while [ $# -gt 0 ]; do case "$1" in
  --dir) INSTALL_DIR="$2"; shift 2;;
  --model) MODEL_KIND="$2"; shift 2;;
  --systemd) SYSTEMD=1; shift;;
  --systemd-user) SYSTEMD_USER=1; shift;;
  --daemon) DAEMON_ARG="--daemon"; shift;;
  --foreground) DAEMON_ARG="--foreground"; shift;;
  --no-start) START=0; shift;;
  --no-setup) SETUP=0; shift;;
  --dry-run) DRY=1; shift;;
  *) echo "不明なオプション: $1" >&2; exit 1;;
esac; done
# モデル選択: 対話実行時は初期設定で選ぶ。非対話（curl|bash等）はQ4既定。
if [ -z "$MODEL_KIND" ]; then
  if { exec 3</dev/tty; } 2>/dev/null; then
    echo "使うモデルを選んでください:"
    echo "  1) Q4_K_M（2.32 GiB・推奨、軽い）"
    echo "  2) Q8_0  （3.98 GiB・品質重視、重い）"
    printf "番号 [1]: "; read -r ans <&3 || ans=1; exec 3<&-
    case "$ans" in 2|q8|Q8) MODEL_KIND=q8;; *) MODEL_KIND=q4;; esac
  else
    MODEL_KIND=q4
  fi
fi
case "$MODEL_KIND" in
  q4|Q4) MODEL_FILE="asra-log-investigator-v3-Q4_K_M.gguf"; MODEL_SIZE="2.32 GiB"
         MODEL_SHA256="793defef4b3d2f9cd417774bc6c6886f6cc90aabfb4403e19591ba3b7b111e58";;
  q8|Q8) MODEL_FILE="asra-log-investigator-v3-Q8_0.gguf"; MODEL_SIZE="3.98 GiB"
         MODEL_SHA256="55d8237dc98d65345e3f1c05d64b36f87b4c42d2e4eb6f220ac36baf3b29865c";;
  *) echo "--model は q4 か q8 で指定してください" >&2; exit 1;;
esac
HF_MODEL_URL="$HF_BASE/$MODEL_FILE"
run() { if [ "$DRY" = 1 ]; then echo "[dry-run] $*"; else "$@"; fi; }

echo "== Asra Watchdog インストール =="
echo "配置先: $INSTALL_DIR"
command -v python3 >/dev/null || { echo "python3 が必要です" >&2; exit 1; }
command -v curl >/dev/null || { echo "curl が必要です" >&2; exit 1; }
python3 -c 'import sys; sys.exit(0 if sys.version_info>=(3,9) else 1)' || { echo "Python 3.9+ が必要です" >&2; exit 1; }

# 0. 既に常駐中なら、更新前に止める（旧コードのまま動き続けないため。
#    設定 config.json・モデル・チャット履歴・報告は保持され、最後に再起動する）
WAS_RUNNING=0
WEBUI_PIDFILE="$INSTALL_DIR/system/webui.pid"
if [ -f "$WEBUI_PIDFILE" ] && kill -0 "$(cat "$WEBUI_PIDFILE" 2>/dev/null)" 2>/dev/null; then
  WAS_RUNNING=1
  if [ "$START" = 1 ] && [ "$SYSTEMD" = 0 ] && [ "$SYSTEMD_USER" = 0 ]; then
    echo "既に常駐中です。新しいコードを反映するため、一度止めて更新後に再起動します…"
    if [ "$DRY" = 1 ]; then
      echo "[dry-run] bash $INSTALL_DIR/system/start.sh stop（更新後に再起動）"
    else
      bash "$INSTALL_DIR/system/start.sh" stop || true
    fi
  elif [ "$START" = 0 ]; then
    echo "注意: 常駐中のプロセスは止めていません（--no-start）。新しいコードは次回再起動から反映されます"
  fi
fi

# 1. システム配置（sudo不要、ユーザーディレクトリ内のみ）
# 既存インストールでも毎回最新に更新する（新規ファイル追加に追随するため）。
# モデルGGUF・config.json・reports・buildは上書き/削除しない。
run mkdir -p "$INSTALL_DIR/system" "$INSTALL_DIR/model"
echo "システムをダウンロード中（既存の場合は更新）…"
if [ "$DRY" = 1 ]; then
  echo "[dry-run] curl -fsSL $REPO_TARBALL を一時展開し、system/ 一式を $INSTALL_DIR/system/ へ上書きコピー（config.json・model/*.gguf は保持）"
else
  TMPDIR_INSTALL="$(mktemp -d)"
  trap 'rm -rf "$TMPDIR_INSTALL"' EXIT
  curl -fsSL "$REPO_TARBALL" | tar xz -C "$TMPDIR_INSTALL" --strip-components=1
  # 設定は念のため退避してから上書きし、後で戻す
  if [ -f "$INSTALL_DIR/system/config.json" ]; then
    cp -a "$INSTALL_DIR/system/config.json" "$TMPDIR_INSTALL/config.json.bak"
  fi
  cp -a "$TMPDIR_INSTALL/system/." "$INSTALL_DIR/system/"
  # ルートのREADME/install.sh等も最新化（model/内のGGUFには触らない）
  for f in README.md LICENSE NOTICE install.sh; do
    [ -f "$TMPDIR_INSTALL/$f" ] && cp -a "$TMPDIR_INSTALL/$f" "$INSTALL_DIR/$f"
  done
  if [ -f "$TMPDIR_INSTALL/config.json.bak" ]; then
    cp -a "$TMPDIR_INSTALL/config.json.bak" "$INSTALL_DIR/system/config.json"
  fi
  rm -rf "$TMPDIR_INSTALL"; trap - EXIT
fi
# tar展開で実行権限が落ちる場合があるため必ず付ける（start.sh/serve.sh）
run chmod +x "$INSTALL_DIR"/system/*.sh

# 2. llama-server（既存があれば使う。なければビルド。ビルドツールが無ければ案内して終了）
if [ ! -x "$INSTALL_DIR/system/build/bin/llama-server" ] && ! command -v llama-server >/dev/null; then
  if command -v cmake >/dev/null && command -v git >/dev/null; then
    echo "llama.cpp をビルド中（数分かかります）…"
    run git clone --depth 1 https://github.com/ggml-org/llama.cpp "$INSTALL_DIR/system/llama.cpp"
    run cmake -S "$INSTALL_DIR/system/llama.cpp" -B "$INSTALL_DIR/system/build" -DCMAKE_BUILD_TYPE=Release
    run cmake --build "$INSTALL_DIR/system/build" -j"$(nproc)" --target llama-server
  else
    echo "llama-server が無く、cmake/git も無いためビルドできません。" >&2
    echo "cmake と git を入れるか、llama.cpp のバイナリを用意して再実行してください。" >&2
    exit 1
  fi
fi

# 3. モデルGGUF（HFから、sha256検証付き、再開可能）
# 進捗は1行で横に進むバー表示（\rで同じ行を更新。curlの#滝表示にしない）
MODEL="$INSTALL_DIR/model/$MODEL_FILE"
run mkdir -p "$INSTALL_DIR/model"
if [ ! -f "$MODEL" ]; then
  echo "モデルをダウンロード中（$MODEL_FILE、$MODEL_SIZE）…"
  if [ "$DRY" = 1 ]; then
    echo "[dry-run] python3 で $HF_MODEL_URL を $MODEL.part へ（.partがあればRange再開、1行バー表示）"
  else
    python3 - "$HF_MODEL_URL" "$MODEL.part" <<'PYEOF'
import os, sys, time, urllib.request, urllib.error
url, dest = sys.argv[1], sys.argv[2]
have = os.path.getsize(dest) if os.path.exists(dest) else 0
req = urllib.request.Request(url, headers={"User-Agent": "asra-watchdog-installer"})
if have:
    req.add_header("Range", f"bytes={have}-")
try:
    resp = urllib.request.urlopen(req)
except urllib.error.HTTPError as e:
    if e.code == 416 and have:  # 既に全部ある
        print(f"\r[{'█'*20}] 100% ダウンロード済み", flush=True)
        sys.exit(0)
    raise
if have and resp.status != 206:  # サーバーが再開非対応なら最初から
    have = 0
total = have + int(resp.headers.get("Content-Length") or 0)
done, start, last, speed = have, time.time(), 0.0, 0.0
tty = sys.stdout.isatty()
def show(final=False):
    pct = done * 100 // total if total else 0
    filled = pct * 20 // 100
    bar = "█" * filled + "░" * (20 - filled)
    eta = ""
    if speed > 0 and total > done:
        s = int((total - done) / speed)
        eta = f" 残り{s//60}:{s%60:02d}"
    line = (f"[{bar}] {pct}% {done/1e9:.2f}/{total/1e9:.2f}GB"
            f" {speed/1e6:.1f}MB/s{eta}")
    if tty:
        sys.stdout.write("\r" + line + "\033[K" + ("\n" if final else ""))
    elif final or pct % 10 == 0:
        sys.stdout.write(line + "\n")
    sys.stdout.flush()
with open(dest, "ab" if have else "wb") as f:
    while True:
        chunk = resp.read(1 << 20)
        if not chunk:
            break
        f.write(chunk)
        done += len(chunk)
        now = time.time()
        if now - last >= 0.2:
            inst = (done - have) / max(now - start, 0.01)
            speed = inst if not speed else speed * 0.7 + inst * 0.3
            show()
            last = now
show(final=True)
if total and done < total:
    sys.exit(f"ダウンロード未完了: {done}/{total} bytes（再実行で再開できます）")
PYEOF
    mv "$MODEL.part" "$MODEL"
  fi
fi
if [ "$DRY" = 0 ] && command -v sha256sum >/dev/null; then
  echo "$MODEL_SHA256  $MODEL" | sha256sum -c - || { echo "sha256不一致。モデルを削除して再実行してください" >&2; exit 1; }
fi

# systemd ユニットのメモリ上限（llama-server 側 scope 上限 + Web UI 分）。
# 超えたら Watchdog だけが落ち、ホスト全体を巻き込まない。
case "$MODEL_KIND" in q8|Q8) UNIT_MEM_MAX=6656M;; *) UNIT_MEM_MAX=4608M;; esac

# 4a. systemd user登録（任意。sudo不要、ログイン中/ linger有効時に常駐）
if [ "$SYSTEMD_USER" = 1 ]; then
  UNIT_DIR="$HOME/.config/systemd/user"
  UNIT="[Unit]
Description=Asra Watchdog
After=network.target
# 再起動ループ対策: 短時間に繰り返し落ちたら止める（無限再起動しない）
StartLimitIntervalSec=1800
StartLimitBurst=5
[Service]
WorkingDirectory=$INSTALL_DIR/system
ExecStart=/bin/bash $INSTALL_DIR/system/start.sh --foreground
Restart=on-failure
RestartSec=30
MemoryMax=$UNIT_MEM_MAX
MemorySwapMax=0
OOMScoreAdjust=500
[Install]
WantedBy=default.target"
  if [ "$DRY" = 1 ]; then echo "[dry-run] $UNIT を $UNIT_DIR/asra-watchdog.service へ登録し systemctl --user enable --now";
  else
    mkdir -p "$UNIT_DIR"
    printf '%s\n' "$UNIT" > "$UNIT_DIR/asra-watchdog.service"
    systemctl --user daemon-reload
    systemctl --user enable asra-watchdog
    systemctl --user restart asra-watchdog  # 更新時は新コードで再起動
    echo "systemd userサービスで常駐開始しました。"
    echo "ログアウト後も動かすには: loginctl enable-linger $USER"
  fi
  echo "完了。管理画面: http://127.0.0.1:8765/"
  exit 0
fi

# 4. systemd登録（任意。ここだけsudoを使う）
if [ "$SYSTEMD" = 1 ]; then
  echo "systemd ユニットを登録します（sudo を使います）"
  UNIT="[Unit]
Description=Asra Watchdog
After=network.target
# 再起動ループ対策: 短時間に繰り返し落ちたら止める（無限再起動しない）
StartLimitIntervalSec=1800
StartLimitBurst=5
[Service]
User=$USER
WorkingDirectory=$INSTALL_DIR/system
ExecStart=/bin/bash $INSTALL_DIR/system/start.sh --foreground
Restart=on-failure
RestartSec=30
MemoryMax=$UNIT_MEM_MAX
MemorySwapMax=0
OOMScoreAdjust=500
[Install]
WantedBy=multi-user.target"
  if [ "$DRY" = 1 ]; then echo "[dry-run] $UNIT を /etc/systemd/system/asra-watchdog.service へ";
  else echo "$UNIT" | sudo tee /etc/systemd/system/asra-watchdog.service >/dev/null
       sudo systemctl daemon-reload && sudo systemctl enable asra-watchdog \
         && sudo systemctl restart asra-watchdog; fi  # 更新時は新コードで再起動
  echo "完了。セットアップ画面: http://127.0.0.1:8765/"
  exit 0
fi

echo "インストール完了: $INSTALL_DIR"
# CLIセットアップ（公開範囲/パスワード/監視ログ）。済んでいれば何もしない。
# 端末が無い環境ではWeb UIのセットアップ画面に任せる。
if [ "$SETUP" = 1 ] && [ ! -f "$INSTALL_DIR/system/config.json" ]; then
  if [ "$DRY" = 1 ]; then echo "[dry-run] python3 $INSTALL_DIR/system/setup_cli.py --model $MODEL_KIND < /dev/tty";
  elif { exec 3</dev/tty; } 2>/dev/null; then exec 3<&-; python3 "$INSTALL_DIR/system/setup_cli.py" --model "$MODEL_KIND" < /dev/tty;
  else echo "端末が無いためCLIセットアップを省略します（初回起動時のWeb画面で設定できます）"; fi
fi
if [ "$START" = 1 ]; then
  # 既定は常駐起動（ターミナルを閉じても動く）。設定画面/CLIセットアップの
  # daemon 設定を start.sh が読む。--foreground 指定時はそちらが優先。
  if [ "$WAS_RUNNING" = 1 ]; then
    echo "新しいコードで再起動します（設定・モデルは保持）"
  fi
  echo "起動します（既定は常駐。停止: bash $INSTALL_DIR/system/start.sh stop）"
  echo "管理画面: http://127.0.0.1:8765/"
  run bash "$INSTALL_DIR/system/start.sh" $DAEMON_ARG
else
  echo "起動: bash $INSTALL_DIR/system/start.sh（常駐）/ --foreground（その場で）"
fi
