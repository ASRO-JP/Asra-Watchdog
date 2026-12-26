#!/usr/bin/env python3
"""Asra ログ調査システム Web UI（セットアップ画面 + 管理/チャット画面）。

Codex CLI のような初回セットアップ体験:
  1. 初回起動: セットアップ画面が出る（この時点では 127.0.0.1 のみに bind）
  2. 公開範囲を選ぶ: 「このデバイス内のみ (127.0.0.1)」か「ローカルネットワーク (LAN)」
     - LAN を選ぶと警告が出て、管理パスワード設定が必須になる
  3. セットアップ完了後、管理画面 + チャット画面が使える
     - 監視状態 / 検知履歴 / 調査報告の閲覧
     - モデルへの質問（watcher.py --ask 相当、調査ステップをリアルタイム表示）
     - 監視対象ログの設定、監視の開始/停止、デモ障害の注入

安全設計（既存システムから継承）:
  - モデルが使えるのは tools.py の読み取り専用ホワイトリストのみ。修正は提案のみ。
  - llama-server は常に 127.0.0.1 のみ。Web UI の公開範囲だけが選択対象。
  - パスワードは PBKDF2-HMAC-SHA256 でハッシュ保存（平文は保存しない）。
  - セッション Cookie は HttpOnly + SameSite=Lax、POST は CSRF トークン必須。
  - 報告ファイル名はホワイトリスト正規表現で検証（パストラバーサル防止）。
  - 外部依存なし（Python 標準ライブラリのみ）。

使い方:
  ./serve.sh            # モデルサーバー（別ターミナル、127.0.0.1:8080）
  python3 webui.py      # 初回はセットアップ画面、以降は管理画面
  python3 webui.py --demo   # 疑似ホスト+疑似ログで試す（実コマンド実行なし）
  python3 webui.py --reset  # 設定を消してセットアップからやり直す
"""
import argparse
import hashlib
import hmac
import json
import os
import re
import secrets
import signal
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

from agent import InvestigationCancelled, LlamaClient, clean_report, investigate
from tools import ToolBox
from watcher import (PATTERNS, COOLDOWN_SEC, detection_label,
                     detection_question, detection_signature, detection_unit,
                     save_report, REPORTS)

HERE = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.environ.get("ASRA_CONFIG", os.path.join(HERE, "config.json"))
DEFAULT_PORT = 8765
MODELS = {
    "q4": {"file": "asra-log-investigator-v3-Q4_K_M.gguf", "label": "Q4_K_M",
           "bytes": 2497287872,
           "sha256": "793defef4b3d2f9cd417774bc6c6886f6cc90aabfb4403e19591ba3b7b111e58"},
    "q8": {"file": "asra-log-investigator-v3-Q8_0.gguf", "label": "Q8_0",
           "bytes": 4280412352,
           "sha256": "55d8237dc98d65345e3f1c05d64b36f87b4c42d2e4eb6f220ac36baf3b29865c"},
}
HF_BASE = os.environ.get(
    "ASRA_HF_BASE", "https://huggingface.co/ASRA-JP/Asra-Watchdog/resolve/main")
CHECK_INTERVALS = (0, 1, 5, 15, 30, 60)
# 同じ検知（同じサービス）の再検知クールダウン候補（分）
DETECTION_COOLDOWNS_MIN = (10, 60, 360, 1440)
# 定期チェック/通知/深掘りの既定値（config.json に無い旧設定にも適用）
SETTING_DEFAULTS = {
    "check_interval_min": 15,   # 何分に1回チェックするか（0=しない）
    "report_mode": "anomaly",   # always=毎回結果を送る / anomaly=異常時だけ
    "deep_dive": True,          # 異常時に原因まで探しに行くか
    "daemon": True,             # ターミナルを閉じても常駐するか（start.sh が参照）
    # 同じサービスの再検知間隔。既知の壊れたサービスが何十万回も
    # 再起動して検知を積み上げないよう既定6時間（無視ボタンも併用可）
    "detection_cooldown_min": COOLDOWN_SEC // 60,
    "ignored_detections": [],   # [{signature,label,trigger,created}]
}
MODEL_DIR = os.environ.get("ASRA_MODEL_DIR", os.path.join(os.path.dirname(HERE), "model"))
REPORT_NAME_RE = re.compile(r"^\d{8}-\d{6}-[A-Za-z0-9_-]+\.json$")
CHAT_PATH = os.environ.get("ASRA_CHAT", os.path.join(os.path.dirname(CONFIG_PATH), "chat_history.json"))
CHAT_MAX = 200
JOBS_MAX = 50          # 終了済みジョブのメモリ内保持上限（件）
# 調査処理数の上限（見張る側が監視対象のCPU/メモリを食い潰さないため）。
# 推論は単一ワーカーで直列実行し、待ち行列にも上限を置く。
# 手動質問を自動調査で塞がないよう、自動調査（検知）の同時保持は
# 全体上限より少なくする。定期チェックは他に何も無い時だけ走る。
JOB_RUNNING_MAX = 1
JOB_QUEUE_MAX = 3
ACTIVE_JOBS_MAX = JOB_RUNNING_MAX + JOB_QUEUE_MAX  # queued+running の上限
AUTO_JOBS_MAX = 2      # 検知による自動調査の queued+running 上限
# 検知が集中した時の間引き: 直近10分に開始した自動調査が上限に達したら
# 新しい自動調査は始めない（間引いた検知は件数と対象をまとめて通知する。
# 黙って捨てない。クールダウンも消費しないので、落ち着けば再検知できる）
DETECTION_BURST_WINDOW_SEC = 600
DETECTION_BURST_MAX = 3
SUPPRESSED_SUMMARY_DELAY_SEC = 60  # 間引き通知をまとめるまでの待ち
JOB_TIMEOUT_SEC = 900  # 調査1件の時間上限。超えたら打ち切ってキューを解放
# モデル再起動ループ対策: 失敗するたびに間隔を空け（指数バックオフ）、
# 短時間に繰り返し失敗したら一定時間あきらめて通知する（無限再起動しない）
LLAMA_RESTART_BACKOFF_SEC = (30, 60, 120, 300, 600)
LLAMA_RESTART_MAX_FAILURES = 5     # 連続失敗がこれに達したらブレーカー開放
LLAMA_BREAKER_OPEN_SEC = 1800      # ブレーカー開放中は自動再起動しない
LLAMA_UNHEALTHY_GRACE_SEC = 60     # 起動直後/読み込み中とみなす猶予
# 自己防衛: llama-server の匿名メモリ（RssAnon）がこれを超えたら
# （調査中でなければ）再起動してメモリを解放する。
# 総RSSで判定しない: mmapしたモデルファイルのページ（RssFile）を含むため、
# Q4の通常運転でも約4,700MBに達し、旧上限3,584MBを常時超えて
# 約10分ごとの誤再起動を97回繰り返した（2026-12-25〜26 soak実測）。
# ホストを圧迫するのは匿名メモリ側（通常 約2,411MB）なので、そちらを見る。
# ホスト全体の逼迫は MEM_AVAILABLE_MIN_RATIO の緊急判定が別に守る。
LLAMA_RSS_ANON_LIMIT_MB = {"q4": 3072, "q8": 4096}
MEM_AVAILABLE_MIN_RATIO = 0.05  # ホスト空きがこれ未満なら緊急再起動
LLAMA_RESTART_COOLDOWN_SEC = 600
# 検知クールダウンの永続化先（再起動・更新のたびに同じ検知が再発火しないため）
WATCH_STATE_PATH = os.environ.get(
    "ASRA_WATCH_STATE", os.path.join(os.path.dirname(CONFIG_PATH), "watch_state.json"))
DEMO_LOG_PATH = os.path.join(HERE, "demo", "access.log")


def is_demo_log(path):
    try:
        return os.path.realpath(str(path)) == os.path.realpath(DEMO_LOG_PATH)
    except OSError:
        return False


# ---------------------------------------------------------------- config
def load_config():
    try:
        with open(CONFIG_PATH, encoding="utf-8") as f:
            cfg = json.load(f)
        return cfg if cfg.get("setup_done") else None
    except (OSError, json.JSONDecodeError):
        return None


def save_config(cfg):
    tmp = CONFIG_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
    os.chmod(tmp, 0o600)
    os.replace(tmp, CONFIG_PATH)


def hash_password(password, salt=None):
    salt = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 200_000)
    return {"salt": salt, "hash": dk.hex()}


def check_password(password, stored):
    if not stored:
        return True
    cand = hash_password(password, stored["salt"])["hash"]
    return hmac.compare_digest(cand, stored["hash"])


def lan_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        return None


# ---------------------------------------------------------------- 挨拶/雑談
# 調査系の語があれば agent へ。無ければ挨拶・雑談として定型で短く返し、
# モデルもツールも呼ばない（「こんにちは」で勝手に調査しないため）。
INVESTIGATION_RE = re.compile(
    r"ログ|エラー|障害|異常|問題|調べ|調査|確認|状態|大丈夫|平気|原因|"
    r"ディスク|容量|メモリ|cpu|ssh|nginx|apache|サービス|ポート|証明書|dns|"
    r"ログインでき|接続でき|つながら|遅い|重い|落ち|止ま|攻撃|不正|"
    r"502|503|504|500|oom|error|fail|down|disk|memory|attack|status|check",
    re.IGNORECASE)
GREETING_RE = re.compile(
    r"^(こんにちは|こんばんは|おはよう|こんちゃ|やあ|やっほ|どうも|"
    r"ありがとう|あざす|お疲れ|おつかれ|バイバイ|さようなら|またね|"
    r"元気|誰|だれ|何ができ|なにができ|使い方|ヘルプ|"
    r"hello|hi|hey|thanks|thank you|bye|你好|您好|안녕)",
    re.IGNORECASE)


def smalltalk_reply(question):
    """挨拶/雑談なら定型返信を返す。調査系質問なら None（agent へ）。"""
    q = question.strip()
    if INVESTIGATION_RE.search(q):
        return None
    if GREETING_RE.search(q):
        if re.search(r"ありがとう|あざす|thanks|thank", q, re.IGNORECASE):
            return "どういたしまして。サーバーのことで気になることがあれば聞いてください。"
        if re.search(r"誰|だれ|何ができ|なにができ|使い方|ヘルプ", q):
            return ("Asra Watchdog です。サーバーのログを監視して、異常があれば"
                    "読み取り専用ツールで原因を調べ、正常／注意／障害を判定します。"
                    "例:「ディスク容量は大丈夫？」「SSH攻撃されてない？」")
        if re.search(r"バイバイ|さようなら|またね|bye", q, re.IGNORECASE):
            return "またいつでもどうぞ。監視は続けています。"
        return "こんにちは。サーバーのことで調べたいことがあれば聞いてください。"
    # 調査系の語が無い短い入力も雑談扱い（勝手に調査を始めない）
    if len(q) <= 30:
        return ("ログ調査が専門です。例えば「ディスク容量は大丈夫？」"
                "「SSH攻撃されてない？」のように聞いてください。")
    return None


# 監視ログ未設定時に提案する既定候補（存在するものだけ）
DEFAULT_LOG_CANDIDATES = [
    "/var/log/nginx/access.log", "/var/log/nginx/error.log",
    "/var/log/apache2/access.log", "/var/log/apache2/error.log",
    "/var/log/syslog", "/var/log/auth.log", "/var/log/messages",
    "/var/log/secure",
]


def existing_log_candidates():
    return [p for p in DEFAULT_LOG_CANDIDATES if os.path.isfile(p)]


# ---------------------------------------------------------------- 無視リスト
def normalize_ignored(value):
    """config の ignored_detections を [{signature,label,trigger,created}] に揃える。"""
    out, seen = [], set()
    if not isinstance(value, list):
        return out
    for item in value:
        if isinstance(item, str):
            item = {"signature": item}
        if not isinstance(item, dict):
            continue
        sig = str(item.get("signature") or "").strip()[:300]
        if not sig or sig in seen:
            continue
        seen.add(sig)
        out.append({
            "signature": sig,
            "label": str(item.get("label") or sig.split(":", 1)[-1])[:120],
            "trigger": str(item.get("trigger") or sig.split(":", 1)[0])[:60],
            "created": str(item.get("created") or "")[:40],
        })
    return out[:200]


_DETECTION_TEXT_RE = re.compile(r"^検知:\s*([A-Za-z0-9_]+)\b")


def detection_info_from_text(text):
    """旧バージョンの検知メッセージから (signature, label, trigger) を復元する。

    更新前に積まれた検知にも「無視する」ボタンを出すため。
    サービス名が取れない検知は署名を特定できないので None。
    """
    text = str(text or "")
    m = _DETECTION_TEXT_RE.match(text)
    if not m:
        return None
    trigger = m.group(1)
    unit = detection_unit(text)
    if not unit:
        return None
    return f"{trigger}:{unit}", unit, trigger


# ---------------------------------------------------------------- state
class App:
    def __init__(self, demo_override=False, initial_port=DEFAULT_PORT):
        self.initial_port = initial_port
        self.config = load_config()
        self.demo_override = demo_override
        self.sessions = {}          # token -> csrf
        self.jobs = {}              # id -> job dict
        self.jobs_lock = threading.RLock()
        self.job_cancel = {}        # id -> threading.Event（停止ボタン用）
        self.job_clients = {}       # id -> LlamaClient（生成中の接続を止める）
        self.events = deque(maxlen=100)   # 検知履歴（メモリ内）
        # 調査は単一ワーカーで直列実行（CPU推論のため）。
        # 優先度: 手動 > 検知 > 定期チェック。同順位は古い順。
        self._job_queue = []                # 実行待ち job のリスト
        self._job_cond = threading.Condition(self.jobs_lock)
        self._auto_job_starts = deque()     # 自動調査の開始時刻（間引き用）
        self._suppressed = []               # 間引いた検知 [{signature,label,trigger,reason,at}]
        self._suppressed_total = 0          # 起動以来の間引き総数（表示用）
        self.watcher_thread = None
        self.watcher_stop = threading.Event()
        self.watcher_logs = []
        self._watch_state_lock = threading.Lock()
        self.last_fired = self._load_watch_state()  # signature -> epoch
        self.started_at = time.time()
        self.server = None
        self.server_thread = None
        self._health_cache = (0.0, False)
        self.chat_lock = threading.Lock()
        self.chat = self._load_chat()  # サイトを閉じても残るチャット履歴
        self.model_dl = {}          # kind -> {status,error,percent}
        self.last_check_at = None   # 定期チェック最終実行時刻
        self.next_check_at = None
        self._scheduler_stop = threading.Event()
        self._last_llama_restart = 0.0
        # モデル再起動の状態（バックオフ/サーキットブレーカー）
        self._llama_restart_lock = threading.Lock()
        self._llama_restarting = False
        self._llama_failures = 0            # 連続再起動失敗回数
        self._llama_next_retry_at = 0.0     # 次に自動再起動してよい時刻
        self._llama_breaker_until = 0.0     # これまでは自動再起動しない
        self._llama_last_error = None
        self._llama_unhealthy_since = None  # health が落ち続けている開始時刻
        self._resource_cache = {}           # CPU% の差分計算用
        threading.Thread(target=self._job_worker_loop, daemon=True).start()
        threading.Thread(target=self._scheduler_loop, daemon=True).start()

    def setting(self, name):
        cfg = self.config or {}
        return cfg.get(name, SETTING_DEFAULTS.get(name))

    # ---- チャット履歴（ファイル保存。開き直しても復元できる）
    def _load_chat(self):
        try:
            with open(CHAT_PATH, encoding="utf-8") as f:
                data = json.load(f)
            msgs = data if isinstance(data, list) else []
        except (OSError, json.JSONDecodeError):
            msgs = []
        # サーバー再起動で宙に浮いた調査中メッセージは中断扱いにする
        for m in msgs:
            if m.get("status") in ("queued", "running"):
                m["status"] = "error"
                m["report"] = m.get("report") or "サーバー再起動のため調査が中断しました。もう一度聞いてください。"
        return msgs[-CHAT_MAX:]

    def _save_chat_locked(self):
        tmp = CHAT_PATH + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.chat[-CHAT_MAX:], f, ensure_ascii=False)
            os.chmod(tmp, 0o600)
            os.replace(tmp, CHAT_PATH)
        except OSError:
            pass

    def chat_add(self, msg):
        with self.chat_lock:
            self.chat.append(msg)
            self.chat = self.chat[-CHAT_MAX:]
            self._save_chat_locked()
        return msg

    def chat_update(self, msg_id, **fields):
        with self.chat_lock:
            for m in self.chat:
                if m.get("id") == msg_id:
                    m.update(fields)
                    break
            self._save_chat_locked()

    def chat_view(self):
        # 進行中ジョブの最新ステップ/状態を履歴に重ねて返す
        with self.chat_lock:
            out = [dict(m) for m in self.chat]
        ignored = {i["signature"] for i in self.ignored_detections()}
        for m in out:
            if not m.get("detection_signature"):
                info = detection_info_from_text(m.get("text"))
                if info:
                    (m["detection_signature"], m["detection_label"],
                     m["detection_trigger"]) = info
            if m.get("detection_signature"):
                m["detection_ignored"] = \
                    m["detection_signature"] in ignored
        for m in out:
            job = self.jobs.get(m.get("job_id") or "")
            if job and m.get("status") in ("queued", "running", "cancelled"):
                m["status"] = job["status"]
                m["steps"] = list(job["steps"])
                if job.get("report"):
                    m["report"] = job["report"]
                if job.get("judgement"):
                    m["judgement"] = job["judgement"]
        return out

    def active_jobs(self):
        return [{"id": j["id"], "trigger": j["trigger"], "question": j["question"],
                 "status": j["status"], "steps": list(j["steps"]),
                 "created": j["created"]}
                for j in self.jobs.values() if j["status"] in ("queued", "running")]

    # ---- 基本情報
    @property
    def demo(self):
        return self.demo_override or bool(self.config and self.config.get("demo"))

    @property
    def llama_url(self):
        return (self.config or {}).get("llama_url", "http://127.0.0.1:8080")

    def model_health(self):
        now = time.time()
        if now - self._health_cache[0] > 5:
            ok = LlamaClient(self.llama_url).health()
            self._health_cache = (now, ok)
        return self._health_cache[1]

    # 発火記録の保持期間。クールダウン設定を後から長くしても
    # 記録が先に消えて再発火しないよう、設定上限より長く残す。
    WATCH_STATE_RETENTION_SEC = 7 * 24 * 3600

    def cooldown_sec(self):
        try:
            minutes = int(self.setting("detection_cooldown_min"))
        except (TypeError, ValueError):
            minutes = COOLDOWN_SEC // 60
        if minutes not in DETECTION_COOLDOWNS_MIN:
            minutes = COOLDOWN_SEC // 60
        return minutes * 60

    def ignored_detections(self):
        return normalize_ignored((self.config or {}).get("ignored_detections"))

    def is_ignored(self, signature):
        return any(i["signature"] == signature
                   for i in self.ignored_detections())

    def ignore_detection(self, signature, label=None, trigger=None):
        """この検知（サービス）を今後検知しない。config に保存する。"""
        signature = str(signature or "").strip()[:300]
        if not signature or ":" not in signature:
            return False
        items = self.ignored_detections()
        if any(i["signature"] == signature for i in items):
            return True
        items.append({
            "signature": signature,
            "label": str(label or signature.split(":", 1)[-1])[:120],
            "trigger": str(trigger or signature.split(":", 1)[0])[:60],
            "created": datetime.now().strftime("%Y-%m-%d %H:%M"),
        })
        if self.config is None:
            self.config = {}
        self.config["ignored_detections"] = items
        save_config(self.config)
        return True

    def unignore_detection(self, signature):
        signature = str(signature or "").strip()
        items = [i for i in self.ignored_detections()
                 if i["signature"] != signature]
        if len(items) == len(self.ignored_detections()):
            return False
        if self.config is None:
            self.config = {}
        self.config["ignored_detections"] = items
        save_config(self.config)
        return True

    def _load_watch_state(self):
        try:
            with open(WATCH_STATE_PATH, encoding="utf-8") as f:
                data = json.load(f)
            fired = data.get("last_fired") if isinstance(data, dict) else None
            if isinstance(fired, dict):
                now = time.time()
                return {str(k): float(v) for k, v in fired.items()
                        if isinstance(v, (int, float))
                        and now - float(v) <= self.WATCH_STATE_RETENTION_SEC}
        except (OSError, json.JSONDecodeError, ValueError):
            pass
        return {}

    def claim_detection(self, signature, now=None):
        """クールダウン中/無視中なら False。発火を記録（永続化）して True。

        メモリ内だけだと再起動・更新のたびに同じ検知が再発火するので、
        watch_state.json に残してプロセスをまたいで抑制する。
        間隔は設定 detection_cooldown_min（既定6時間）。
        """
        if self.is_ignored(signature):
            return False
        now = time.time() if now is None else now
        with self._watch_state_lock:
            if now - self.last_fired.get(signature, 0) <= self.cooldown_sec():
                return False
            self.last_fired[signature] = now
            self.last_fired = {k: v for k, v in self.last_fired.items()
                               if now - v <= self.WATCH_STATE_RETENTION_SEC}
            try:
                tmp = WATCH_STATE_PATH + ".tmp"
                with open(tmp, "w", encoding="utf-8") as f:
                    json.dump({"last_fired": self.last_fired}, f)
                os.chmod(tmp, 0o600)
                os.replace(tmp, WATCH_STATE_PATH)
            except OSError:
                pass
            return True

    def toolbox(self):
        if self.demo:
            import demo_scenario
            return ToolBox(fixtures=demo_scenario.FIXTURES)
        return ToolBox()

    # ---- 調査ジョブ（チャット質問 / 自動検知 共通）
    def _prune_jobs_locked(self):
        # 終了済みジョブを古い順に捨てる（常駐で無限に溜めない）
        done = [j for j in self.jobs.values()
                if j["status"] not in ("queued", "running")]
        done.sort(key=lambda j: j.get("created_at", 0))
        for j in done[:-JOBS_MAX] if len(done) > JOBS_MAX else []:
            self.jobs.pop(j["id"], None)
            self.job_cancel.pop(j["id"], None)
            self.job_clients.pop(j["id"], None)

    @staticmethod
    def _job_priority(trigger):
        return {"manual": 0, "periodic": 2}.get(trigger, 1)

    def _active_counts_locked(self):
        running = queued = auto = 0
        for j in self.jobs.values():
            if j["status"] == "running":
                running += 1
            elif j["status"] == "queued":
                queued += 1
            else:
                continue
            if j["trigger"] not in ("manual", "periodic"):
                auto += 1
        return running, queued, auto

    def job_admission(self, trigger, now=None):
        """今この調査を受け付けてよいか。(可否, 理由) を返す。

        上限に達していたら受け付けない。呼び出し側は理由をユーザー/
        検知履歴に残すこと（黙って捨てない）。
        """
        now = time.time() if now is None else now
        with self.jobs_lock:
            running, queued, auto = self._active_counts_locked()
            if running + queued >= ACTIVE_JOBS_MAX:
                return False, (f"調査が上限（実行中{running}件＋待ち{queued}件）"
                               "に達しているため")
            if trigger not in ("manual", "periodic"):
                if auto >= AUTO_JOBS_MAX:
                    return False, f"自動調査が上限（{AUTO_JOBS_MAX}件）に達しているため"
                while self._auto_job_starts and \
                        self._auto_job_starts[0] < now - DETECTION_BURST_WINDOW_SEC:
                    self._auto_job_starts.popleft()
                if len(self._auto_job_starts) >= DETECTION_BURST_MAX:
                    return False, (f"検知が集中しているため"
                                   f"（{DETECTION_BURST_WINDOW_SEC // 60}分に"
                                   f"自動調査{DETECTION_BURST_MAX}件まで）")
            return True, ""

    def note_suppressed_detection(self, signature, label, trigger, reason,
                                  now=None):
        """間引いた検知を記録する。まとめて1件の通知にする（隠さない）。"""
        now = time.time() if now is None else now
        with self.jobs_lock:
            if any(s["signature"] == signature for s in self._suppressed):
                return
            self._suppressed.append({
                "signature": signature, "label": label, "trigger": trigger,
                "reason": reason, "at": now})
            self._suppressed = self._suppressed[-50:]
            self._suppressed_total += 1
        self.events.appendleft({
            "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "trigger": trigger,
            "question": f"（間引き）{label}: {reason}自動調査を始めませんでした",
            "signature": signature, "label": label, "ignored": False})

    def _flush_suppressed_summary(self, now=None):
        """間引いた検知が溜まっていたら、まとめてチャットに知らせる。"""
        now = time.time() if now is None else now
        with self.jobs_lock:
            if not self._suppressed:
                return False
            if now - self._suppressed[0]["at"] < SUPPRESSED_SUMMARY_DELAY_SEC:
                return False
            items, self._suppressed = self._suppressed, []
        labels = "、".join(i["label"] for i in items[:10])
        if len(items) > 10:
            labels += f" ほか{len(items) - 10}件"
        self.chat_add({
            "id": secrets.token_hex(6), "role": "assistant",
            "text": (f"検知が集中したため、{len(items)}件の自動調査を"
                     f"間引きました（対象: {labels}）。"
                     "ホストに負荷をかけないための制限です。"
                     "気になる対象はチャットで聞いてください。"
                     "同じ異常が続いていれば、落ち着いた頃に再検知します。"),
            "status": "done", "steps": [], "judgement": None,
            "report": None, "time": datetime.now().strftime("%H:%M")})
        return True

    def start_job(self, trigger, question, chat_msg_id=None, notify_mode="always"):
        """調査を受け付けてキューに入れる。上限超過なら None。

        実行は単一ワーカーが優先度順（手動 > 検知 > 定期）に回す。
        """
        now = time.time()
        job_id = secrets.token_hex(6)
        job = {"id": job_id, "trigger": trigger, "question": question,
               "status": "queued", "steps": [], "judgement": None,
               "report": None, "report_file": None, "chat_msg_id": chat_msg_id,
               "notify_mode": notify_mode,
               "created": datetime.now().strftime("%H:%M:%S"),
               "created_at": now}
        with self._job_cond:
            ok, _reason = self.job_admission(trigger, now=now)
            if not ok:
                return None
            self._prune_jobs_locked()
            self.jobs[job_id] = job
            self.job_cancel[job_id] = threading.Event()
            self._job_queue.append(job)
            if trigger not in ("manual", "periodic"):
                self._auto_job_starts.append(now)
            self._job_cond.notify()
        return job

    def _job_worker_loop(self):
        while True:
            with self._job_cond:
                while not self._job_queue:
                    self._job_cond.wait()
                # 優先度順、同順位は古い順。停止済みは捨てる
                self._job_queue.sort(
                    key=lambda j: (self._job_priority(j["trigger"]),
                                   j["created_at"]))
                job = self._job_queue.pop(0)
            if job["status"] == "cancelled":
                continue
            try:
                self._run_job(job)
            except Exception:  # noqa: BLE001 ワーカーは絶対に死なせない
                with self.jobs_lock:
                    if job["status"] not in ("done", "cancelled"):
                        job["status"] = "error"
                        job["report"] = ("調査中に問題が発生しました。"
                                          "少し待ってからもう一度試してください。")
                try:
                    self._finish_chat(job)
                except Exception:  # noqa: BLE001
                    pass

    def cancel_job(self, job_id, reason=None):
        """調査中のジョブを止める。止められたら True。

        状態は即「cancelled」にし、実行スレッド側は後から上書きしない。
        生成中なら llama-server への接続も閉じて止める。
        reason は時間上限などの打ち切り理由（表示用）。
        """
        with self.jobs_lock:
            job = self.jobs.get(job_id or "")
            if not job or job["status"] not in ("queued", "running"):
                return False
            event = self.job_cancel.get(job_id)
            if event is not None:
                event.set()
            job["status"] = "cancelled"
            job["judgement"] = None
            job["report"] = reason or "停止しました"
            self._job_queue = [j for j in self._job_queue
                               if j["id"] != job_id]
            client = self.job_clients.get(job_id)
        if client is not None:
            client.cancel()
        self._finish_chat(job)
        return True

    def _finish_chat(self, job):
        if job.get("chat_msg_id"):
            self.chat_update(job["chat_msg_id"], status=job["status"],
                             steps=list(job["steps"]), report=job.get("report"),
                             judgement=job.get("judgement"))
            return
        # チャットに紐付いていないジョブ（定期チェック等）:
        # 「毎回送る」なら常に、「異常時だけ」なら正常以外（エラー含む）だけ送る
        if job.get("notify_mode") == "anomaly" and \
                job["status"] == "done" and job.get("judgement") == "正常":
            return
        label = "定期チェック" if job["trigger"] == "periodic" else job["trigger"]
        self.chat_add({"id": secrets.token_hex(6), "role": "assistant",
                       "text": f"{label}: {job['question']}",
                       "status": job["status"], "steps": list(job["steps"]),
                       "judgement": job.get("judgement"),
                       "report": job.get("report"), "job_id": job["id"],
                       "time": datetime.now().strftime("%H:%M")})

    def _job_step(self, job, s):
        if job["status"] == "cancelled":
            return
        job["steps"].append(clean_report(s))
        if job.get("chat_msg_id"):
            self.chat_update(job["chat_msg_id"], status="running",
                             steps=list(job["steps"]))

    def _run_job(self, job):
        """単一ワーカーから呼ばれる。ここでは直列実行が保証されている。"""
        cancel_event = self.job_cancel.get(job["id"])
        timer = None
        try:
            with self.jobs_lock:
                if job["status"] == "cancelled":
                    return  # 順番待ち中に停止された
                job["status"] = "running"
                job["started_at"] = time.time()
            if job.get("chat_msg_id"):
                self.chat_update(job["chat_msg_id"], status="running",
                                 job_id=job["id"])
            # 時間上限: 固まった調査がキューとCPUを占有し続けないように
            timer = threading.Timer(
                JOB_TIMEOUT_SEC, self.cancel_job,
                args=(job["id"],),
                kwargs={"reason": (f"調査が時間上限（{JOB_TIMEOUT_SEC // 60}分）"
                                   "を超えたため打ち切りました。"
                                   "質問を絞って再度試してください。")})
            timer.daemon = True
            timer.start()
            client = LlamaClient(self.llama_url)
            with self.jobs_lock:
                self.job_clients[job["id"]] = client
                already_cancelled = job["status"] == "cancelled"
            if already_cancelled:
                client.cancel()
                return
            if not client.health():
                if job["status"] == "cancelled":
                    return
                job["status"] = "error"
                job["report"] = ("モデルサーバー（llama-server）に接続できません。"
                                  + self._llama_restart_note())
                self._finish_chat(job)
                return
            toolbox = self.toolbox()
            try:
                judgement, report, _ = investigate(
                    client, toolbox, job["question"],
                    log=lambda s: self._job_step(job, s),
                    cancel_event=cancel_event)
                report = clean_report(report)
            except InvestigationCancelled:
                return  # cancel_job 側で理由を保存済み
            except Exception:  # noqa: BLE001
                if job["status"] == "cancelled":
                    return
                job["status"] = "error"
                # 生の例外文字列（HTTP 400 等）は画面に出さない
                job["report"] = ("調査中に問題が発生しました。"
                                  "少し待ってから、質問を絞って"
                                  "もう一度試してください。")
                self._finish_chat(job)
                return
            with self.jobs_lock:
                if job["status"] == "cancelled":
                    return  # 完了直前に停止されたら結果は捨てる
                job["judgement"] = judgement
                job["report"] = report
                job["status"] = "done"
            path = save_report(job["trigger"], job["question"], judgement,
                               report, toolbox.calls)
            job["report_file"] = os.path.basename(path)[:-3] + ".json"
            self._finish_chat(job)
        finally:
            if timer is not None:
                timer.cancel()
            with self.jobs_lock:
                self.job_clients.pop(job["id"], None)

    # ---- 定期チェック（何分に1回かは設定。結果の送り方は report_mode）
    # ---- 自己防衛（メモリ監視）
    @staticmethod
    def _mem_available_ratio(meminfo_path="/proc/meminfo"):
        try:
            vals = {}
            with open(meminfo_path) as f:
                for line in f:
                    k, _, v = line.partition(":")
                    if k in ("MemTotal", "MemAvailable"):
                        vals[k] = int(v.split()[0])
            if vals.get("MemTotal"):
                return vals.get("MemAvailable", 0) / vals["MemTotal"]
        except (OSError, ValueError, IndexError):
            pass
        return None

    @staticmethod
    def _rss_mb(pid, proc_root="/proc"):
        try:
            with open(f"{proc_root}/{pid}/status") as f:
                for line in f:
                    if line.startswith("VmRSS:"):
                        return int(line.split()[1]) // 1024
        except (OSError, ValueError, IndexError):
            pass
        return None

    @staticmethod
    def _rss_anon_mb(pid, proc_root="/proc"):
        """匿名メモリ MB。status の RssAnon、無ければ smaps_rollup。

        どちらも読めなければ None（判定材料なしとして扱い、
        総RSSへのフォールバックはしない。誤再起動を避けるため）。
        """
        try:
            with open(f"{proc_root}/{pid}/status") as f:
                for line in f:
                    if line.startswith("RssAnon:"):
                        return int(line.split()[1]) // 1024
        except (OSError, ValueError, IndexError):
            pass
        try:
            with open(f"{proc_root}/{pid}/smaps_rollup") as f:
                for line in f:
                    if line.startswith("RssAnon:"):
                        return int(line.split()[1]) // 1024
        except (OSError, ValueError, IndexError):
            pass
        return None

    def _memory_guard(self, now=None):
        """llama-server が膨張したら再起動してメモリを解放する。

        - 匿名メモリが上限超え かつ 調査中でない → 再起動
        - ホスト空きが危険水準 → 調査中でも再起動（ホスト保護優先。
          調査はエラー/フォールバック報告になる）
        再起動はクールダウン付き。再起動したら True。
        """
        now = time.time() if now is None else now
        if now - self._last_llama_restart < LLAMA_RESTART_COOLDOWN_SEC:
            return False
        pids = self._llama_pids()
        if not pids:
            return False
        anon_vals = [v for v in (self._rss_anon_mb(pid) for pid in pids)
                     if v is not None]
        rss_anon = max(anon_vals) if anon_vals else None
        kind = (self.config or {}).get("model_kind", "q4")
        limit = LLAMA_RSS_ANON_LIMIT_MB.get(
            kind, LLAMA_RSS_ANON_LIMIT_MB["q4"])
        ratio = self._mem_available_ratio()
        emergency = ratio is not None and ratio < MEM_AVAILABLE_MIN_RATIO
        if (rss_anon is None or rss_anon <= limit) and not emergency:
            return False
        busy = any(j["status"] in ("queued", "running")
                   for j in self.jobs.values())
        if busy and not emergency:
            return False  # 調査が終わるまで待つ
        # 緊急時はバックオフ待ちを飛ばすが、ブレーカー開放中
        # （再起動が繰り返し失敗している）は再起動を重ねない
        started, _msg = self._request_llama_restart(
            kind, "メモリ自己防衛", now=now, bypass_backoff=emergency)
        if not started:
            return False
        self._last_llama_restart = now
        self.chat_add({"id": secrets.token_hex(6), "role": "assistant",
                       "text": (f"メモリ自己防衛: llama-server 匿名メモリ "
                                f"{'不明' if rss_anon is None else str(rss_anon) + 'MB'}"
                                f"（上限{limit}MB、ホスト空き"
                                f"{'不明' if ratio is None else format(ratio, '.1%')}）"
                                "のため再起動してメモリを解放します"),
                       "status": "done", "steps": [], "judgement": None,
                       "report": None,
                       "time": datetime.now().strftime("%H:%M")})
        return True

    # ---- モデル異常終了・再起動ループ対策
    def llama_restart_state(self, now=None):
        now = time.time() if now is None else now
        return {
            "restarting": self._llama_restarting,
            "failures": self._llama_failures,
            "breaker_open": now < self._llama_breaker_until,
            "breaker_until_in_sec": max(
                0, int(self._llama_breaker_until - now))
            if now < self._llama_breaker_until else None,
            "next_retry_in_sec": max(
                0, int(self._llama_next_retry_at - now))
            if now < self._llama_next_retry_at else None,
            "last_error": self._llama_last_error,
        }

    def _llama_restart_note(self, now=None):
        """モデル未接続時の案内（自動再起動の状態を正直に出す）。"""
        st = self.llama_restart_state(now)
        if st["restarting"]:
            return "自動で再起動中です。少し待ってから再度試してください。"
        if st["breaker_open"]:
            return (f"再起動が{st['failures']}回連続で失敗したため、"
                    f"自動再起動を約{max(1, st['breaker_until_in_sec'] // 60)}分"
                    "止めています。server.log を確認してください"
                    "（設定タブのモデル切替で手動再試行できます）。")
        if st["next_retry_in_sec"] is not None:
            return (f"自動再起動を約{st['next_retry_in_sec']}秒後に"
                    "試みます（失敗が続く場合は間隔を空けます）。")
        return "自動再起動を試みます。少し待ってから再度試してください。"

    def _record_llama_restart_result(self, ok, detail, reason, now=None):
        """再起動結果を記録し、バックオフ/ブレーカーを更新する。通知文を返す。"""
        now = time.time() if now is None else now
        with self._llama_restart_lock:
            self._llama_restarting = False
            if ok:
                recovered = self._llama_failures > 0
                self._llama_failures = 0
                self._llama_next_retry_at = 0.0
                self._llama_breaker_until = 0.0
                self._llama_last_error = None
                self._llama_unhealthy_since = None
                return ("モデルサーバーが復旧しました。" if recovered else None)
            self._llama_failures += 1
            self._llama_last_error = detail or "再起動に失敗しました"
            failures = self._llama_failures
            backoff = LLAMA_RESTART_BACKOFF_SEC[
                min(failures - 1, len(LLAMA_RESTART_BACKOFF_SEC) - 1)]
            self._llama_next_retry_at = now + backoff
            if failures >= LLAMA_RESTART_MAX_FAILURES:
                self._llama_breaker_until = now + LLAMA_BREAKER_OPEN_SEC
                self._llama_next_retry_at = self._llama_breaker_until
                return (f"モデルサーバーの再起動が{failures}回連続で失敗したため、"
                        f"自動再起動を{LLAMA_BREAKER_OPEN_SEC // 60}分止めます"
                        f"（{reason}）。ホストに負荷をかけ続けないための措置です。"
                        "server.log を確認してください。"
                        "設定タブのモデル切替で手動再試行できます。")
            return None

    def _restart_llama_tracked(self, kind, reason):
        try:
            ok, detail = self._restart_llama(kind)
        except Exception as e:  # noqa: BLE001
            ok, detail = False, str(e)
        notice = self._record_llama_restart_result(ok, detail, reason)
        if notice:
            self.chat_add({"id": secrets.token_hex(6), "role": "assistant",
                           "text": notice, "status": "done", "steps": [],
                           "judgement": None, "report": None,
                           "time": datetime.now().strftime("%H:%M")})

    def _request_llama_restart(self, kind, reason, now=None,
                               bypass_backoff=False):
        """条件を満たせば裏で再起動を始める。(開始したか, 理由)"""
        now = time.time() if now is None else now
        with self._llama_restart_lock:
            if self._llama_restarting:
                return False, "再起動中です"
            if now < self._llama_breaker_until:
                return False, "自動再起動を止めています（連続失敗のため）"
            if not bypass_backoff and now < self._llama_next_retry_at:
                return False, "バックオフ中です"
            self._llama_restarting = True
        threading.Thread(target=self._restart_llama_tracked,
                         args=(kind, reason), daemon=True).start()
        return True, ""

    def _model_supervisor(self, now=None):
        """llama-server が落ちていたら、間隔を空けて自動再起動する。

        - 起動直後/モデル読み込み中の猶予を置く
        - 調査中は再起動しない（調査のエラー/時間上限で終わるのを待つ）
        - 失敗が続けばバックオフ→ブレーカーで止めて通知する
        再起動を開始したら True。
        """
        now = time.time() if now is None else now
        if not self.config or self._llama_restarting:
            return False
        # 自前で起動する構成（127.0.0.1:8080）の時だけ監督する。
        # 外部管理の llama-server を勝手に再起動しに行かない。
        if self.llama_url.rstrip("/") != "http://127.0.0.1:8080":
            return False
        kind = (self.config or {}).get("model_kind", "q4")
        if kind not in MODELS:
            kind = "q4"
        if not os.path.isfile(os.path.join(MODEL_DIR, MODELS[kind]["file"])):
            return False  # モデル未取得なら起動しようがない
        if self.model_dl.get(kind, {}).get("status") == "downloading":
            return False
        if self.model_health():
            self._llama_unhealthy_since = None
            if self._llama_failures:
                # 外部で復旧した。失敗カウントを戻す
                self._record_llama_restart_result(True, "", "復旧確認", now=now)
            return False
        if self._llama_unhealthy_since is None:
            self._llama_unhealthy_since = now
            return False
        if now - self._llama_unhealthy_since < LLAMA_UNHEALTHY_GRACE_SEC:
            return False
        if any(j["status"] in ("queued", "running")
               for j in self.jobs.values()):
            return False
        started, _msg = self._request_llama_restart(
            kind, "モデル異常終了", now=now)
        return started

    # ---- リソース表示（CPU/メモリ。安定性確認用、読み取りのみ）
    @staticmethod
    def _read_meminfo_mb(meminfo_path="/proc/meminfo"):
        vals = {}
        try:
            with open(meminfo_path) as f:
                for line in f:
                    k, _, v = line.partition(":")
                    if k in ("MemTotal", "MemAvailable",
                             "SwapTotal", "SwapFree"):
                        vals[k] = int(v.split()[0]) // 1024
        except (OSError, ValueError, IndexError):
            return {}
        return vals

    @staticmethod
    def _host_cpu_times(stat_path="/proc/stat"):
        try:
            with open(stat_path) as f:
                parts = f.readline().split()
            nums = [int(x) for x in parts[1:]]
            idle = nums[3] + (nums[4] if len(nums) > 4 else 0)
            return sum(nums), idle
        except (OSError, ValueError, IndexError):
            return None

    @staticmethod
    def _proc_cpu_ticks(pid, proc_root="/proc"):
        try:
            with open(f"{proc_root}/{pid}/stat") as f:
                rest = f.read().rsplit(")", 1)[1].split()
            # rest[0]=state(field3) なので utime=field14 は rest[11]
            return int(rest[11]) + int(rest[12])
        except (OSError, ValueError, IndexError):
            return None

    def _cpu_percent(self, key, total, idle_or_ticks, now, is_host):
        """前回サンプルとの差分でCPU%を出す。初回/間隔不足は None。"""
        prev = self._resource_cache.get(key)
        self._resource_cache[key] = (now, total, idle_or_ticks)
        if not prev or now - prev[0] < 0.5:
            return None
        dt = now - prev[0]
        if is_host:
            d_total, d_idle = total - prev[1], idle_or_ticks - prev[2]
            if d_total <= 0:
                return None
            return round(max(0.0, (1 - d_idle / d_total) * 100), 1)
        d_ticks = idle_or_ticks - prev[2]
        if d_ticks < 0:
            return None
        try:
            clk = os.sysconf("SC_CLK_TCK")
        except (ValueError, OSError, AttributeError):
            clk = 100
        # マルチスレッド分は100%を超えうる（コア数ぶんが上限）
        return round(d_ticks / clk / dt * 100, 1)

    def resources(self, now=None):
        now = time.time() if now is None else now
        mem = self._read_meminfo_mb()
        host = self._host_cpu_times()
        host_cpu = self._cpu_percent("host", host[0], host[1], now, True) \
            if host else None

        def proc_info(key, pids):
            rss = sum(self._rss_mb(p) or 0 for p in pids) if pids else None
            ticks = [self._proc_cpu_ticks(p) for p in pids]
            ticks = sum(t for t in ticks if t is not None) \
                if any(t is not None for t in ticks) else None
            cpu = self._cpu_percent(key, 0, ticks, now, False) \
                if ticks is not None else None
            return {"pids": pids, "rss_mb": rss, "cpu_percent": cpu}

        with self.jobs_lock:
            running, queued, auto = self._active_counts_locked()
            suppressed_pending = len(self._suppressed)
        return {
            "host_cpu_percent": host_cpu,
            "cpu_count": os.cpu_count(),
            "mem_total_mb": mem.get("MemTotal"),
            "mem_available_mb": mem.get("MemAvailable"),
            "mem_used_percent": round(
                (1 - mem["MemAvailable"] / mem["MemTotal"]) * 100, 1)
            if mem.get("MemTotal") and mem.get("MemAvailable") is not None
            else None,
            "swap_total_mb": mem.get("SwapTotal"),
            "swap_used_mb": (mem["SwapTotal"] - mem.get("SwapFree", 0))
            if mem.get("SwapTotal") is not None else None,
            "llama": proc_info("llama", self._llama_pids()),
            "webui": proc_info("webui", [os.getpid()]),
            "jobs": {"running": running, "queued": queued, "auto": auto,
                     "running_max": JOB_RUNNING_MAX,
                     "queue_max": JOB_QUEUE_MAX,
                     "auto_max": AUTO_JOBS_MAX},
            "suppressed_pending": suppressed_pending,
            "suppressed_total": self._suppressed_total,
            "llama_restart": self.llama_restart_state(now),
            "uptime_sec": int(now - self.started_at),
        }

    def _scheduler_loop(self):
        # 起動直後は走らせず、設定間隔ごとにチェックする。設定変更は次回から反映。
        while not self._scheduler_stop.wait(5):
            if not self.config:
                continue
            self._flush_suppressed_summary()
            self._model_supervisor()
            self._memory_guard()
            interval_min = self.setting("check_interval_min") or 0
            # テスト/調整用に秒指定があれば優先（画面からは分単位のみ）
            interval_sec = (self.config or {}).get("check_interval_sec") \
                or interval_min * 60
            if not interval_sec:
                self.next_check_at = None
                continue
            now = time.time()
            if self.next_check_at is None:
                self.next_check_at = now + interval_sec
                continue
            if now < self.next_check_at:
                continue
            self.next_check_at = now + interval_sec
            if any(j["status"] in ("queued", "running")
                   for j in self.jobs.values()):
                continue  # 前回/他の調査がまだ終わっていない（積み上げない）
            self.last_check_at = now
            self.start_job(
                "periodic",
                "定期チェック: サーバーの状態（ディスク容量、メモリ、"
                "サービスの停止、直近のエラー）を確認して判定してください",
                notify_mode=self.setting("report_mode"))

    # ---- モデル切替（未DLなら取得してから llama-server を再起動）
    def switch_model(self, kind):
        """(ok, message) を返す。DLが必要なら裏で取得し、完了後に切替。"""
        if kind not in MODELS:
            return False, "モデルは q4 か q8 を選んでください"
        if self._llama_restarting:
            return False, "モデル再起動中です。終わってから切り替えてください"
        if (self.config or {}).get("model_kind") == kind and \
                os.path.isfile(os.path.join(MODEL_DIR, MODELS[kind]["file"])):
            if self.model_health():
                return True, f"既に {MODELS[kind]['label']} を使っています"
            # 同じモデルでも、落ちている/ブレーカー開放中なら
            # 手動再試行として再起動する
            return True, self._apply_model(kind)
        if self.model_dl.get(kind, {}).get("status") == "downloading":
            return True, f"{MODELS[kind]['label']} をダウンロード中です"
        path = os.path.join(MODEL_DIR, MODELS[kind]["file"])
        if os.path.isfile(path):
            return True, self._apply_model(kind)
        self.model_dl[kind] = {"status": "downloading", "error": None, "percent": 0}
        threading.Thread(target=self._download_and_apply, args=(kind,),
                         daemon=True).start()
        return True, (f"{MODELS[kind]['label']} をダウンロードしています。"
                      "終わったら自動で切り替えます")

    def _download_and_apply(self, kind):
        m = MODELS[kind]
        os.makedirs(MODEL_DIR, exist_ok=True)
        dest = os.path.join(MODEL_DIR, m["file"])
        part = dest + ".part"
        try:
            have = os.path.getsize(part) if os.path.exists(part) else 0
            req = urllib.request.Request(
                f"{HF_BASE}/{m['file']}",
                headers={"User-Agent": "asra-watchdog"})
            if have:
                req.add_header("Range", f"bytes={have}-")
            try:
                resp = urllib.request.urlopen(req)
            except urllib.error.HTTPError as e:
                if e.code != 416:
                    raise
                resp = None  # .part が既に全部ある
            if resp is not None:
                if have and resp.status != 206:
                    have = 0
                total = have + int(resp.headers.get("Content-Length") or 0) \
                    or m["bytes"]
                done = have
                with open(part, "ab" if have else "wb") as f:
                    while True:
                        chunk = resp.read(1 << 20)
                        if not chunk:
                            break
                        f.write(chunk)
                        done += len(chunk)
                        self.model_dl[kind]["percent"] = \
                            min(100, round(done * 100 / total, 1))
            # sha256 検証（壊れたモデルで起動しない）
            h = hashlib.sha256()
            with open(part, "rb") as f:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h.update(chunk)
            if h.hexdigest() != m["sha256"]:
                os.remove(part)
                raise ValueError("sha256 が一致しません。もう一度試してください")
            os.replace(part, dest)
            self.model_dl[kind] = {"status": "done", "error": None, "percent": 100}
            msg = self._apply_model(kind)
            self.chat_add({"id": secrets.token_hex(6), "role": "assistant",
                           "text": msg, "status": "done", "steps": [],
                           "judgement": None, "report": None,
                           "time": datetime.now().strftime("%H:%M")})
        except Exception as e:  # noqa: BLE001
            self.model_dl[kind] = {"status": "error", "error": str(e),
                                   "percent": self.model_dl.get(kind, {}).get("percent", 0)}

    def _apply_model(self, kind):
        self.config["model_kind"] = kind
        save_config(self.config)
        # 手動切替はブレーカー開放中でも試せる（人の判断を優先）。
        # 結果は記録し、成功すれば失敗カウント/ブレーカーを戻す。
        with self._llama_restart_lock:
            self._llama_restarting = True
        try:
            ok, detail = self._restart_llama(kind)
        except Exception as e:  # noqa: BLE001
            ok, detail = False, str(e)
        self._record_llama_restart_result(ok, detail, "手動モデル切替")
        label = MODELS[kind]["label"]
        if ok:
            return f"モデルを {label} に切り替えました"
        return (f"モデル設定を {label} に変更しました。"
                f"llama-server の再起動は手動でお願いします（{detail}）")

    def _restart_llama(self, kind):
        """pidfile（無ければ /proc 走査）で自前の llama-server だけ止めて起動し直す。"""
        model_path = os.path.join(MODEL_DIR, MODELS[kind]["file"])
        serve = os.path.join(HERE, "serve.sh")
        if not os.path.isfile(serve):
            return False, "serve.sh が見つかりません"
        for pid in self._llama_pids():
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                pass
        for _ in range(20):
            if not self._llama_pids():
                break
            time.sleep(0.5)
        try:
            log = open(os.path.join(HERE, "server.log"), "ab")
            proc = subprocess.Popen(
                ["bash", serve, model_path], cwd=HERE, stdout=log,
                stderr=subprocess.STDOUT, start_new_session=True)
            with open(os.path.join(HERE, "llama.pid"), "w") as f:
                f.write(str(proc.pid))
        except OSError as e:
            return False, str(e)
        self._health_cache = (0.0, False)
        for _ in range(60):  # モデル読み込み待ち（最大約2分）
            if LlamaClient(self.llama_url).health():
                self._health_cache = (time.time(), True)
                return True, ""
            if proc.poll() is not None:
                return False, "llama-server が起動直後に終了しました"
            time.sleep(2)
        return False, "起動確認がタイムアウトしました"

    def _llama_pids(self):
        pids = []
        pidfile = os.path.join(HERE, "llama.pid")
        try:
            with open(pidfile) as f:
                pid = int(f.read().strip())
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                if b"llama-server" in f.read():
                    pids.append(pid)
        except (OSError, ValueError):
            pass
        if pids:
            return pids
        # 旧インストール（pidfile無し）向け: 自分のモデルを使う llama-server のみ
        try:
            for name in os.listdir("/proc"):
                if not name.isdigit() or int(name) == os.getpid():
                    continue
                try:
                    with open(f"/proc/{name}/cmdline", "rb") as f:
                        cmd = f.read()
                except OSError:
                    continue
                if b"llama-server" in cmd and \
                        os.path.abspath(MODEL_DIR).encode() in cmd:
                    pids.append(int(name))
        except OSError:
            pass
        return pids

    # ---- ログ監視（watcher.PATTERNS を再利用）
    def watcher_running(self):
        return bool(self.watcher_thread and self.watcher_thread.is_alive())

    def start_watcher(self, log_paths):
        self.stop_watcher()
        # デモログはデモモード明示時のみ。通常監視に混ざったら除外する。
        # 逆にデモモードでは実ログを監視しない（疑似ホストと食い違うため）。
        if self.demo:
            paths = [p for p in log_paths
                     if is_demo_log(p) and os.path.isfile(p)]
        else:
            paths = [p for p in log_paths
                     if not is_demo_log(p) and os.path.isfile(p)]
        if not paths:
            return False, "監視できるログファイルがありません（パスを確認してください）"
        self.watcher_stop = threading.Event()
        self.watcher_logs = paths
        self.watcher_thread = threading.Thread(
            target=self._watch_loop, args=(paths,), daemon=True)
        self.watcher_thread.start()
        return True, f"監視開始: {', '.join(paths)}"

    def stop_watcher(self):
        self.watcher_stop.set()
        if self.watcher_thread:
            self.watcher_thread.join(timeout=3)
        self.watcher_thread = None
        self.watcher_logs = []

    def _watch_loop(self, log_paths):
        files = {}
        for p in log_paths:
            f = open(p, encoding="utf-8", errors="replace")
            f.seek(0, os.SEEK_END)
            files[p] = f
        hits = {name: deque() for name, *_ in PATTERNS}
        while not self.watcher_stop.is_set():
            for log_path, f in files.items():
                for line in f:
                    now = time.time()
                    for name, rx, thresh, window, question in PATTERNS:
                        if not rx.search(line):
                            continue
                        dq = hits[name]
                        dq.append(now)
                        while dq and dq[0] < now - window:
                            dq.popleft()
                        if len(dq) < thresh:
                            continue
                        signature = detection_signature(name, line)
                        label = detection_label(name, line)
                        # 「無視する」済みの検知（サービス）は出さない
                        if self.is_ignored(signature):
                            dq.clear()
                            continue
                        # 同じ検知の調査が進行中なら重ねて始めない
                        # （クールダウンを消費しない）
                        if any(j["trigger"] == name and j["status"] in
                               ("queued", "running") for j in self.jobs.values()):
                            dq.clear()
                            continue
                        # 調査数の上限/検知集中の間引き。原因調査OFFの
                        # 通知だけなら負荷にならないので制限しない。
                        # 間引いた検知は記録してまとめて通知し、
                        # クールダウンは消費しない（空けば再検知できる）。
                        if self.setting("deep_dive"):
                            ok, reason = self.job_admission(name, now=now)
                            if not ok:
                                self.note_suppressed_detection(
                                    signature, label, name, reason, now=now)
                                dq.clear()
                                continue
                        # 同じ検知（同じサービス/同じ内容）はクールダウン中
                        # （既定6時間、設定可）再発火させない。
                        # 再起動をまたいでも効く永続クールダウン。
                        if not self.claim_detection(signature, now):
                            dq.clear()
                            continue
                        dq.clear()
                        question = detection_question(
                            name, question, line, log_path)
                        self.events.appendleft({
                            "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                            "trigger": name, "question": question,
                            "signature": signature, "label": label,
                            "ignored": False})
                        if not self.setting("deep_dive"):
                            # 原因調査モードOFF: 検知だけ知らせて調べに行かない
                            self.chat_add({
                                "id": secrets.token_hex(6), "role": "assistant",
                                "text": (f"検知: {name}\n{question}\n"
                                         "（原因調査モードがOFFのため、"
                                         "ここで止めています。設定でONにすると"
                                         "原因まで調べます）"),
                                "status": "done", "steps": [],
                                "judgement": None, "report": None,
                                "job_id": None,
                                "detection_signature": signature,
                                "detection_label": label,
                                "detection_trigger": name,
                                "time": datetime.now().strftime("%H:%M")})
                            continue
                        msg = self.chat_add({
                            "id": secrets.token_hex(6), "role": "assistant",
                            "text": f"検知: {name}\n{question}", "status": "queued",
                            "steps": [], "judgement": None, "report": None,
                            "job_id": None,
                            "detection_signature": signature,
                            "detection_label": label,
                            "detection_trigger": name,
                            "time": datetime.now().strftime("%H:%M")})
                        job = self.start_job(name, question, chat_msg_id=msg["id"])
                        if job is None:
                            # 受付確認と開始の間に上限に達した（競合）。
                            # 黙って消さず、理由を残す。
                            self.note_suppressed_detection(
                                signature, label, name,
                                "調査が上限に達しているため", now=now)
                            self.chat_update(
                                msg["id"], status="done",
                                report=("調査が上限に達しているため、"
                                        "この検知の自動調査は間引きました。"
                                        "気になる場合はチャットで聞いてください。"))
                            continue
                        self.chat_update(msg["id"], job_id=job["id"])
            time.sleep(0.5)
        for f in files.values():
            f.close()

    # ---- 報告一覧
    def list_reports(self):
        out = []
        if os.path.isdir(REPORTS):
            for name in sorted(os.listdir(REPORTS), reverse=True):
                if not REPORT_NAME_RE.match(name):
                    continue
                try:
                    with open(os.path.join(REPORTS, name), encoding="utf-8") as f:
                        d = json.load(f)
                    out.append({"file": name, "time": d.get("time"),
                                "trigger": d.get("trigger"),
                                "question": d.get("question"),
                                "judgement": d.get("judgement")})
                except (OSError, json.JSONDecodeError):
                    continue
        return out[:100]

    def read_report(self, name):
        if not REPORT_NAME_RE.match(name or ""):
            return None
        try:
            with open(os.path.join(REPORTS, name), encoding="utf-8") as f:
                d = json.load(f)
            # 旧報告に生タグが残っていても画面には出さない
            if isinstance(d.get("report"), str):
                d["report"] = clean_report(d["report"])
            return d
        except (OSError, json.JSONDecodeError):
            return None


APP = None  # main() で初期化


# ---------------------------------------------------------------- HTTP
class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # 静かに
        pass

    # ---- helpers
    def send_json(self, obj, code=200, headers=None):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def read_json(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
            return json.loads(self.rfile.read(n) or b"{}")
        except (ValueError, json.JSONDecodeError):
            return {}

    def session(self):
        cookie = self.headers.get("Cookie") or ""
        m = re.search(r"asra_session=([0-9a-f]+)", cookie)
        token = m.group(1) if m else None
        return token, APP.sessions.get(token) if token else None

    def authed(self):
        cfg = APP.config
        if not cfg or not cfg.get("password"):
            return True  # パスワード未設定（デバイス内のみのときだけ許可）
        return self.session()[1] is not None

    def csrf_ok(self):
        cfg = APP.config
        if not cfg or not cfg.get("password"):
            # パスワード無しでも、他サイトからのPOSTを弾くため独自ヘッダを要求
            return self.headers.get("X-Asra-UI") == "1"
        csrf = self.session()[1]
        return bool(csrf) and hmac.compare_digest(
            self.headers.get("X-CSRF-Token") or "", csrf)

    # ---- routing
    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if u.path == "/":
            body = PAGE.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif u.path == "/api/state":
            self.api_state()
        elif u.path == "/api/model-status":
            self.api_model_status()
        elif u.path == "/api/reports":
            if not self.authed():
                return self.send_json({"error": "unauthorized"}, 401)
            events = [dict(e, ignored=APP.is_ignored(e.get("signature") or ""))
                      for e in APP.events]
            self.send_json({"reports": APP.list_reports(), "events": events})
        elif u.path == "/api/report":
            if not self.authed():
                return self.send_json({"error": "unauthorized"}, 401)
            d = APP.read_report((q.get("name") or [""])[0])
            self.send_json(d or {"error": "not found"}, 200 if d else 404)
        elif u.path == "/api/chat":
            if not self.authed():
                return self.send_json({"error": "unauthorized"}, 401)
            self.send_json({"messages": APP.chat_view(),
                            "active_jobs": APP.active_jobs()})
        elif u.path == "/api/job":
            if not self.authed():
                return self.send_json({"error": "unauthorized"}, 401)
            job = APP.jobs.get((q.get("id") or [""])[0])
            self.send_json(job or {"error": "not found"}, 200 if job else 404)
        else:
            self.send_json({"error": "not found"}, 404)

    def do_POST(self):
        u = urlparse(self.path)
        data = self.read_json()
        if u.path == "/api/setup":
            return self.api_setup(data)
        if u.path == "/api/login":
            return self.api_login(data)
        if not self.authed():
            return self.send_json({"error": "unauthorized"}, 401)
        if not self.csrf_ok():
            return self.send_json({"error": "csrf"}, 403)
        routes = {
            "/api/logout": self.api_logout,
            "/api/ask": self.api_ask,
            "/api/job/cancel": self.api_job_cancel,
            "/api/chat/clear": self.api_chat_clear,
            "/api/watch": self.api_watch,
            "/api/detection/ignore": self.api_detection_ignore,
            "/api/detection/unignore": self.api_detection_unignore,
            "/api/settings": self.api_settings,
            "/api/model": self.api_model,
            "/api/demo/inject": self.api_demo_inject,
        }
        fn = routes.get(u.path)
        if fn:
            fn(data)
        else:
            self.send_json({"error": "not found"}, 404)

    # ---- endpoints
    def api_state(self):
        cfg = APP.config
        token, csrf = self.session()
        self.send_json({
            "setup_done": bool(cfg),
            "authed": self.authed(),
            "csrf": csrf,
            "bind": (cfg or {}).get("bind", "local"),
            "port": (cfg or {}).get("port", APP.initial_port),
            "lan_ip": lan_ip(),
            "demo": APP.demo,
            "has_password": bool(cfg and cfg.get("password")),
            "watch_logs": (cfg or {}).get("watch_logs", []),
            "watcher_running": APP.watcher_running(),
            "watcher_logs": APP.watcher_logs,
            "model_ok": APP.model_health() if cfg else None,
            "llama_url": APP.llama_url,
            "model_kind": (cfg or {}).get("model_kind", "q4"),
            "check_interval_min": APP.setting("check_interval_min"),
            "report_mode": APP.setting("report_mode"),
            "deep_dive": bool(APP.setting("deep_dive")),
            "daemon": bool(APP.setting("daemon")),
            "detection_cooldown_min": APP.cooldown_sec() // 60,
            "ignored_detections": APP.ignored_detections(),
            "next_check_in_sec": (max(0, int(APP.next_check_at - time.time()))
                                  if APP.next_check_at else None),
            "last_check_at": (datetime.fromtimestamp(APP.last_check_at)
                              .strftime("%H:%M:%S") if APP.last_check_at else None),
            "uptime_sec": int(time.time() - APP.started_at),
            "active_jobs": APP.active_jobs() if cfg else [],
            # ホストのリソース情報は認証後にだけ出す（LANで未ログインの
            # 相手にサーバー状態を見せない）
            "resources": APP.resources() if (cfg and self.authed()) else None,
        })

    def api_model_status(self):
        out = {}
        for kind, m in MODELS.items():
            full = os.path.join(MODEL_DIR, m["file"])
            part = full + ".part"
            done = os.path.getsize(full) if os.path.exists(full) else 0
            partial = os.path.getsize(part) if os.path.exists(part) else 0
            got = done or partial
            dl = APP.model_dl.get(kind, {})
            out[kind] = {"label": m["label"], "file": m["file"],
                         "bytes_total": m["bytes"], "bytes_got": got,
                         "percent": min(100, round(got * 100 / m["bytes"], 1)) if m["bytes"] else 0,
                         "ready": bool(done),
                         "downloading": dl.get("status") == "downloading"
                         or bool(partial and not done),
                         "dl_status": dl.get("status"), "dl_error": dl.get("error")}
        self.send_json({"models": out,
                        "current": (APP.config or {}).get("model_kind", "q4")})

    def api_setup(self, data):
        if APP.config:
            return self.send_json({"error": "セットアップ済みです（やり直す場合は --reset）"}, 409)
        bind = data.get("bind")
        if bind not in ("local", "lan"):
            return self.send_json({"error": "公開範囲を選んでください"}, 400)
        try:
            port = int(data.get("port") or DEFAULT_PORT)
            assert 1024 <= port <= 65535
        except (ValueError, AssertionError):
            return self.send_json({"error": "ポートは 1024〜65535 で指定してください"}, 400)
        password = data.get("password") or ""
        if bind == "lan" and len(password) < 6:
            return self.send_json(
                {"error": "LAN公開では管理パスワード（6文字以上）が必須です"}, 400)
        if password and len(password) < 6:
            return self.send_json({"error": "パスワードは6文字以上にしてください"}, 400)
        model_kind = data.get("model_kind") or "q4"
        if model_kind not in MODELS:
            return self.send_json({"error": "モデルは q4 か q8 を選んでください"}, 400)
        watch_logs = [str(p).strip() for p in (data.get("watch_logs") or [])
                      if str(p).strip() and not is_demo_log(str(p).strip())]
        cfg = {
            "setup_done": True,
            "bind": bind,
            "port": port,
            "password": hash_password(password) if password else None,
            "watch_logs": watch_logs,
            "model_kind": model_kind,
            **SETTING_DEFAULTS,
            # --demo はその起動限りの明示指定。設定に焼き付けて
            # 通常起動でもデモが続く状態にしない（チェック時のみ保存）
            "demo": bool(data.get("demo")),
            "llama_url": "http://127.0.0.1:8080",
            "created_at": datetime.now().isoformat(timespec="seconds"),
        }
        save_config(cfg)
        APP.config = cfg
        # セッション発行（セットアップした本人はそのまま入れる）
        headers = {}
        if cfg["password"]:
            token = secrets.token_hex(24)
            APP.sessions[token] = secrets.token_hex(16)
            headers["Set-Cookie"] = (f"asra_session={token}; HttpOnly; "
                                     "SameSite=Lax; Path=/")
        host = "0.0.0.0" if bind == "lan" else "127.0.0.1"
        url = f"http://{lan_ip() or '127.0.0.1'}:{port}/" if bind == "lan" \
            else f"http://127.0.0.1:{port}/"
        self.send_json({"ok": True, "url": url, "rebind": True}, headers=headers)
        # 選択した公開範囲/ポートで待ち受け直す
        threading.Thread(target=rebind_server, args=(host, port), daemon=True).start()
        if watch_logs:
            APP.start_watcher(watch_logs)

    def api_login(self, data):
        cfg = APP.config
        if not cfg or not cfg.get("password"):
            return self.send_json({"ok": True})
        if not check_password(data.get("password") or "", cfg["password"]):
            time.sleep(0.5)  # 総当たりを少し遅くする
            return self.send_json({"error": "パスワードが違います"}, 401)
        token = secrets.token_hex(24)
        APP.sessions[token] = secrets.token_hex(16)
        self.send_json({"ok": True}, headers={
            "Set-Cookie": f"asra_session={token}; HttpOnly; SameSite=Lax; Path=/"})

    def api_logout(self, data):
        token, _ = self.session()
        APP.sessions.pop(token, None)
        self.send_json({"ok": True}, headers={
            "Set-Cookie": "asra_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0"})

    def api_ask(self, data):
        question = (data.get("question") or "").strip()
        if not question:
            return self.send_json({"error": "質問を入力してください"}, 400)
        question = question[:500]
        now = datetime.now().strftime("%H:%M")
        APP.chat_add({"id": secrets.token_hex(6), "role": "user",
                      "text": question, "time": now})
        reply = smalltalk_reply(question)
        if reply is not None:
            APP.chat_add({"id": secrets.token_hex(6), "role": "assistant",
                          "text": reply, "status": "done", "steps": [],
                          "judgement": None, "report": None, "time": now})
            return self.send_json({"reply": reply})
        msg = APP.chat_add({"id": secrets.token_hex(6), "role": "assistant",
                            "text": None, "status": "queued", "steps": [],
                            "judgement": None, "report": None, "job_id": None,
                            "time": now})
        job = APP.start_job("manual", question, chat_msg_id=msg["id"])
        if job is None:
            # キュー上限。無限に積まず、理由をその場で返す
            text = (f"調査が上限（実行中{JOB_RUNNING_MAX}件＋"
                    f"待ち{JOB_QUEUE_MAX}件まで）に達しています。"
                    "終わるのを待ってから、もう一度聞いてください。")
            APP.chat_update(msg["id"], status="done", text=text)
            return self.send_json({"ok": False, "busy": True,
                                   "message": text,
                                   "message_id": msg["id"]})
        APP.chat_update(msg["id"], job_id=job["id"])
        self.send_json({"job_id": job["id"], "message_id": msg["id"]})

    def api_job_cancel(self, data):
        job_id = data.get("job_id") or data.get("id")
        if not job_id and data.get("message_id"):
            for m in APP.chat_view():
                if m.get("id") == data["message_id"]:
                    job_id = m.get("job_id")
                    break
        if APP.cancel_job(job_id):
            self.send_json({"ok": True, "message": "停止しました"})
        else:
            self.send_json({"ok": False,
                            "message": "停止できる調査がありません（完了済みかも）"})

    def api_chat_clear(self, data):
        with APP.chat_lock:
            APP.chat = [m for m in APP.chat
                        if m.get("status") in ("queued", "running")]
            APP._save_chat_locked()
        self.send_json({"ok": True})

    def api_watch(self, data):
        if data.get("action") == "start":
            logs = [str(p).strip() for p in (data.get("logs") or [])
                    if str(p).strip()][:20]
            logs = [p for p in logs if not is_demo_log(p)]
            if logs:  # 候補から選んだ場合は設定にも保存
                APP.config["watch_logs"] = logs
                save_config(APP.config)
            else:
                logs = [p for p in APP.config.get("watch_logs", [])
                        if not is_demo_log(p)]
            # 未設定なら検知しない。デモログへの自動フォールバックはしない
            # （デモは「疑似障害を発生させる」ボタンの明示操作でのみ開始）
            if not logs:
                cands = existing_log_candidates()
                msg = ("監視するログがまだ設定されていません。"
                       "「設定」タブでログファイルのパスを入れてください。")
                if cands:
                    msg += "このサーバーで見つかった候補から始めることもできます。"
                return self.send_json(
                    {"ok": False, "message": msg, "suggestions": cands})
            ok, msg = APP.start_watcher(logs)
            if not ok:
                msg += "「設定」タブでパスを確認してください。"
                return self.send_json(
                    {"ok": False, "message": msg,
                     "suggestions": existing_log_candidates()})
            self.send_json({"ok": True, "message": msg})
        else:
            APP.stop_watcher()
            self.send_json({"ok": True, "message": "監視を停止しました"})

    def api_detection_ignore(self, data):
        signature = str(data.get("signature") or "").strip()
        label = data.get("label")
        trigger = data.get("trigger")
        if not signature and data.get("message_id"):
            for m in APP.chat_view():
                if m.get("id") == data["message_id"]:
                    signature = m.get("detection_signature") or ""
                    label = label or m.get("detection_label")
                    trigger = trigger or m.get("detection_trigger")
                    break
        if not APP.ignore_detection(signature, label, trigger):
            return self.send_json(
                {"ok": False, "message": "無視する検知を特定できませんでした"})
        shown = label or signature.split(":", 1)[-1]
        self.send_json({"ok": True,
                        "message": f"{shown} は今後検知しません（設定タブで解除できます）",
                        "ignored_detections": APP.ignored_detections()})

    def api_detection_unignore(self, data):
        signature = str(data.get("signature") or "").strip()
        if not APP.unignore_detection(signature):
            return self.send_json(
                {"ok": False, "message": "無視リストにありません"})
        self.send_json({"ok": True, "message": "無視を解除しました",
                        "ignored_detections": APP.ignored_detections()})

    def api_settings(self, data):
        cfg = APP.config
        if "watch_logs" in data:
            cfg["watch_logs"] = [str(p).strip() for p in data["watch_logs"]
                                 if str(p).strip()
                                 and not is_demo_log(str(p).strip())][:20]
        if "demo" in data:
            cfg["demo"] = bool(data["demo"])
        if "check_interval_min" in data:
            try:
                interval = int(data["check_interval_min"])
            except (TypeError, ValueError):
                interval = -1
            if interval not in CHECK_INTERVALS:
                return self.send_json(
                    {"error": "チェック間隔は 0/1/5/15/30/60 分から選んでください"}, 400)
            cfg["check_interval_min"] = interval
            APP.next_check_at = None  # 次回チェック時刻を組み直す
        if "report_mode" in data:
            if data["report_mode"] not in ("always", "anomaly"):
                return self.send_json(
                    {"error": "結果の送り方は always か anomaly で指定してください"}, 400)
            cfg["report_mode"] = data["report_mode"]
        if "deep_dive" in data:
            cfg["deep_dive"] = bool(data["deep_dive"])
        if "daemon" in data:
            cfg["daemon"] = bool(data["daemon"])
        if "detection_cooldown_min" in data:
            try:
                cooldown = int(data["detection_cooldown_min"])
            except (TypeError, ValueError):
                cooldown = -1
            if cooldown not in DETECTION_COOLDOWNS_MIN:
                return self.send_json(
                    {"error": "再検知の間隔は 10分/1時間/6時間/24時間 から選んでください"},
                    400)
            cfg["detection_cooldown_min"] = cooldown
        if data.get("new_password"):
            if len(data["new_password"]) < 6:
                return self.send_json({"error": "パスワードは6文字以上"}, 400)
            cfg["password"] = hash_password(data["new_password"])
            APP.sessions.clear()
        save_config(cfg)
        # 設定変更を監視へ即反映する。未設定/デモOFFなのに旧監視が
        # 残って検知し続ける状態を作らない。
        if "watch_logs" in data or "demo" in data:
            if APP.demo:
                # デモは明示ボタンでのみ開始。実ログ監視は止める。
                if APP.watcher_running() and not all(
                        is_demo_log(p) for p in APP.watcher_logs):
                    APP.stop_watcher()
            elif not cfg.get("watch_logs"):
                APP.stop_watcher()
            elif APP.watcher_running():
                APP.start_watcher(cfg["watch_logs"])
        self.send_json({"ok": True,
                        "message": "保存しました（公開範囲の変更は --reset で再セットアップ）"})

    def api_model(self, data):
        kind = data.get("model_kind") or ""
        if kind not in MODELS:
            return self.send_json({"error": "モデルは q4 か q8 を選んでください"}, 400)
        # 切替（DL+再起動）は時間がかかるので裏でやる。進捗は model-status で見る
        def run():
            ok, msg = APP.switch_model(kind)
            APP.model_dl.setdefault(kind, {})["message"] = msg
            APP.model_dl[kind]["ok"] = ok
        if os.path.isfile(os.path.join(MODEL_DIR, MODELS[kind]["file"])):
            ok, msg = APP.switch_model(kind)  # DL済みなら即切替して結果を返す
            return self.send_json({"ok": ok, "message": msg,
                                   "model_kind": APP.config.get("model_kind")})
        threading.Thread(target=run, daemon=True).start()
        self.send_json({"ok": True, "downloading": True,
                        "message": f"{MODELS[kind]['label']} をダウンロードしています"})

    def api_demo_inject(self, data):
        if not APP.demo:
            return self.send_json({"error": "デモモードではありません"}, 400)
        import demo_scenario
        if not APP.watcher_running():
            log_path = demo_scenario.write_demo_log()
            ok, msg = APP.start_watcher([log_path])
            if not ok:
                return self.send_json({"error": msg}, 400)
            time.sleep(1.0)  # tail 開始を待つ
        demo_scenario.append_incident(demo_scenario.DEMO_LOG)
        self.send_json({"ok": True, "message": "疑似障害（502頻発）を注入しました。検知→調査が始まります"})


def rebind_server(host, port):
    """セットアップで選ばれた公開範囲/ポートで待ち受け直す。"""
    time.sleep(0.3)
    old = APP.server
    if old:
        old.shutdown()
        old.server_close()
    new = None
    for _ in range(20):  # 旧ソケット解放待ち
        try:
            new = ThreadingHTTPServer((host, port), Handler)
            break
        except OSError:
            time.sleep(0.25)
    if new is None:
        print(f"再bind失敗 ({host}:{port}) — プロセスを再起動してください", flush=True)
        return
    APP.server = new
    APP.server_thread = threading.Thread(target=new.serve_forever, daemon=True)
    APP.server_thread.start()
    print(f"管理画面: http://{host}:{port}/ で待ち受け中", flush=True)


def main():
    global APP
    ap = argparse.ArgumentParser(description="Asra ログ調査 Web UI")
    ap.add_argument("--demo", action="store_true", help="疑似ホスト+疑似ログで試す")
    ap.add_argument("--reset", action="store_true", help="設定を消して再セットアップ")
    ap.add_argument("--port", type=int, help="セットアップ画面のポート（初回のみ）")
    args = ap.parse_args()

    if args.reset and os.path.exists(CONFIG_PATH):
        os.remove(CONFIG_PATH)
        print("設定を削除しました。セットアップからやり直します。")

    APP = App(demo_override=args.demo, initial_port=args.port or DEFAULT_PORT)
    cfg = APP.config
    if cfg:
        host = "0.0.0.0" if cfg["bind"] == "lan" else "127.0.0.1"
        port = cfg["port"]
        scope = f"LAN公開 http://{lan_ip() or host}:{port}/" if cfg["bind"] == "lan" \
            else f"このデバイス内のみ http://127.0.0.1:{port}/"
        print(f"Asra ログ調査 管理画面: {scope}")
        if cfg.get("watch_logs"):
            ok, msg = APP.start_watcher(cfg["watch_logs"])
            print(msg)
    else:
        # 初回: セットアップ画面は必ずデバイス内のみで出す
        host, port = "127.0.0.1", args.port or DEFAULT_PORT
        print("=" * 60)
        print("  Asra ログ調査システム セットアップ")
        print(f"  ブラウザで開いてください: http://127.0.0.1:{port}/")
        print("  （公開範囲はセットアップ画面で選べます）")
        print("=" * 60)
    APP.server = ThreadingHTTPServer((host, port), Handler)
    APP.server_thread = threading.Thread(target=APP.server.serve_forever, daemon=True)
    APP.server_thread.start()
    try:
        while True:  # セットアップ時の再bindでサーバーが差し替わっても生き続ける
            time.sleep(3600)
    except KeyboardInterrupt:
        print("\n終了します")


PAGE = r"""<!DOCTYPE html>
<html lang="ja"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>ログ調査</title>
<style>
:root{color-scheme:light;--bg:#ffffff;--panel:#f7f7f8;--panel2:#f0f0f1;--line:#e5e5e5;
--text:#0d0d0d;--muted:#6b6b6b;--accent:#0d0d0d;--accent2:#0d0d0d;
--ok:#12805c;--warn:#b54708;--bad:#d92d20;--radius:16px}
*{box-sizing:border-box}
html,body{height:100%}
body{margin:0;background:var(--bg);color:var(--text);font-size:16px;line-height:1.7;
font-family:-apple-system,BlinkMacSystemFont,"Hiragino Sans","Noto Sans JP","Segoe UI",sans-serif;
height:100vh;height:100dvh;overflow:hidden;display:flex;flex-direction:column;-webkit-font-smoothing:antialiased}
code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.86em}
header{position:sticky;top:0;z-index:20;height:52px;padding:0 16px;border-bottom:1px solid var(--line);flex:none;
display:flex;gap:10px;align-items:center;background:rgba(255,255,255,.92);
backdrop-filter:blur(12px);-webkit-backdrop-filter:blur(12px)}
header .title{font-weight:600;font-size:15px;color:var(--text)}
main{flex:1;width:100%;max-width:820px;margin:0 auto;padding:8px 16px 24px;display:flex;flex-direction:column;min-height:0;
overflow-y:auto;-webkit-overflow-scrolling:touch;touch-action:pan-y;overscroll-behavior:contain}
main>*{flex:none}
main>#tabbody{flex:1 1 auto;min-height:0}
.card{background:#fff;box-shadow:0 1px 2px rgba(0,0,0,.04);border:1px solid var(--line);border-radius:var(--radius);
padding:22px;margin-bottom:14px;animation:fade .25s ease both}
h2{font-size:17px;font-weight:600;margin:0 0 14px}
h3{font-size:13px;font-weight:600;color:var(--muted);margin:24px 0 8px}
label{display:block;margin:14px 0 6px;color:var(--muted);font-size:13.5px}
input,textarea,select{width:100%;background:var(--panel);border:1px solid var(--line);color:var(--text);
border-radius:12px;padding:11px 14px;font:inherit;font-size:15px}
input:focus,textarea:focus,select:focus{outline:none;border-color:#bdbdbd;box-shadow:0 0 0 3px #0000000d}
button{background:var(--accent2);color:#fff;border:0;border-radius:999px;padding:9px 18px;
font:inherit;font-size:14.5px;font-weight:600;cursor:pointer;white-space:nowrap;transition:opacity .15s,transform .1s}
button:hover:not(:disabled){opacity:.85}
button:active:not(:disabled){transform:scale(.98)}
button.sub{background:transparent;color:var(--text);border:1px solid var(--line)}
button.sub:hover:not(:disabled){background:var(--panel)}
button:disabled{opacity:.4;cursor:wait}
.radio{display:flex;gap:10px;border:1px solid var(--line);border-radius:14px;padding:15px 17px;
margin:8px 0;cursor:pointer}
.radio:hover{background:#f7f7f8}
.radio.sel{border-color:#0d0d0d;background:#f7f7f8}
.radio b{display:block;font-size:15px}.radio span{color:var(--muted);font-size:13px;line-height:1.55}
.warnbox{border:1px solid rgba(224,168,60,.45);color:#93370d;background:#fffaeb;
border-radius:12px;padding:12px 15px;margin:10px 0;display:none;font-size:14px}
.err{color:var(--bad);margin-top:10px;white-space:pre-wrap;font-size:14px}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
.badge{display:inline-flex;align-items:center;gap:6px;border-radius:999px;
padding:2px 10px;font-size:11.5px;font-weight:500;color:var(--muted)}
.badge::before{content:"";width:6px;height:6px;border-radius:50%;background:currentColor}
.badge.ok{color:var(--ok)}.badge.bad{color:var(--bad)}.badge.warn{color:var(--warn)}
.jbadge{display:inline-flex;align-items:center;gap:6px;border-radius:999px;padding:1px 11px;
font-size:12.5px;font-weight:600;border:1px solid;margin-bottom:10px}
.jbadge::before{content:"";width:7px;height:7px;border-radius:50%;background:currentColor}
.jbadge.j-正常{color:var(--ok);border-color:#a6f4c5;background:#ecfdf3}
.jbadge.j-注意{color:var(--warn);border-color:#fedf89;background:#fffaeb}
.jbadge.j-障害{color:var(--bad);border-color:#fecdca;background:#fef3f2}
.jbadge.j-不明{color:var(--muted);border-color:var(--line)}
table{width:100%;border-collapse:collapse;font-size:14.5px}
td,th{padding:11px 8px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}
td:first-child{color:var(--muted);white-space:nowrap;width:1%;padding-right:20px}
th{color:var(--muted);font-size:12.5px;font-weight:500}
tr.clickable{cursor:pointer}tr.clickable:hover{background:#f7f7f8}
pre{white-space:pre-wrap;word-break:break-word;background:#f7f7f8;border:1px solid var(--line);
border-radius:12px;padding:13px 15px;max-height:480px;overflow:auto;line-height:1.65;font-size:13px}
.tabs{display:flex;gap:2px;margin:0;padding:8px 0;border-bottom:1px solid var(--line);flex:none;overflow-x:auto;scrollbar-width:none;justify-content:center;
-webkit-overflow-scrolling:touch;touch-action:pan-x pan-y}
.tabs::-webkit-scrollbar{display:none}
.tabs button{flex:0 0 auto;background:transparent;color:var(--muted);border:0;padding:7px 14px;
font-size:14px;font-weight:500;border-radius:999px}
.tabs button:hover{color:var(--text);background:#f0f0f1;opacity:1}
.tabs button.sel{background:var(--panel2);color:var(--text)}
#tabbody{animation:fade .25s ease both;display:flex;flex-direction:column;flex:1;min-height:0;overflow:hidden}
#tabbody.scrollable{overflow-y:auto;-webkit-overflow-scrolling:touch;touch-action:pan-y;overscroll-behavior:contain}
#tabbody>*{flex:none}
#tabbody>.chatwrap{flex:1 1 auto;min-height:0}
a{color:#175cd3}
.muted{color:var(--muted);font-size:13px}
.pulse-dot{display:inline-block;width:8px;height:8px;border-radius:50%;background:var(--ok);
margin-right:7px;animation:pulse 2s infinite;vertical-align:1px}
.j-障害{color:var(--bad);font-weight:600}.j-注意{color:var(--warn);font-weight:600}
.j-正常{color:var(--ok);font-weight:600}
/* ---------- チャット（ChatGPT風） ---------- */
.chatwrap{display:flex;flex-direction:column;flex:1;min-height:0}
.chathead{display:flex;align-items:center;justify-content:flex-end;padding:8px 2px;border-bottom:1px solid var(--line);flex:none}
.chathead button{padding:5px 12px;font-size:12.5px;font-weight:500;color:var(--muted)}
button.stop-btn{padding:5px 14px;font-size:13px;font-weight:600;color:var(--text)}
button.ignore-btn{padding:5px 14px;font-size:13px;font-weight:500;color:var(--muted)}
#chatlog{flex:1 1 auto;overflow-y:auto;padding:18px 2px 12px;min-height:0;overscroll-behavior:contain;
-webkit-overflow-scrolling:touch;touch-action:pan-y}
.msg{display:flex;margin:0;padding:20px 2px;border-bottom:1px solid var(--line)}
.msg.user{justify-content:flex-end}
.msg .col{display:flex;flex-direction:column;min-width:0}
.msg.user .col{align-items:flex-end;max-width:78%}
.msg.assistant .col{max-width:100%;width:100%}
.bubble{padding:9px 18px;border-radius:24px;white-space:pre-wrap;word-break:break-word;
background:var(--panel2);font-size:16px;line-height:1.6}
.msg .meta{font-size:11px;color:#9a9a9a;margin-top:5px;padding:0 4px}
.ai-body{font-size:16px;line-height:1.8;word-break:break-word}
.ai-body p{margin:0 0 12px}
.ai-body .lead{font-size:16.5px}
.ai-body h4{font-size:13px;font-weight:600;color:var(--muted);margin:18px 0 6px;letter-spacing:.04em}
.ai-body ul{margin:0 0 12px;padding-left:22px}
.ai-body li{margin:3px 0}
.ai-body li code{background:#f7f7f8;border:1px solid var(--line);border-radius:6px;padding:1px 7px;word-break:break-all}
.steps{margin-top:14px}
.steps summary{color:var(--muted);font-size:12.5px;cursor:pointer;list-style:none;display:inline-flex;gap:6px;align-items:center}
.steps summary::-webkit-details-marker{display:none}
.steps summary:hover{color:var(--text)}
.step{color:var(--muted);font-size:12.5px;padding:2px 0 2px 16px;position:relative;line-height:1.6}
.step::before{content:"·";position:absolute;left:4px}
.typing{display:flex;align-items:center;gap:9px;color:var(--muted);font-size:14.5px;min-height:44px}
.msg.assistant.running .col{min-height:96px}
.typing .dot{width:8px;height:8px;border-radius:50%;background:var(--text);animation:blink 1.2s infinite}
.spinner{width:14px;height:14px;border-radius:50%;border:2px solid var(--line);
border-top-color:var(--muted);animation:spin .8s linear infinite;flex:none;display:inline-block}
.chatbar{flex:none;padding:10px 0 calc(10px + env(safe-area-inset-bottom));
background:var(--bg);border-top:1px solid var(--line)}
.composer{display:flex;align-items:center;gap:8px;background:var(--panel2);
border:1px solid #d9d9d9;border-radius:28px;padding:6px 6px 6px 20px;
box-shadow:0 4px 20px rgba(0,0,0,.08)}
.composer:focus-within{border-color:#bdbdbd}
.composer input{flex:1;background:transparent;border:0;padding:9px 0;font-size:16px;min-width:0}
.composer input:focus{outline:none;border:0}
.composer input::placeholder{color:#8a8a8a}
.composer button{flex:none;width:38px;height:38px;border-radius:50%;padding:0;
display:flex;align-items:center;justify-content:center;font-size:18px;line-height:1}
.empty{color:var(--muted);text-align:center;padding:12vh 16px 24px}
.empty .big{color:var(--text);font-size:26px;font-weight:600;margin-bottom:8px}
.chips{display:flex;gap:8px;flex-wrap:wrap;justify-content:center;margin-top:22px}
.chips button{background:transparent;color:var(--text);border:1px solid var(--line);
border-radius:999px;padding:9px 16px;font-size:13.5px;font-weight:500}
.chips button:hover{background:var(--panel)}
@keyframes fade{from{opacity:0;transform:translateY(4px)}to{opacity:1;transform:none}}
@keyframes spin{to{transform:rotate(360deg)}}
@keyframes blink{0%,100%{opacity:.25}50%{opacity:1}}
@keyframes pulse{70%{box-shadow:0 0 0 7px rgba(76,175,125,0)}100%{box-shadow:0 0 0 0 rgba(76,175,125,0)}}
@media(max-width:640px){main{padding:4px 12px 10px}.card{padding:18px 16px}
.msg.user .col{max-width:88%}#chatlog{padding:10px 0 8px}
.empty{padding-top:9vh}.empty .big{font-size:22px}
table{display:block;overflow-x:auto}td:first-child{white-space:normal}}
@media(prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}
</style></head><body>
<header><span class="title">ログ調査</span>
<span id="hdr-badges" class="row" style="margin-left:auto"></span></header>
<main id="app">読み込み中…</main>
<script>
let S=null, csrf=null, tab="chat", chatPoll=null, statusPoll=null;
const $=s=>document.querySelector(s);
const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
async function api(path,opt={}){
  opt.headers={"Content-Type":"application/json","X-Asra-UI":"1",...(csrf?{"X-CSRF-Token":csrf}:{})};
  const timeout=opt.timeout||10000; delete opt.timeout;
  const ctl=new AbortController(); opt.signal=ctl.signal;
  const timer=setTimeout(()=>ctl.abort(),timeout);
  let r;
  try{ r=await fetch(path,opt); }
  catch(e){
    throw new Error(e&&e.name==="AbortError"
      ?"サーバーからの応答がありません（タイムアウト）。接続を確認して再試行してください"
      :"サーバーに接続できません。Wi-Fiやサーバーの起動状態を確認してください");
  }finally{ clearTimeout(timer); }
  const d=await r.json().catch(()=>({}));
  if(!r.ok) throw new Error(d.error||("HTTP "+r.status));
  return d;
}
const post=(p,b,timeout)=>api(p,{method:"POST",body:JSON.stringify(b||{}),timeout});
const jbadge=j=>j?`<span class="jbadge j-${esc(j)}">${esc(j)}</span>`:"";
function bindIgnoreButtons(root,after){
  (root||document).querySelectorAll("[data-ignore]").forEach(b=>{
    if(b._boundIgnore) return; b._boundIgnore=true;
    b.onclick=async()=>{
      b.disabled=true; b.textContent="無視中…";
      try{
        const r=await post("/api/detection/ignore",
          {signature:b.dataset.ignore,label:b.dataset.label,trigger:b.dataset.trigger});
        if(S) S.ignored_detections=r.ignored_detections||S.ignored_detections;
      }catch(e){ b.disabled=false; b.textContent="無視する"; alert(e.message); return; }
      if(after) await after();
    };
  });
}

async function boot(){
  S=await api("/api/state"); csrf=S.csrf;
  const active=(S.active_jobs||[]).length;
  $("#hdr-badges").innerHTML =
    (S.demo?'<span class="badge warn">デモモード</span>':"")+
    (active?`<span class="badge warn">調査中 ${active}件</span>`:"")+
    (S.setup_done?(S.bind==="lan"?'<span class="badge warn">LAN</span>':'<span class="badge ok">デバイス内</span>'):"")+
    (S.setup_done&&S.authed?(S.model_ok?'<span class="badge ok">接続OK</span>':'<span class="badge bad">未接続</span>'):"")+
    (S.resources&&S.resources.llama_restart&&S.resources.llama_restart.breaker_open?'<span class="badge bad">モデル停止中</span>':"");
  if(!S.setup_done) return viewSetup();
  if(!S.authed) return viewLogin();
  viewDashboard();
}

/* ---------- セットアップ ---------- */
function viewSetup(){
  $("#app").innerHTML=`
  <div class="card"><h2>セットアップ</h2>
  <p class="muted">サーバーのログを常駐監視し、異常を検知したら読み取り専用ツールで
  自分で調べて、正常／注意／障害の判定と原因を報告します。修正は提案のみで、実行はしません。</p>
  <h3>1. 管理画面をどこから開けるようにしますか？</h3>
  <div class="radio sel" id="r-local"><div><b>このデバイス内のみ（おすすめ）</b>
    <span>127.0.0.1 だけ。このサーバー上でブラウザを開いたときだけ使えます。外からは一切見えません。</span></div></div>
  <div class="radio" id="r-lan"><div><b>ローカルネットワーク（LAN）</b>
    <span>同じネットワークのスマホやPCから http://${esc(S.lan_ip||"このサーバーのIP")}:ポート/ で開けます。</span></div></div>
  <div class="warnbox" id="lan-warn">⚠ LAN公開にすると、同じネットワークにいる人は誰でも
  この管理画面にアクセスを試みられます。管理パスワードが必須になります。
  インターネットに直接公開はしないでください（ルーターのポート開放はしない）。</div>
  <h3>2. 使うモデル</h3>
  <div class="radio sel" id="m-q4"><div><b>Q4_K_M（推奨）</b>
    <span>2.32 GiB。軽くて速い。まずはこちら。</span></div></div>
  <div class="radio" id="m-q8"><div><b>Q8_0（品質重視）</b>
    <span>3.98 GiB。重い分、量子化の劣化が小さい。</span></div></div>
  <div id="dl-wrap" style="margin:10px 0">
    <div class="muted" id="dl-label">モデルダウンロード状況を確認中…</div>
    <div style="height:10px;background:#ececec;border-radius:5px;overflow:hidden;margin-top:6px">
      <div id="dl-bar" style="height:100%;width:0%;background:var(--accent);transition:width .5s"></div>
    </div>
  </div>
  <h3>3. 管理パスワード</h3>
  <label id="pw-label">パスワード（デバイス内のみの場合は省略可）</label>
  <input type="password" id="pw" autocomplete="new-password" placeholder="6文字以上">
  <h3>4. 監視するログファイル（1行に1つ、後から変更可）</h3>
  <textarea id="logs" rows="3" placeholder="/var/log/nginx/access.log&#10;/var/log/app.log"></textarea>
  <label><input type="checkbox" id="demo" style="width:auto" ${S.demo?"checked":""}>
  デモモード（疑似ログ・疑似ホストで試す。実コマンドは実行しません）</label>
  <label>ポート</label><input id="port" type="number" value="${S.port}">
  <div class="row" style="margin-top:16px"><button id="go">セットアップ完了 → 管理画面へ</button></div>
  <div class="err" id="err"></div></div>`;
  let bind="local", model_kind="q4";
  const pickModel=k=>{model_kind=k;$("#m-q4").classList.toggle("sel",k==="q4");
    $("#m-q8").classList.toggle("sel",k==="q8");pollDl();};
  $("#m-q4").onclick=()=>pickModel("q4"); $("#m-q8").onclick=()=>pickModel("q8");
  const pollDl=async()=>{try{const d=await api("/api/model-status");const m=d.models[model_kind];
    $("#dl-bar").style.width=m.percent+"%";
    $("#dl-label").textContent=m.ready?`${m.label} ダウンロード完了（${m.percent}%）`
      :m.downloading?`${m.label} ダウンロード中… ${m.percent}%（${(m.bytes_got/1073741824).toFixed(2)} / ${(m.bytes_total/1073741824).toFixed(2)} GiB）`
      :`${m.label} は未ダウンロード（install.sh --model ${model_kind} で取得）`;
  }catch(e){}};
  pollDl(); const dlTimer=setInterval(()=>{if(!document.body.contains($("#dl-bar"))){clearInterval(dlTimer);return;}pollDl();},2000);
  const pick=b=>{bind=b;$("#r-local").classList.toggle("sel",b==="local");
    $("#r-lan").classList.toggle("sel",b==="lan");
    $("#lan-warn").style.display=b==="lan"?"block":"none";
    $("#pw-label").textContent=b==="lan"?"パスワード（LAN公開では必須・6文字以上）":"パスワード（デバイス内のみの場合は省略可）";};
  $("#r-local").onclick=()=>pick("local"); $("#r-lan").onclick=()=>pick("lan");
  $("#go").onclick=async()=>{
    $("#go").disabled=true; $("#err").textContent="";
    try{
      const d=await post("/api/setup",{bind,model_kind,password:$("#pw").value,
        port:+$("#port").value,demo:$("#demo").checked,
        watch_logs:$("#logs").value.split("\n").map(s=>s.trim()).filter(Boolean)});
      $("#app").innerHTML=`<div class="card"><h2>セットアップ完了</h2>
        <p>管理画面はこちらです:</p><p><a href="${esc(d.url)}">${esc(d.url)}</a></p>
        <p class="muted">数秒後に自動で移動します…</p></div>`;
      setTimeout(()=>location.href=d.url,2500);
    }catch(e){$("#err").textContent=e.message;$("#go").disabled=false;}
  };
}

/* ---------- ログイン ---------- */
function viewLogin(){
  $("#app").innerHTML=`<div class="card" style="max-width:420px;margin:40px auto;width:100%">
  <h2>ログイン</h2><label>管理パスワード</label>
  <input type="password" id="pw" autocomplete="current-password">
  <div class="row" style="margin-top:14px"><button id="go">ログイン</button></div>
  <div class="err" id="err"></div></div>`;
  const go=async()=>{try{await post("/api/login",{password:$("#pw").value});boot();}
    catch(e){$("#err").textContent=e.message;}};
  $("#go").onclick=go; $("#pw").onkeydown=e=>{if(e.key==="Enter")go();};
}

/* ---------- 管理画面 ---------- */
function viewDashboard(){
  if(chatPoll){clearInterval(chatPoll);chatPoll=null;}
  if(statusPoll){clearInterval(statusPoll);statusPoll=null;}
  $("#app").innerHTML=`
  <div class="tabs">
    <button data-t="chat">チャット</button><button data-t="status">監視</button>
    <button data-t="reports">履歴・報告</button><button data-t="settings">設定</button>
    ${S.has_password?'<button id="logout">ログアウト</button>':""}
  </div><div id="tabbody"></div>`;
  document.querySelectorAll(".tabs button[data-t]").forEach(b=>{
    b.classList.toggle("sel",b.dataset.t===tab);
    b.onclick=()=>{tab=b.dataset.t;viewDashboard();};});
  const lo=$("#logout"); if(lo) lo.onclick=async()=>{await post("/api/logout");boot();};
  // チャットは #chatlog 自体がスクロール（入力欄固定）、他タブは #tabbody がスクロール
  $("#tabbody").classList.toggle("scrollable",tab!=="chat");
  ({status:tabStatus,chat:tabChat,reports:tabReports,settings:tabSettings})[tab]();
}

function fmtMb(v){return v==null?"不明":(v>=1024?(v/1024).toFixed(1)+"GB":v+"MB");}
function fmtCpu(v){return v==null?"計測中…":v+"%";}
function resourcesHtml(r){
  if(!r) return '<p class="muted">リソース情報を取得できません</p>';
  const lr=r.llama_restart||{};
  const restart=lr.breaker_open
    ?`<span class="j-障害">自動再起動を停止中</span>（連続${lr.failures}回失敗、あと約${Math.ceil((lr.breaker_until_in_sec||0)/60)}分。設定タブのモデル切替で手動再試行できます）`
    :lr.restarting?'<span class="j-注意">再起動中</span>'
    :lr.next_retry_in_sec!=null?`<span class="j-注意">再試行待ち</span>（あと約${lr.next_retry_in_sec}秒、連続失敗${lr.failures}回）`
    :'<span class="j-正常">通常</span>';
  return `<table>
   <tr><td>CPU（ホスト）</td><td>${fmtCpu(r.host_cpu_percent)}${r.cpu_count?` / ${r.cpu_count}コア`:""}</td></tr>
   <tr><td>メモリ（ホスト）</td><td>使用 ${r.mem_used_percent==null?"不明":r.mem_used_percent+"%"}（空き ${fmtMb(r.mem_available_mb)} / 全体 ${fmtMb(r.mem_total_mb)}）</td></tr>
   <tr><td>swap</td><td>${fmtMb(r.swap_used_mb)} / ${fmtMb(r.swap_total_mb)}</td></tr>
   <tr><td>llama-server</td><td>${r.llama.pids.length?`CPU ${fmtCpu(r.llama.cpu_percent)} / RSS ${fmtMb(r.llama.rss_mb)}`:'<span class="j-障害">動いていません</span>'}</td></tr>
   <tr><td>管理画面</td><td>CPU ${fmtCpu(r.webui.cpu_percent)} / RSS ${fmtMb(r.webui.rss_mb)}</td></tr>
   <tr><td>調査キュー</td><td>実行中 ${r.jobs.running}/${r.jobs.running_max}件、待ち ${r.jobs.queued}/${r.jobs.queue_max}件（うち自動調査 ${r.jobs.auto}/${r.jobs.auto_max}件）</td></tr>
   <tr><td>間引いた検知</td><td>累計 ${r.suppressed_total}件${r.suppressed_pending?`（未通知 ${r.suppressed_pending}件）`:""}</td></tr>
   <tr><td>モデル再起動</td><td>${restart}${lr.last_error?` <span class="muted">${esc(lr.last_error)}</span>`:""}</td></tr>
   <tr><td>稼働時間</td><td>${Math.floor(r.uptime_sec/3600)}時間${Math.floor(r.uptime_sec%3600/60)}分</td></tr>
  </table><p class="muted">5秒ごとに更新。CPU%は前回計測との差分（プロセス分はマルチスレッドで100%を超えることがあります）。</p>`;
}
async function tabStatus(){
  const d=await api("/api/reports").catch(()=>({reports:[],events:[]}));
  const st=await api("/api/state").catch(()=>S); S=st;
  const last=d.reports[0], active=st.active_jobs||[];
  $("#tabbody").innerHTML=`
  ${active.length?`<div class="card"><h2>調査中</h2>
    ${active.map(j=>`<p><span class="spinner" style="display:inline-block;vertical-align:-2px"></span>
      ${esc(j.question)} <span class="muted">（${esc(j.created)} 開始・${j.steps.length}ステップ）</span>
      <button class="sub stop-btn" data-cancel="${esc(j.id)}">■ 停止</button></p>
      ${(j.steps||[]).slice(-3).map(s=>`<div class="step">${esc(s)}</div>`).join("")}`).join("")}
    <div class="row" style="margin-top:10px"><button id="go-chat">チャットで見る</button></div></div>`:""}
  <div class="card"><h2>監視状態</h2>
  <table>
   <tr><td>公開範囲</td><td>${S.bind==="lan"?`LAN公開（http://${esc(S.lan_ip||"")}:${S.port}/）`:"このデバイス内のみ（127.0.0.1）"}</td></tr>
   <tr><td>モデル</td><td>${S.model_ok?'<span class="j-正常">接続OK</span>':'<span class="j-障害">未接続</span> <span class="muted">./serve.sh で llama-server を起動してください</span>'}</td></tr>
   <tr><td>ログ監視</td><td>${S.watcher_running?'<span class="pulse-dot"></span><span class="j-正常">監視中</span> '+esc(S.watcher_logs.join(", ")):'停止中'}</td></tr>
   <tr><td>モード</td><td>${S.demo?"デモ（疑似ホスト）":"実ホスト"}</td></tr>
   <tr><td>定期チェック</td><td>${S.check_interval_min?`${S.check_interval_min}分に1回（${S.report_mode==="always"?"毎回結果を送る":"異常時だけ送る"}）${S.next_check_in_sec!=null?` / 次回まで約${Math.ceil(S.next_check_in_sec/60)}分`:""}`:"しない"}</td></tr>
   <tr><td>原因調査</td><td>${S.deep_dive?"異常時に原因まで調べる":"検知だけ知らせる"}</td></tr>
   <tr><td>再検知の間隔</td><td>同じサービスは${(S.detection_cooldown_min??360)>=60?((S.detection_cooldown_min??360)/60+"時間"):(S.detection_cooldown_min+"分")}あける${(S.ignored_detections||[]).length?` / 無視中: ${S.ignored_detections.map(i=>esc(i.label)).join(", ")}`:""}</td></tr>
   <tr><td>直近の判定</td><td>${last?`${jbadge(last.judgement)} ${esc(last.question)}`:"まだ報告はありません"}</td></tr>
  </table>
  <div class="row" style="margin-top:14px">
    <button id="w-start">監視を開始</button>
    <button id="w-stop" class="sub">監視を停止</button>
    ${S.demo?'<button id="inject" class="sub">疑似障害を発生させる（502頻発）</button>':""}
  </div><div class="err" id="err"></div><p class="muted" id="msg"></p></div>
  <div class="card"><h2>リソース（安定性確認）</h2><div id="resources">${resourcesHtml(st.resources)}</div></div>
  <div class="card"><h2>最近の検知</h2>${eventsHtml(d.events)}</div>`;
  // リソースだけ5秒ごとに差し替える（全体再描画でスクロール/操作を邪魔しない）
  if(statusPoll) clearInterval(statusPoll);
  statusPoll=setInterval(async()=>{
    const el=$("#resources");
    if(tab!=="status"||!el){clearInterval(statusPoll);statusPoll=null;return;}
    try{const s2=await api("/api/state");S=s2;el.innerHTML=resourcesHtml(s2.resources);}
    catch(e){/* 次回に再試行 */}
  },5000);
  const gc=$("#go-chat"); if(gc) gc.onclick=()=>{tab="chat";viewDashboard();};
  bindIgnoreButtons($("#tabbody"),tabStatus);
  document.querySelectorAll("[data-cancel]").forEach(b=>b.onclick=async()=>{
    b.disabled=true; b.textContent="停止中…";
    try{await post("/api/job/cancel",{job_id:b.dataset.cancel});}catch(e){}
    tabStatus();
  });
  const act=async(fn)=>{try{const r=await fn();$("#msg").textContent=r.message||"";
    if(r.suggestions&&r.suggestions.length){
      $("#msg").innerHTML=esc(r.message||"")+"<br>候補: "+r.suggestions.map(esc).join(", ")+
       '<br><button id="w-suggest" style="margin-top:8px">候補ログで監視を開始</button>';
      $("#w-suggest").onclick=()=>act(()=>post("/api/watch",{action:"start",logs:r.suggestions}));
      return;
    }
    if(r.ok) setTimeout(boot,800);}catch(e){$("#err").textContent=e.message;}};
  $("#w-start").onclick=()=>act(()=>post("/api/watch",{action:"start"}));
  $("#w-stop").onclick=()=>act(()=>post("/api/watch",{action:"stop"}));
  const inj=$("#inject"); if(inj) inj.onclick=()=>act(()=>post("/api/demo/inject"));
}
function eventsHtml(events){
  if(!events||!events.length) return '<p class="muted">検知はまだありません</p>';
  return "<table><tr><th>時刻</th><th>検知</th><th>内容</th><th></th></tr>"+
    events.map(e=>`<tr><td>${esc(e.time)}</td><td>${esc(e.trigger)}</td><td>${esc(e.question)}</td>
      <td>${e.signature?(e.ignored?'<span class="muted">無視中</span>'
        :`<button class="sub ignore-btn" data-ignore="${esc(e.signature)}"
           data-label="${esc(e.label||e.signature)}" data-trigger="${esc(e.trigger)}">無視する</button>`):""}</td></tr>`).join("")+"</table>";
}

/* ---------- チャット ---------- */
function reportHtml(report){
  // 【判定】【結論】【根拠】【提案（要承認）】【不明点】形式を読みやすく整形
  const sec={}; let cur=null;
  for(const line of String(report).split("\n")){
    const m=line.match(/^【(判定|結論|根拠|提案(?:（要承認）)?|不明点)】\s*(.*)$/);
    if(m){cur=m[1].startsWith("提案")?"提案":m[1];sec[cur]=m[2]?[m[2]]:[];}
    else if(cur) sec[cur].push(line);
    else (sec._pre=sec._pre||[]).push(line);
  }
  if(!sec["結論"]&&!sec["根拠"]){ // 形式外は段落表示
    return `<div class="ai-body">${String(report).split(/\n{2,}/).map(p=>`<p>${esc(p.trim())}</p>`).join("")}</div>`;
  }
  let h='<div class="ai-body">';
  if(sec._pre&&sec._pre.join("").trim()) h+=`<p>${esc(sec._pre.join("\n").trim())}</p>`;
  if(sec["結論"]) h+=`<p class="lead">${esc(sec["結論"].join("\n").trim())}</p>`;
  if(sec["根拠"]&&sec["根拠"].join("").trim()){
    const items=sec["根拠"].map(l=>l.trim()).filter(Boolean)
      .map(l=>l.replace(/^[-・]\s*/,"").replace(/^`(.*)`$/,"$1"));
    h+=`<h4>根拠</h4><ul>${items.map(i=>`<li><code>${esc(i)}</code></li>`).join("")}</ul>`;
  }
  if(sec["提案"]&&sec["提案"].join("").trim())
    h+=`<h4>提案（要承認）</h4><p>${esc(sec["提案"].join("\n").trim())}</p>`;
  if(sec["不明点"]&&sec["不明点"].join("").trim()&&sec["不明点"].join("").trim()!=="なし")
    h+=`<h4>不明点</h4><p>${esc(sec["不明点"].join("\n").trim())}</p>`;
  return h+"</div>";
}
function msgHtml(m){
  if(m.role==="user")
    return `<div class="msg user" data-mid="${esc(m.id||"")}"><div class="col"><div class="bubble">${esc(m.text)}</div>
      <div class="meta">${esc(m.time||"")}</div></div></div>`;
  const running=m.status==="queued"||m.status==="running";
  const steps=(m.steps||[]);
  let body="";
  if(m.judgement) body+=jbadge(m.judgement);
  if(m.text) body+=`<div class="ai-body"><p>${esc(m.text)}</p></div>`;
  if(m.report) body+=reportHtml(m.report);
  if(running){
    const last=steps[steps.length-1];
    body+=`<div class="typing"><span class="dot"></span>${m.status==="queued"?"順番待ち…":"調査中…"}${last?`<span style="font-size:12.5px">${esc(last)}</span>`:""}
      ${m.job_id?`<button class="sub stop-btn" data-cancel="${esc(m.job_id)}" title="調査を止める">■ 停止</button>`:""}</div>`;
  }else if(steps.length){
    body+=`<details class="steps"><summary>調査ステップ ${steps.length}件</summary>
     ${steps.map(s=>`<div class="step">${esc(s)}</div>`).join("")}</details>`;
  }
  if(m.detection_signature){
    const label=m.detection_label||m.detection_signature;
    body+=m.detection_ignored
      ?`<p class="muted" style="margin-top:10px">無視中: ${esc(label)}（今後検知しません。設定タブで解除できます）</p>`
      :`<div class="row" style="margin-top:10px">
         <button class="sub ignore-btn" data-ignore="${esc(m.detection_signature)}"
           data-label="${esc(label)}" data-trigger="${esc(m.detection_trigger||"")}">無視する</button>
         <span class="muted">押すと ${esc(label)} は今後検知しません</span></div>`;
  }
  return `<div class="msg assistant${running?" running":""}" data-mid="${esc(m.id||"")}"><div class="col">${body}
    <div class="meta">${esc(m.time||"")}</div></div></div>`;
}
async function tabChat(){
  $("#tabbody").innerHTML=`<div class="chatwrap">
    <div class="chathead"><button id="clear" class="sub">履歴を消す</button></div>
    <div id="chatlog"><div class="empty">読み込み中…</div></div>
    <div class="err" id="err"></div>
    <div class="chatbar"><div class="composer">
      <input id="q" placeholder="メッセージを入力" autocomplete="off">
      <button id="ask" title="送信" aria-label="送信">↑</button></div></div></div>`;
  const log=$("#chatlog");
  const scrollBottom=()=>{log.scrollTop=log.scrollHeight;};
  let first=true;
  const render=async()=>{
    if(!document.body.contains(log)) return false;
    const d=await api("/api/chat");
    const prevTop=log.scrollTop, prevH=log.scrollHeight;
    const nearBottom=prevH-prevTop-log.clientHeight<120;
    if(!d.messages.length){
      const errEmpty=log.querySelector("[data-load-error]");
      if(errEmpty) errEmpty.remove();
      if(!log.querySelector(".empty")){
        log.innerHTML=`<div class="empty"><div class="big">何を調べますか？</div>
       サーバーのことで気になることを聞いてください。読み取り専用で調べて報告します。
       <div class="chips">
         <button data-q="ディスク容量は大丈夫？">ディスク容量は大丈夫？</button>
         <button data-q="SSH攻撃されてない？">SSH攻撃されてない？</button>
         <button data-q="エラーが出てないか確認して">エラーが出てないか確認して</button>
       </div></div>`;
        log.querySelectorAll("[data-q]").forEach(b=>b.onclick=()=>{$("#q").value=b.dataset.q;ask();});
      }
    }else{
      const empty=log.querySelector(".empty"); if(empty) empty.remove();
      const seen=new Set();
      d.messages.forEach((m,i)=>{
        const html=msgHtml(m), key=m.id||("i"+i); seen.add(key);
        let el=log.querySelector(`[data-mid="${CSS.escape(key)}"]`);
        if(!el){
          const t=document.createElement("template"); t.innerHTML=html.trim();
          el=t.content.firstElementChild; el.dataset.mid=key; el._html=html;
          log.appendChild(el);
        }else if(el._html!==html){
          const t=document.createElement("template"); t.innerHTML=html.trim();
          const ne=t.content.firstElementChild; ne.dataset.mid=key; ne._html=html;
          // 開いている調査ステップは開いたままにする
          const wasOpen=el.querySelector("details.steps")?.open;
          if(wasOpen){const nd=ne.querySelector("details.steps"); if(nd) nd.open=true;}
          el.replaceWith(ne); el=ne;
        }
        // 順序がずれていたら並べ直す（通常は起きない）
        if(log.children[i]!==el) log.insertBefore(el,log.children[i]||null);
      });
      [...log.children].forEach(el=>{if(!seen.has(el.dataset.mid)) el.remove();});
      log.querySelectorAll("[data-cancel]").forEach(b=>{
        if(b._bound) return; b._bound=true;
        b.onclick=async()=>{
          b.disabled=true; b.textContent="停止中…";
          try{await post("/api/job/cancel",{job_id:b.dataset.cancel});}
          catch(e){$("#err").textContent=e.message;}
          await render().catch(()=>{});
        };
      });
      bindIgnoreButtons(log,()=>render().catch(()=>{}));
    }
    // スクロール位置を維持。最下部付近にいた時だけ追従する
    if(first) scrollBottom();
    else if(nearBottom) scrollBottom();
    else log.scrollTop=prevTop;
    first=false;
    const errEl=$("#err"); if(errEl&&errEl.textContent.startsWith("更新できません")) errEl.textContent="";
    return d.messages.some(m=>m.status==="queued"||m.status==="running");
  };
  const ask=async()=>{
    const q=$("#q").value.trim(); if(!q) return;
    $("#q").value=""; $("#err").textContent="";
    try{await post("/api/ask",{question:q});}
    catch(e){$("#err").textContent=e.message;}
    first=true; await render().catch(()=>{});
    startPoll();
  };
  let pollFails=0;
  const startPoll=()=>{
    if(chatPoll) return;
    chatPoll=setInterval(async()=>{
      if(tab!=="chat"||!document.body.contains(log)){clearInterval(chatPoll);chatPoll=null;return;}
      try{
        const running=await render();
        pollFails=0; $("#err").textContent="";
        if(!running){clearInterval(chatPoll);chatPoll=null;}
      }catch(e){
        pollFails++;
        // 失敗しても止めない。読み込み中表示は消して、状態を見せる
        const empty=log.querySelector(".empty");
        if(empty&&empty.textContent.includes("読み込み中")) empty.remove();
        $("#err").textContent="更新できません: "+e.message+"（自動で再試行中 "+pollFails+"回目）";
      }
    },2000);
  };
  $("#ask").onclick=ask;
  $("#q").onkeydown=e=>{if(e.key==="Enter"&&!e.isComposing)ask();};
  $("#clear").onclick=async()=>{await post("/api/chat/clear");first=true;render();};
  try{const running=await render(); if(running) startPoll();}
  catch(e){
    // 読み込み中を残さず、エラーと再試行ボタンに置き換える。
    // あわせてポーリングで自動再試行し、復旧したら通常表示に戻る
    log.innerHTML=`<div class="empty" data-load-error="1"><div class="big">読み込めませんでした</div>
      ${esc(e.message)}<br>自動で再試行します。
      <div class="chips"><button id="chat-retry">今すぐ再試行</button></div></div>`;
    const rb=$("#chat-retry");
    if(rb) rb.onclick=async()=>{
      try{const running=await render(); $("#err").textContent="";
        if(running) startPoll();}
      catch(e2){$("#err").textContent=e2.message;}
    };
    startPoll();
  }
  const q=$("#q"); if(q&&innerWidth>640) q.focus();
}

/* ---------- 報告 ---------- */
async function tabReports(){
  let d;
  try{ d=await api("/api/reports"); }
  catch(e){
    $("#tabbody").innerHTML=`<div class="card"><h2>読み込めませんでした</h2>
      <p class="err">${esc(e.message)}</p>
      <div class="row"><button id="rep-retry">再試行</button></div></div>`;
    const b=$("#rep-retry"); if(b) b.onclick=tabReports;
    return;
  }
  $("#tabbody").innerHTML=`<div class="card"><h2>検知履歴</h2>${eventsHtml(d.events)}</div>
  <div class="card"><h2>調査報告</h2>
  ${d.reports.length?`<table><tr><th>時刻</th><th>判定</th><th>トリガー</th><th>質問</th></tr>
   ${d.reports.map(r=>`<tr class="clickable" data-f="${esc(r.file)}"><td>${esc(r.time)}</td>
   <td>${jbadge(r.judgement)}</td>
   <td>${esc(r.trigger)}</td><td>${esc(r.question)}</td></tr>`).join("")}</table>`
   :'<p class="muted">報告はまだありません</p>'}
  <div id="report"></div></div>`;
  bindIgnoreButtons($("#tabbody"),tabReports);
  document.querySelectorAll("tr.clickable").forEach(tr=>tr.onclick=async()=>{
    const r=await api("/api/report?name="+encodeURIComponent(tr.dataset.f));
    $("#report").innerHTML=`<h3>${esc(r.time)} / ${esc(r.trigger)}</h3>
      <p class="muted">質問: ${esc(r.question)}</p>${reportHtml(r.report)}
      <h3>使ったツール</h3><pre>${esc((r.tool_calls||[]).map(c=>c.name+" "+JSON.stringify(c.arguments)).join("\n")||"なし")}</pre>`;
    $("#report").scrollIntoView({behavior:"smooth"});
  });
}

/* ---------- 設定 ---------- */
function tabSettings(){
  const iv=S.check_interval_min??15;
  $("#tabbody").innerHTML=`<div class="card"><h2>設定</h2>
  <h3>定期チェック</h3>
  <label>何分に1回チェックするか</label>
  <select id="interval">
    ${[0,1,5,15,30,60].map(v=>`<option value="${v}" ${v===iv?"selected":""}>${v===0?"チェックしない":v+"分に1回"}</option>`).join("")}
  </select>
  <p class="muted">${S.last_check_at?`前回チェック: ${esc(S.last_check_at)}`:"まだ定期チェックは実行されていません"}${S.next_check_in_sec!=null?` / 次回まで約${Math.ceil(S.next_check_in_sec/60)}分`:""}</p>
  <label>結果の送り方</label>
  <select id="report-mode">
    <option value="anomaly" ${S.report_mode!=="always"?"selected":""}>異常があった時だけ送る</option>
    <option value="always" ${S.report_mode==="always"?"selected":""}>毎回結果を送る</option>
  </select>
  <label><input type="checkbox" id="deep" style="width:auto" ${S.deep_dive?"checked":""}>
  異常があったら原因まで探しに行く（OFFだと検知だけ知らせます）</label>
  <label><input type="checkbox" id="daemon" style="width:auto" ${S.daemon?"checked":""}>
  ターミナルを閉じても常駐する（次回起動時から。start.sh がこの設定を見ます）</label>

  <h3>検知の間隔と無視リスト</h3>
  <label>同じサービスを再び検知するまでの間隔</label>
  <select id="cooldown">
    ${[[10,"10分"],[60,"1時間"],[360,"6時間（おすすめ）"],[1440,"24時間"]]
      .map(([v,t])=>`<option value="${v}" ${v===(S.detection_cooldown_min??360)?"selected":""}>${t}</option>`).join("")}
  </select>
  <p class="muted">既知の壊れたサービスが再起動を繰り返しても、この間隔の間は再検知しません。
  完全に止めたいものは検知メッセージの「無視する」を押してください。</p>
  <label>無視中の検知（今後検知しないもの）</label>
  <div id="ignored-box">
  ${(S.ignored_detections||[]).length
    ? S.ignored_detections.map(i=>`<div class="row" style="justify-content:space-between;border-bottom:1px solid var(--line);padding:8px 0">
        <span>${esc(i.label)} <span class="muted">${esc(i.trigger)}${i.created?" / "+esc(i.created)+" から":""}</span></span>
        <button class="sub" data-unignore="${esc(i.signature)}">解除する</button></div>`).join("")
    : '<p class="muted">ありません</p>'}
  </div>

  <h3>モデル</h3>
  <div id="model-box"><p class="muted">確認中…</p></div>

  <h3>監視</h3>
  <label>監視するログファイル（1行に1つ）</label>
  <textarea id="logs" rows="4">${esc((S.watch_logs||[]).join("\n"))}</textarea>
  <label><input type="checkbox" id="demo" style="width:auto" ${S.demo?"checked":""}>
  デモモード（疑似ホスト。実コマンドは実行しません）</label>
  <label>管理パスワード変更（空欄なら変更なし）</label>
  <input type="password" id="newpw" autocomplete="new-password" placeholder="6文字以上">
  <div class="row" style="margin-top:14px"><button id="save">保存</button></div>
  <p class="muted" id="msg"></p><div class="err" id="err"></div>
  <h3>公開範囲の変更</h3>
  <p class="muted">現在: ${S.bind==="lan"?"LAN公開":"このデバイス内のみ"}。
  変更するにはサーバー側で <code>python3 webui.py --reset</code> を実行して再セットアップしてください
  （公開範囲を画面から勝手に広げられないようにするためです）。</p></div>`;
  let modelTimer=null;
  const renderModels=async()=>{
    const box=$("#model-box"); if(!box){if(modelTimer)clearInterval(modelTimer);return;}
    try{
      const d=await api("/api/model-status");
      box.innerHTML=Object.entries(d.models).map(([kind,m])=>`
        <div class="radio ${kind===d.current?"sel":""}" data-model="${kind}">
          <div style="flex:1"><b>${esc(m.label)}${kind===d.current?"（使用中）":""}</b>
          <span>${m.ready?"ダウンロード済み":m.downloading?`ダウンロード中… ${m.percent}%`:"未ダウンロード（切り替えると取得します）"}${m.dl_error?" / エラー: "+esc(m.dl_error):""}</span>
          ${m.downloading?`<div style="height:8px;background:#ececec;border-radius:4px;overflow:hidden;margin-top:6px"><div style="height:100%;width:${m.percent}%;background:var(--accent);transition:width .5s"></div></div>`:""}
          </div>
          ${kind===d.current?"":`<button data-switch="${kind}" ${m.downloading?"disabled":""}>${m.ready?"切り替える":"取得して切り替える"}</button>`}
        </div>`).join("");
      box.querySelectorAll("[data-switch]").forEach(b=>b.onclick=async(ev)=>{
        ev.stopPropagation(); b.disabled=true; b.textContent="切り替え中…";
        try{const r=await post("/api/model",{model_kind:b.dataset.switch},120000);
          $("#msg").textContent=r.message||""; renderModels();
        }catch(e){$("#err").textContent=e.message; renderModels();}
      });
      const busy=Object.values(d.models).some(m=>m.downloading);
      if(busy&&!modelTimer) modelTimer=setInterval(renderModels,2000);
      if(!busy&&modelTimer){clearInterval(modelTimer);modelTimer=null;}
    }catch(e){box.innerHTML='<p class="err">'+esc(e.message)+"</p>";}
  };
  renderModels();
  document.querySelectorAll("[data-unignore]").forEach(b=>b.onclick=async()=>{
    b.disabled=true; b.textContent="解除中…";
    try{
      const r=await post("/api/detection/unignore",{signature:b.dataset.unignore});
      S.ignored_detections=r.ignored_detections||[];
      tabSettings();
    }catch(e){$("#err").textContent=e.message;b.disabled=false;b.textContent="解除する";}
  });
  $("#save").onclick=async()=>{
    try{
      const r=await post("/api/settings",{demo:$("#demo").checked,
        check_interval_min:+$("#interval").value,
        report_mode:$("#report-mode").value,
        deep_dive:$("#deep").checked,
        daemon:$("#daemon").checked,
        detection_cooldown_min:+$("#cooldown").value,
        watch_logs:$("#logs").value.split("\n").map(s=>s.trim()).filter(Boolean),
        new_password:$("#newpw").value});
      $("#msg").textContent=r.message; setTimeout(boot,1000);
    }catch(e){$("#err").textContent=e.message;}
  };
}
let bootTimer=null;
async function bootRetry(){
  try{ await boot(); if(bootTimer){clearInterval(bootTimer);bootTimer=null;} }
  catch(e){
    $("#app").innerHTML=`<div class="card"><h2>読み込めませんでした</h2>
      <p class="err">${esc(e.message)}</p>
      <p class="muted">5秒ごとに自動で再試行します。</p>
      <div class="row"><button id="boot-retry">今すぐ再試行</button></div></div>`;
    const b=$("#boot-retry"); if(b) b.onclick=bootRetry;
    if(!bootTimer) bootTimer=setInterval(bootRetry,5000);
  }
}
bootRetry();
</script></body></html>
"""

if __name__ == "__main__":
    main()
