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
import socket
import threading
import time
from collections import deque
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

from agent import LlamaClient, clean_report, investigate
from tools import ToolBox
from watcher import PATTERNS, COOLDOWN_SEC, save_report, REPORTS

HERE = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.environ.get("ASRA_CONFIG", os.path.join(HERE, "config.json"))
DEFAULT_PORT = 8765
MODELS = {
    "q4": {"file": "asra-log-investigator-v3-Q4_K_M.gguf", "label": "Q4_K_M", "bytes": 2497287872},
    "q8": {"file": "asra-log-investigator-v3-Q8_0.gguf", "label": "Q8_0", "bytes": 4280412352},
}
MODEL_DIR = os.environ.get("ASRA_MODEL_DIR", os.path.join(os.path.dirname(HERE), "model"))
REPORT_NAME_RE = re.compile(r"^\d{8}-\d{6}-[A-Za-z0-9_-]+\.json$")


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


# ---------------------------------------------------------------- state
class App:
    def __init__(self, demo_override=False, initial_port=DEFAULT_PORT):
        self.initial_port = initial_port
        self.config = load_config()
        self.demo_override = demo_override
        self.sessions = {}          # token -> csrf
        self.jobs = {}              # id -> job dict
        self.events = deque(maxlen=100)   # 検知履歴（メモリ内）
        self.model_lock = threading.Lock()  # 調査は直列化（CPU推論のため）
        self.watcher_thread = None
        self.watcher_stop = threading.Event()
        self.watcher_logs = []
        self.started_at = time.time()
        self.server = None
        self.server_thread = None
        self._health_cache = (0.0, False)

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

    def toolbox(self):
        if self.demo:
            import demo_scenario
            return ToolBox(fixtures=demo_scenario.FIXTURES)
        return ToolBox()

    # ---- 調査ジョブ（チャット質問 / 自動検知 共通）
    def start_job(self, trigger, question):
        job_id = secrets.token_hex(6)
        job = {"id": job_id, "trigger": trigger, "question": question,
               "status": "queued", "steps": [], "judgement": None,
               "report": None, "report_file": None,
               "created": datetime.now().strftime("%H:%M:%S")}
        self.jobs[job_id] = job
        threading.Thread(target=self._run_job, args=(job,), daemon=True).start()
        return job

    def _run_job(self, job):
        with self.model_lock:
            job["status"] = "running"
            client = LlamaClient(self.llama_url)
            if not client.health():
                job["status"] = "error"
                job["report"] = ("モデルサーバー（llama-server）に接続できません。"
                                  "先に ./serve.sh で起動してください。")
                return
            toolbox = self.toolbox()
            try:
                judgement, report, _ = investigate(
                    client, toolbox, job["question"],
                    log=lambda s: job["steps"].append(clean_report(s)))
                report = clean_report(report)
            except Exception as e:  # noqa: BLE001
                job["status"] = "error"
                job["report"] = f"調査中にエラー: {e}"
                return
            path = save_report(job["trigger"], job["question"], judgement,
                               report, toolbox.calls)
            job["judgement"] = judgement
            job["report"] = report
            job["report_file"] = os.path.basename(path)[:-3] + ".json"
            job["status"] = "done"

    # ---- ログ監視（watcher.PATTERNS を再利用）
    def watcher_running(self):
        return bool(self.watcher_thread and self.watcher_thread.is_alive())

    def start_watcher(self, log_paths):
        self.stop_watcher()
        paths = [p for p in log_paths if os.path.isfile(p)]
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
        last_fired = {}
        while not self.watcher_stop.is_set():
            for f in files.values():
                for line in f:
                    now = time.time()
                    for name, rx, thresh, window, question in PATTERNS:
                        if not rx.search(line):
                            continue
                        dq = hits[name]
                        dq.append(now)
                        while dq and dq[0] < now - window:
                            dq.popleft()
                        if len(dq) >= thresh and now - last_fired.get(name, 0) > COOLDOWN_SEC:
                            last_fired[name] = now
                            dq.clear()
                            self.events.appendleft({
                                "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                                "trigger": name, "question": question})
                            self.start_job(name, question)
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
            self.send_json({"reports": APP.list_reports(),
                            "events": list(APP.events)})
        elif u.path == "/api/report":
            if not self.authed():
                return self.send_json({"error": "unauthorized"}, 401)
            d = APP.read_report((q.get("name") or [""])[0])
            self.send_json(d or {"error": "not found"}, 200 if d else 404)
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
            "/api/watch": self.api_watch,
            "/api/settings": self.api_settings,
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
            "uptime_sec": int(time.time() - APP.started_at),
        })

    def api_model_status(self):
        out = {}
        for kind, m in MODELS.items():
            full = os.path.join(MODEL_DIR, m["file"])
            part = full + ".part"
            done = os.path.getsize(full) if os.path.exists(full) else 0
            partial = os.path.getsize(part) if os.path.exists(part) else 0
            got = done or partial
            out[kind] = {"label": m["label"], "file": m["file"],
                         "bytes_total": m["bytes"], "bytes_got": got,
                         "percent": min(100, round(got * 100 / m["bytes"], 1)) if m["bytes"] else 0,
                         "ready": bool(done), "downloading": bool(partial and not done)}
        self.send_json({"models": out})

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
        watch_logs = [str(p).strip() for p in (data.get("watch_logs") or []) if str(p).strip()]
        cfg = {
            "setup_done": True,
            "bind": bind,
            "port": port,
            "password": hash_password(password) if password else None,
            "watch_logs": watch_logs,
            "model_kind": model_kind,
            "demo": bool(data.get("demo")) or APP.demo_override,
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
        reply = smalltalk_reply(question)
        if reply is not None:
            return self.send_json({"reply": reply})
        job = APP.start_job("manual", question[:500])
        self.send_json({"job_id": job["id"]})

    def api_watch(self, data):
        if data.get("action") == "start":
            logs = [str(p).strip() for p in (data.get("logs") or [])
                    if str(p).strip()][:20]
            if logs:  # 候補から選んだ場合は設定にも保存
                APP.config["watch_logs"] = logs
                save_config(APP.config)
            else:
                logs = APP.config.get("watch_logs", [])
            if APP.demo and not logs:
                import demo_scenario
                logs = [demo_scenario.write_demo_log()]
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

    def api_settings(self, data):
        cfg = APP.config
        if "watch_logs" in data:
            cfg["watch_logs"] = [str(p).strip() for p in data["watch_logs"]
                                 if str(p).strip()][:20]
        if "demo" in data:
            cfg["demo"] = bool(data["demo"])
        if data.get("new_password"):
            if len(data["new_password"]) < 6:
                return self.send_json({"error": "パスワードは6文字以上"}, 400)
            cfg["password"] = hash_password(data["new_password"])
            APP.sessions.clear()
        save_config(cfg)
        self.send_json({"ok": True,
                        "message": "保存しました（公開範囲の変更は --reset で再セットアップ）"})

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
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Asra ログ調査</title>
<style>
:root{--bg:#07080b;--panel:rgba(22,23,28,.72);--panel2:rgba(30,31,38,.78);
--line:rgba(201,168,106,.18);--line2:rgba(255,255,255,.07);
--text:#ece7dd;--muted:#a49c8d;--gold:#c9a86a;--gold2:#e8d0a0;--gold-dim:#8a734a;
--ok:#7fc8a9;--warn:#e3b341;--bad:#e07a6b;--radius:18px;
--shadow:0 24px 60px rgba(0,0,0,.5),inset 0 1px 0 rgba(255,255,255,.05)}
*{box-sizing:border-box}html{scroll-behavior:smooth}
body{margin:0;color:var(--text);font-size:14.5px;line-height:1.75;letter-spacing:.015em;
font-family:"Hiragino Mincho ProN","Yu Mincho",serif;
font-family:-apple-system,BlinkMacSystemFont,"Hiragino Sans","Noto Sans JP",sans-serif;
background:
radial-gradient(1000px 500px at 85% -12%,rgba(201,168,106,.13),transparent 60%),
radial-gradient(800px 460px at -12% 0,rgba(120,110,90,.10),transparent 55%),
linear-gradient(180deg,#0a0b0f,#060709 55%,#08090c);min-height:100vh;background-attachment:fixed}
code,pre,.step{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
header{position:sticky;top:0;z-index:10;padding:16px 26px;border-bottom:1px solid var(--line);
display:flex;gap:14px;align-items:center;flex-wrap:wrap;
background:rgba(8,9,12,.72);backdrop-filter:blur(18px) saturate(1.2);-webkit-backdrop-filter:blur(18px) saturate(1.2)}
header .logo{font-weight:700;font-size:19px;letter-spacing:.28em;text-transform:uppercase;
background:linear-gradient(120deg,#f0dcb2,var(--gold) 55%,#9a7d4c);
-webkit-background-clip:text;background-clip:text;color:transparent}
header .logo::after{content:"";display:block;height:1px;margin-top:3px;
background:linear-gradient(90deg,var(--gold),transparent)}
header .sub{color:var(--muted);letter-spacing:.18em;font-size:12px}
main{max-width:980px;margin:0 auto;padding:34px 20px 64px}
.card{background:linear-gradient(165deg,var(--panel2),var(--panel));
border:1px solid var(--line);border-radius:var(--radius);
padding:28px 30px;margin-bottom:20px;box-shadow:var(--shadow);
backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);animation:rise .5s cubic-bezier(.22,.8,.3,1) both}
h2{font-size:16px;font-weight:600;letter-spacing:.14em;margin:0 0 16px;color:#f2ead9}
h2::after{content:"";display:block;width:34px;height:1px;margin-top:9px;
background:linear-gradient(90deg,var(--gold),transparent)}
h3{font-size:12px;font-weight:600;color:var(--gold);letter-spacing:.16em;margin:24px 0 10px}
label{display:block;margin:14px 0 7px;color:var(--muted);font-size:12.5px;letter-spacing:.08em}
input,textarea,select{width:100%;background:rgba(0,0,0,.35);border:1px solid var(--line2);color:var(--text);
border-radius:12px;padding:11px 14px;font:inherit;transition:border-color .25s,box-shadow .25s,background .25s}
input:focus,textarea:focus,select:focus{outline:none;border-color:rgba(201,168,106,.65);
box-shadow:0 0 0 3px rgba(201,168,106,.14);background:rgba(0,0,0,.5)}
button{background:linear-gradient(160deg,#ecd3a1,var(--gold) 55%,#a98850);color:#1c160c;border:0;
border-radius:999px;padding:11px 24px;font:inherit;font-weight:700;letter-spacing:.06em;cursor:pointer;
white-space:nowrap;transition:transform .18s,filter .2s,box-shadow .25s;
box-shadow:0 8px 24px rgba(201,168,106,.22),inset 0 1px 0 rgba(255,255,255,.5)}
button:hover:not(:disabled){filter:brightness(1.07);transform:translateY(-1px);
box-shadow:0 12px 30px rgba(201,168,106,.3),inset 0 1px 0 rgba(255,255,255,.5)}
button:active:not(:disabled){transform:translateY(0) scale(.985)}
button.sub{background:rgba(255,255,255,.04);color:var(--text);border:1px solid var(--line);box-shadow:none;font-weight:600}
button.sub:hover:not(:disabled){border-color:rgba(201,168,106,.5);background:rgba(201,168,106,.07)}
button:disabled{opacity:.45;cursor:wait}
.radio{display:flex;gap:12px;border:1px solid var(--line2);border-radius:14px;padding:16px 18px;margin:10px 0;
cursor:pointer;background:rgba(255,255,255,.02);transition:border-color .25s,background .25s,transform .18s}
.radio:hover{border-color:rgba(201,168,106,.45);transform:translateY(-1px)}
.radio.sel{border-color:rgba(201,168,106,.8);background:linear-gradient(160deg,rgba(201,168,106,.13),rgba(201,168,106,.04));
box-shadow:inset 0 1px 0 rgba(255,255,255,.06),0 10px 26px rgba(0,0,0,.3)}
.radio b{display:block;letter-spacing:.05em}.radio span{color:var(--muted);font-size:12.5px}
.warnbox{border:1px solid rgba(227,179,65,.45);color:#ecd28a;background:rgba(227,179,65,.06);
border-radius:12px;padding:12px 15px;margin:12px 0;display:none;animation:rise .4s ease both}
.err{color:var(--bad);margin-top:12px;white-space:pre-wrap}
.row{display:flex;gap:12px;flex-wrap:wrap;align-items:center}
.badge{display:inline-flex;align-items:center;gap:6px;border:1px solid var(--line);border-radius:999px;
padding:4px 13px;font-size:11.5px;font-weight:600;letter-spacing:.1em;background:rgba(255,255,255,.03);color:var(--muted)}
.badge.ok{color:var(--ok);border-color:rgba(127,200,169,.45);background:rgba(127,200,169,.08)}
.badge.bad{color:var(--bad);border-color:rgba(224,122,107,.5);background:rgba(224,122,107,.08)}
.badge.warn{color:var(--warn);border-color:rgba(227,179,65,.45);background:rgba(227,179,65,.08)}
.jbadge{display:inline-flex;align-items:center;gap:7px;border-radius:999px;padding:3px 13px;
font-size:12px;font-weight:700;letter-spacing:.12em;border:1px solid;animation:pop .45s cubic-bezier(.22,.8,.3,1) both}
.jbadge::before{content:"";width:7px;height:7px;border-radius:50%;background:currentColor;box-shadow:0 0 8px currentColor}
.jbadge.j-正常{color:var(--ok);border-color:rgba(127,200,169,.5);background:rgba(127,200,169,.1)}
.jbadge.j-注意{color:var(--warn);border-color:rgba(227,179,65,.5);background:rgba(227,179,65,.1)}
.jbadge.j-障害{color:var(--bad);border-color:rgba(224,122,107,.55);background:rgba(224,122,107,.11)}
.jbadge.j-不明{color:var(--muted);border-color:var(--line)}
table{width:100%;border-collapse:collapse}
td,th{padding:11px 10px;border-bottom:1px solid var(--line2);text-align:left;vertical-align:top}
th{color:var(--gold);font-size:11.5px;font-weight:600;letter-spacing:.16em}
tr.clickable{cursor:pointer;transition:background .2s}
tr.clickable:hover{background:rgba(201,168,106,.06)}
pre{white-space:pre-wrap;word-break:break-word;background:rgba(0,0,0,.42);
border:1px solid var(--line2);border-left:2px solid rgba(201,168,106,.55);
border-radius:12px;padding:16px 18px;max-height:480px;overflow:auto;animation:rise .45s ease both;line-height:1.7}
.chatmsg{margin:18px 0;animation:rise .4s ease both}
.chatmsg .who{color:var(--gold);font-size:11.5px;letter-spacing:.16em;margin-bottom:6px;font-weight:600}
.chatmsg .bubble{background:rgba(255,255,255,.03);border:1px solid var(--line2);border-radius:14px;padding:12px 16px}
.step{color:var(--muted);font-size:12px;padding:4px 0 4px 22px;position:relative;animation:slidein .35s ease both}
.step::before{content:"—";position:absolute;left:2px;color:var(--gold)}
.loading{display:inline-flex;align-items:center;gap:10px;color:var(--muted);font-size:13px;padding:6px 0}
.spinner{width:15px;height:15px;border-radius:50%;border:1.5px solid var(--line2);
border-top-color:var(--gold);animation:spin .9s linear infinite;flex:none}
.dots::after{content:"";animation:dots 1.4s steps(4) infinite}
.pulse-dot{display:inline-block;width:8px;height:8px;border-radius:50%;background:var(--ok);margin-right:8px;
box-shadow:0 0 0 0 rgba(127,200,169,.5);animation:pulse 2s infinite;vertical-align:1px}
.j-障害{color:var(--bad);font-weight:700}.j-注意{color:var(--warn);font-weight:700}.j-正常{color:var(--ok);font-weight:700}
.tabs{display:flex;gap:6px;margin-bottom:22px;overflow-x:auto;padding:5px;scrollbar-width:none;
-webkit-overflow-scrolling:touch;border:1px solid var(--line);border-radius:999px;
background:rgba(10,11,15,.6);backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);
box-shadow:var(--shadow)}
.tabs::-webkit-scrollbar{display:none}
.tabs button{flex:0 0 auto;background:transparent;color:var(--muted);border:1px solid transparent;
box-shadow:none;display:inline-flex;align-items:center;gap:7px;padding:9px 18px;font-weight:600}
.tabs button:hover{color:var(--text);transform:none;filter:none}
.tabs button.sel{background:linear-gradient(160deg,#ecd3a1,var(--gold) 60%,#a98850);color:#1c160c;
box-shadow:0 6px 18px rgba(201,168,106,.28),inset 0 1px 0 rgba(255,255,255,.5)}
#tabbody{animation:fade .4s ease both}
a{color:var(--gold2);text-decoration:none;border-bottom:1px solid rgba(201,168,106,.4)}
a:hover{color:#f4e3ba}
.hidden{display:none}.muted{color:var(--muted);font-size:12.5px}
#dl-bar{background:linear-gradient(90deg,#a98850,var(--gold2))!important;
box-shadow:0 0 12px rgba(201,168,106,.45)}
@keyframes fade{from{opacity:0}to{opacity:1}}
@keyframes rise{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:none}}
@keyframes slidein{from{opacity:0;transform:translateX(-6px)}to{opacity:1;transform:none}}
@keyframes pop{0%{opacity:0;transform:scale(.88)}60%{transform:scale(1.05)}100%{opacity:1;transform:scale(1)}}
@keyframes spin{to{transform:rotate(360deg)}}
@keyframes pulse{70%{box-shadow:0 0 0 8px rgba(127,200,169,0)}100%{box-shadow:0 0 0 0 rgba(127,200,169,0)}}
@keyframes dots{0%{content:""}25%{content:"."}50%{content:".."}75%{content:"..."}}
@media(max-width:640px){main{padding:20px 12px 48px}.card{padding:20px 18px}
header{padding:13px 16px}.tabs button{padding:9px 15px;font-size:13px}
table{display:block;overflow-x:auto}td,th{white-space:normal}}
@media(prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}
</style></head><body>
<header><span class="logo">Asra</span><span class="sub">ログ調査システム</span>
<span id="hdr-badges" class="row" style="margin-left:auto"></span></header>
<main id="app">読み込み中…</main>
<script>
let S=null, csrf=null;
const $=s=>document.querySelector(s);
const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
async function api(path,opt={}){
  opt.headers={"Content-Type":"application/json","X-Asra-UI":"1",...(csrf?{"X-CSRF-Token":csrf}:{})};
  const r=await fetch(path,opt); const d=await r.json().catch(()=>({}));
  if(!r.ok) throw new Error(d.error||("HTTP "+r.status));
  return d;
}
const post=(p,b)=>api(p,{method:"POST",body:JSON.stringify(b||{})});
const jbadge=j=>j?`<span class="jbadge j-${esc(j)}">${esc(j)}</span>`:"";

async function boot(){
  S=await api("/api/state"); csrf=S.csrf;
  $("#hdr-badges").innerHTML =
    (S.demo?'<span class="badge warn">デモモード</span>':"")+
    (S.setup_done?(S.bind==="lan"?'<span class="badge warn">LAN公開中</span>':'<span class="badge ok">デバイス内のみ</span>'):"")+
    (S.setup_done&&S.authed?(S.model_ok?'<span class="badge ok">モデル接続OK</span>':'<span class="badge bad">モデル未接続</span>'):"");
  if(!S.setup_done) return viewSetup();
  if(!S.authed) return viewLogin();
  viewDashboard();
}

/* ---------- セットアップ ---------- */
function viewSetup(){
  $("#app").innerHTML=`
  <div class="card"><h2>セットアップ</h2>
  <p class="muted">Asraがサーバーのログを常駐監視し、異常を検知したら読み取り専用ツールで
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
    <div style="height:14px;background:#8883;border-radius:7px;overflow:hidden;margin-top:6px">
      <div id="dl-bar" style="height:100%;width:0%;background:var(--gold);transition:width .5s"></div>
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
        <p>管理画面はこちらです:</p><p><a href="${esc(d.url)}" style="color:var(--gold2)">${esc(d.url)}</a></p>
        <p class="muted">数秒後に自動で移動します…</p></div>`;
      setTimeout(()=>location.href=d.url,2500);
    }catch(e){$("#err").textContent=e.message;$("#go").disabled=false;}
  };
}

/* ---------- ログイン ---------- */
function viewLogin(){
  $("#app").innerHTML=`<div class="card" style="max-width:420px;margin:40px auto">
  <h2>ログイン</h2><label>管理パスワード</label>
  <input type="password" id="pw" autocomplete="current-password">
  <div class="row" style="margin-top:14px"><button id="go">ログイン</button></div>
  <div class="err" id="err"></div></div>`;
  const go=async()=>{try{await post("/api/login",{password:$("#pw").value});boot();}
    catch(e){$("#err").textContent=e.message;}};
  $("#go").onclick=go; $("#pw").onkeydown=e=>{if(e.key==="Enter")go();};
}

/* ---------- 管理画面 ---------- */
let tab="status";
function viewDashboard(){
  $("#app").innerHTML=`
  <div class="tabs">
    <button data-t="status">◉ 監視</button><button data-t="chat">💬 チャット</button>
    <button data-t="reports">▤ 履歴・報告</button><button data-t="settings">⚙ 設定</button>
    ${S.has_password?'<button id="logout" style="margin-left:auto">ログアウト</button>':""}
  </div><div id="tabbody"></div>`;
  document.querySelectorAll(".tabs button[data-t]").forEach(b=>
    b.onclick=()=>{tab=b.dataset.t;viewDashboard();});
  document.querySelectorAll(".tabs button[data-t]").forEach(b=>
    b.classList.toggle("sel",b.dataset.t===tab));
  const lo=$("#logout"); if(lo) lo.onclick=async()=>{await post("/api/logout");boot();};
  ({status:tabStatus,chat:tabChat,reports:tabReports,settings:tabSettings})[tab]();
}

async function tabStatus(){
  const d=await api("/api/reports").catch(()=>({reports:[],events:[]}));
  const last=d.reports[0];
  $("#tabbody").innerHTML=`
  <div class="card"><h2>監視状態</h2>
  <table>
   <tr><td>公開範囲</td><td>${S.bind==="lan"?`LAN公開（http://${esc(S.lan_ip||"")}:${S.port}/）`:"このデバイス内のみ（127.0.0.1）"}</td></tr>
   <tr><td>モデル</td><td>${S.model_ok?'<span class="j-正常">接続OK</span>':'<span class="j-障害">未接続</span> <span class="muted">./serve.sh で llama-server を起動してください</span>'}</td></tr>
   <tr><td>ログ監視</td><td>${S.watcher_running?'<span class="pulse-dot"></span><span class="j-正常">監視中</span> '+esc(S.watcher_logs.join(", ")):'停止中'}</td></tr>
   <tr><td>モード</td><td>${S.demo?"デモ（疑似ホスト）":"実ホスト"}</td></tr>
   <tr><td>直近の判定</td><td>${last?`${jbadge(last.judgement)} ${esc(last.question)}`:"まだ報告はありません"}</td></tr>
  </table>
  <div class="row" style="margin-top:14px">
    <button id="w-start">監視を開始</button>
    <button id="w-stop" class="sub">監視を停止</button>
    ${S.demo?'<button id="inject" class="sub">疑似障害を発生させる（502頻発）</button>':""}
  </div><div class="err" id="err"></div><p class="muted" id="msg"></p></div>
  <div class="card"><h2>最近の検知</h2>${eventsHtml(d.events)}</div>`;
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
  return "<table><tr><th>時刻</th><th>検知</th><th>内容</th></tr>"+
    events.map(e=>`<tr><td>${esc(e.time)}</td><td>${esc(e.trigger)}</td><td>${esc(e.question)}</td></tr>`).join("")+"</table>";
}

/* ---------- チャット ---------- */
let chatLog=[];
function tabChat(){
  $("#tabbody").innerHTML=`<div class="card"><h2>Asraに質問（調査させる）</h2>
  <p class="muted">例:「ログインできない人がいる」「ディスク容量は大丈夫？」「SSH攻撃されてない？」
  Asraが読み取り専用ツールで調べて、判定と根拠を報告します。修正は提案のみです。</p>
  <div id="chatlog">${chatLog.map(m=>`<div class="chatmsg"><div class="who">${esc(m.who)} ${m.judgement?jbadge(m.judgement):""}</div><div class="bubble">${m.html}</div></div>`).join("")}</div>
  <div class="row"><input id="q" placeholder="質問を入力…" style="flex:1">
  <button id="ask">調査させる</button></div>
  <div class="err" id="err"></div></div>`;
  const ask=async()=>{
    const q=$("#q").value.trim(); if(!q) return;
    $("#q").value=""; $("#ask").disabled=true;
    chatLog.push({who:"あなた",html:esc(q)});
    const idx=chatLog.push({who:"Asra（調査中…）",html:'<span class="loading"><span class="spinner"></span><span class="dots">考え中（CPU推論のため数分かかることがあります）</span></span>'})-1;
    tabChat();
    try{
      const res=await post("/api/ask",{question:q});
      if(res.reply){chatLog[idx].who="Asra";chatLog[idx].html=esc(res.reply);tabChat();
        const b=$("#ask"); if(b) b.disabled=false; return;}
      const job_id=res.job_id;
      while(true){
        await new Promise(r=>setTimeout(r,2000));
        const job=await api("/api/job?id="+job_id);
        chatLog[idx].html=(job.steps||[]).map(s=>`<div class="step">${esc(s)}</div>`).join("")+
          (job.report?`<pre>${esc(job.report)}</pre>`:'<span class="loading"><span class="spinner"></span><span class="dots">調査中</span></span>');
        if(job.status==="done"||job.status==="error"){
          chatLog[idx].who="Asra"; chatLog[idx].judgement=job.judgement||"";
          tabChat(); break;
        }
        const el=$("#chatlog"); if(el) tabChat();
      }
    }catch(e){$("#err").textContent=e.message;}
    const b=$("#ask"); if(b) b.disabled=false;
  };
  $("#ask").onclick=ask; $("#q").onkeydown=e=>{if(e.key==="Enter")ask();};
}

/* ---------- 報告 ---------- */
async function tabReports(){
  const d=await api("/api/reports");
  $("#tabbody").innerHTML=`<div class="card"><h2>検知履歴</h2>${eventsHtml(d.events)}</div>
  <div class="card"><h2>調査報告</h2>
  ${d.reports.length?`<table><tr><th>時刻</th><th>判定</th><th>トリガー</th><th>質問</th></tr>
   ${d.reports.map(r=>`<tr class="clickable" data-f="${esc(r.file)}"><td>${esc(r.time)}</td>
   <td>${jbadge(r.judgement)}</td>
   <td>${esc(r.trigger)}</td><td>${esc(r.question)}</td></tr>`).join("")}</table>`
   :'<p class="muted">報告はまだありません</p>'}
  <div id="report"></div></div>`;
  document.querySelectorAll("tr.clickable").forEach(tr=>tr.onclick=async()=>{
    const r=await api("/api/report?name="+encodeURIComponent(tr.dataset.f));
    $("#report").innerHTML=`<h3>${esc(r.time)} / ${esc(r.trigger)}</h3>
      <p class="muted">質問: ${esc(r.question)}</p><pre>${esc(r.report)}</pre>
      <h3>使ったツール</h3><pre>${esc((r.tool_calls||[]).map(c=>c.name+" "+JSON.stringify(c.arguments)).join("\n")||"なし")}</pre>`;
  });
}

/* ---------- 設定 ---------- */
function tabSettings(){
  $("#tabbody").innerHTML=`<div class="card"><h2>設定</h2>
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
  $("#save").onclick=async()=>{
    try{
      const r=await post("/api/settings",{demo:$("#demo").checked,
        watch_logs:$("#logs").value.split("\n").map(s=>s.trim()).filter(Boolean),
        new_password:$("#newpw").value});
      $("#msg").textContent=r.message; setTimeout(boot,1000);
    }catch(e){$("#err").textContent=e.message;}
  };
}
boot().catch(e=>{$("#app").innerHTML='<div class="card err">'+esc(e.message)+"</div>";});
</script></body></html>
"""

if __name__ == "__main__":
    main()
