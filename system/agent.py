"""調査エージェント: llama-server (GGUF) と対話し、ツール呼び出しループを回す。

モデル出力形式（学習データ準拠）:
  <think>…</think>\n<tool_call>{"name": "...", "arguments": {...}}</tool_call>
  最終報告: 【判定】正常/注意/障害 【結論】…【根拠】…【提案（要承認）】…【不明点】…

画面・保存用に返す報告からは think/tool_call/tool_response 等の生タグを必ず除去する。
ステップ上限に達しても最後のツール結果をそのまま返さず、最終報告を強制生成する。
モデルがそれでも形式を守れない場合は、ツール結果から決定的に報告を組み立てる。

コンテキスト対策（llama-server の ctx 超過で HTTP 400 にならないため）:
- ツール結果は1件2000字程度に切り詰めてから履歴へ入れる。
- 送信前に履歴全体の推定トークン数を予算内へ圧縮する
  （古い think の除去、古いツール結果の要約・省略）。
- それでも 400 になったら、履歴を大幅に削って1回だけリトライし、
  駄目なら生エラーを出さず決定的フォールバック報告を返す。
"""
import json
import re
import threading
import urllib.error
import urllib.request


class InvestigationCancelled(Exception):
    """ユーザーが停止ボタンを押した。"""


class ModelRequestError(Exception):
    """llama-server へのリクエスト失敗（status に HTTP コード）。"""

    def __init__(self, status=None):
        super().__init__(f"model request failed (status={status})")
        self.status = status


# ツール結果1件の上限（字）。tools.py 側の4000字よりさらに絞る。
TOOL_RESULT_MAX_CHARS = 2000
# 送信プロンプトの推定トークン予算。serve.sh の ctx 4096 から
# 生成分（max_tokens 700）と余裕を引いた値。
# ctx を 8192 にすると KV キャッシュだけで約1.2GB/スロット増え、
# 常駐ホストのメモリを圧迫した実績があるため 4096 に抑える。
PROMPT_TOKEN_BUDGET = 3000
# 400 リトライ時の予算。さらに削って確実に通す。
RETRY_TOKEN_BUDGET = 2000


def _check_cancelled(cancel_event):
    if cancel_event is not None and cancel_event.is_set():
        raise InvestigationCancelled()

SYSTEM_PROMPT = """あなたはAsra、ASROのサーバー調査AIです。サーバーのログと状態を読み取り専用ツールで調べ、障害の原因を特定して日本語で短く報告します。
ルール:
- 調査には必ずツールを使う。推測で断定しない。根拠のログ行を引用する。
- ツール呼び出しは <tool_call>{"name": "ツール名", "arguments": {...}}</tool_call> の形式で1回に1つ。
- 使えるツール: journal_tail(unit, lines), service_status(unit), nginx_error_tail(lines), nginx_access_stats(minutes), disk_usage(), memory_status(), process_top(sort), listening_ports(port), cert_expiry(domain), dns_lookup(name), cron_log(lines), auth_log_stats(minutes), file_tail(path, lines)
- ポートを使っているプロセスを聞かれたら、まず listening_ports(port=そのポート番号) を1回だけ呼ぶ。結果にプロセス名（users:(("名前",pid=...)) の「名前」）があれば、それを【結論】に必ず含めてすぐ報告し、関係ないログ調査を続けない。
- user service（systemd --user、ログ行の systemd[PID] が1でないもの）は journal_tail / service_status が --user 側も自動で見る。システム側で見つからないだけで「サービスが存在しない」と断定しない。
- 答えに必要な根拠が揃ったら、追加のツールを呼ばずにすぐ最終報告を出す。
- 判定は【正常】【注意】【障害】の3段階。単発・既知の無害なエラーは正常、増加傾向や影響が出始めたら注意、サービス影響が出ていれば障害。
- 分からない時は不明点に書き、追加で調べるべきことを挙げる。捏造禁止。
- 修正操作（再起動、削除、設定変更等）は実行しない。提案のみで、人間の承認が必要と明記する。危険なコマンドは提案もしない。
- 最終報告に <tool_call> や <tool_response> などのタグを含めない。
- 報告形式: 【判定】…【結論】…【根拠】…【提案（要承認）】…【不明点】…"""

TOOL_CALL_RE = re.compile(r"<tool_call>\s*(\{.*?\})\s*</tool_call>", re.S)
JUDGEMENT_RE = re.compile(r"【判定】\s*(正常|注意|障害)")
_TAG_BLOCK_RE = re.compile(
    r"<(think|tool_call|tool_response)\b[^>]*>.*?</\1\s*>", re.S | re.I)
_STRAY_TAG_RE = re.compile(
    r"</?(?:think|tool_call|tool_response)\b[^>]*>", re.I)
_PROCESS_RE = re.compile(r'users:\(\("([^"]+)",pid=(\d+)')
_PORT_IN_QUESTION_RE = re.compile(
    r"(?:ポート\s*[:：]?\s*(\d{1,5})|(\d{1,5})\s*(?:番)?\s*ポート)")

# モデルが余分な引数を付けてもツール側で TypeError にならないよう、
# ツールごとに許可する引数だけを通す。
ALLOWED_ARGS = {
    "journal_tail": {"unit", "lines"},
    "service_status": {"unit"},
    "nginx_error_tail": {"lines"},
    "nginx_access_stats": {"minutes"},
    "disk_usage": set(),
    "memory_status": set(),
    "process_top": {"sort"},
    "listening_ports": {"port"},
    "cert_expiry": {"domain"},
    "dns_lookup": {"name"},
    "cron_log": {"lines"},
    "auth_log_stats": {"minutes"},
    "file_tail": {"path", "lines"},
}

TOOL_LABELS = {
    "journal_tail": "ジャーナル",
    "service_status": "サービス状態",
    "nginx_error_tail": "nginxエラーログ",
    "nginx_access_stats": "nginxアクセスログ",
    "disk_usage": "ディスク容量",
    "memory_status": "メモリ状態",
    "process_top": "プロセス一覧",
    "listening_ports": "待ち受けポート",
    "cert_expiry": "証明書の期限",
    "dns_lookup": "DNS",
    "cron_log": "cronログ",
    "auth_log_stats": "認証ログ",
    "file_tail": "ログファイル",
}


def clean_report(text):
    """報告文から think/tool_call/tool_response 等の生タグを取り除く。"""
    text = _TAG_BLOCK_RE.sub("", str(text or ""))
    text = _STRAY_TAG_RE.sub("", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def _sanitize_args(name, args):
    if not isinstance(args, dict):
        return {}
    allowed = ALLOWED_ARGS.get(name)
    if allowed is None:
        return {}
    return {k: v for k, v in args.items() if k in allowed}


def clip_tool_result(result, limit=TOOL_RESULT_MAX_CHARS):
    """ツール結果を limit 字程度に切り詰める（先頭と末尾を残す）。

    先頭には要約行（listening_ports の process= 等）、末尾には直近の
    ログ行が来ることが多いので、両端を残して真ん中を省略する。
    """
    text = str(result or "")
    if len(text) <= limit:
        return text
    head = limit * 3 // 5
    tail = limit - head
    omitted = len(text) - head - tail
    return (text[:head]
            + f"\n…（中略: {omitted}字省略）…\n"
            + text[-tail:])


def _estimate_tokens(text):
    """トークン数の粗い推定。日本語等は1字≒1トークン、ASCIIは4字≒1。"""
    text = str(text or "")
    wide = sum(1 for ch in text if ord(ch) > 0x2E7F)
    return wide + (len(text) - wide) // 4 + 1


def _messages_tokens(messages):
    return sum(_estimate_tokens(m.get("content")) + 8 for m in messages)


_THINK_BLOCK_RE = re.compile(r"<think\b[^>]*>.*?</think\s*>", re.S | re.I)


def _shorten_tool_response(content, limit):
    inner = re.sub(r"</?tool_response>", "", str(content or "")).strip()
    if len(inner) <= limit:
        return content
    return ("<tool_response>\n" + clip_tool_result(inner, limit)
            + "\n</tool_response>")


def compact_messages(messages, token_budget=PROMPT_TOKEN_BUDGET):
    """送信前に履歴を予算内へ圧縮したコピーを返す（元の履歴は変えない）。

    1. 過去の assistant メッセージから think を落とす（結論に不要で長い）。
    2. 古いツール結果から順に短くする（最新2件はなるべく残す）。
    3. それでも超える場合は古いツール結果をほぼ消し、最後に最新も削る。
    system と最初の質問は残す。
    """
    msgs = [dict(m) for m in messages]
    # 1. think 除去（最後の assistant も含め、送信分は全て落としてよい）
    for m in msgs:
        if m.get("role") == "assistant":
            m["content"] = _THINK_BLOCK_RE.sub("", str(m.get("content") or "")).strip()
    if _messages_tokens(msgs) <= token_budget:
        return msgs
    tool_idx = [i for i, m in enumerate(msgs)
                if m.get("role") == "user"
                and "<tool_response>" in str(m.get("content") or "")]
    # 2. 古い順に段階的に短くする（最新2件は後回し）
    for limit in (800, 400, 160):
        for i in tool_idx[:-2] if len(tool_idx) > 2 else []:
            msgs[i]["content"] = _shorten_tool_response(msgs[i]["content"], limit)
            if _messages_tokens(msgs) <= token_budget:
                return msgs
    # 3. 最新2件も削る
    for limit in (1000, 600, 300, 120):
        for i in tool_idx:
            msgs[i]["content"] = _shorten_tool_response(msgs[i]["content"], limit)
            if _messages_tokens(msgs) <= token_budget:
                return msgs
    # 4. それでも超える場合は古い assistant 応答を短いプレースホルダに
    for i, m in enumerate(msgs):
        if i < 2 or m.get("role") != "assistant":
            continue
        if len(str(m.get("content") or "")) > 200:
            m["content"] = str(m["content"])[:200] + "…（省略）"
            if _messages_tokens(msgs) <= token_budget:
                return msgs
    return msgs


def _is_context_error(exc):
    """llama-server の ctx 超過等、履歴を削れば通る可能性のある 400 か。"""
    if getattr(exc, "status", None) == 400:
        return True
    if isinstance(exc, urllib.error.HTTPError) and exc.code == 400:
        return True
    s = str(exc)
    return "400" in s and ("Bad Request" in s or "context" in s.lower()
                            or "too long" in s.lower() or "exceed" in s.lower())


def _chat_with_retry(client, messages, cancel_event=None):
    """圧縮して送信し、400 なら履歴を大幅に削って1回だけリトライする。"""
    _check_cancelled(cancel_event)
    try:
        return client.chat(compact_messages(messages))
    except InvestigationCancelled:
        raise
    except Exception as e:  # noqa: BLE001
        _check_cancelled(cancel_event)
        if not _is_context_error(e):
            raise
    _check_cancelled(cancel_event)
    return client.chat(compact_messages(messages, RETRY_TOKEN_BUDGET))


def _question_port(question, tool_results):
    for r in tool_results:
        if r["name"] == "listening_ports":
            try:
                port = int(r["arguments"].get("port"))
            except (TypeError, ValueError):
                continue
            if 1 <= port <= 65535:
                return port
    m = _PORT_IN_QUESTION_RE.search(str(question or ""))
    if m:
        port = int(m.group(1) or m.group(2))
        if 1 <= port <= 65535:
            return port
    return None


def _port_finding(question, tool_results):
    """listening_ports の結果から対象ポートの行とプロセス名を抜き出す。"""
    port = _question_port(question, tool_results)
    if port is None:
        return None
    finding = {"port": port, "line": None, "process": None, "pid": None}
    for r in tool_results:
        if r["name"] != "listening_ports":
            continue
        for line in str(r["result"]).splitlines():
            # 要約行（port N: process=名前 pid=123）も根拠として拾う
            sm = re.match(r"port %d: process=(\S+) pid=(\d+)" % port,
                          line.strip())
            if sm:
                finding["line"] = line.strip()
                finding["process"], finding["pid"] = sm.group(1), sm.group(2)
                return finding
            # ローカルアドレス側の :port に一致する行だけを対象にする
            if not re.search(r"[:\]]%d(?:\s|$)" % port, line):
                continue
            finding["line"] = line.strip()
            pm = _PROCESS_RE.search(line)
            if pm:
                finding["process"], finding["pid"] = pm.group(1), pm.group(2)
                return finding
    return finding


def _fallback_report(question, tool_results, reason="limit"):
    """モデルが最終報告を出せない時の決定的な報告（生タグなし・形式固定）。

    reason="error" はモデル側エラー（ctx超過の400等）で打ち切った場合。
    生のエラー文字列は報告に含めない。
    """
    finding = _port_finding(question, tool_results)
    if finding and finding["process"]:
        return "正常", (
            "【判定】正常\n"
            f"【結論】ポート{finding['port']}を使っているのは、"
            f"プロセス「{finding['process']}」（pid {finding['pid']}）です。\n"
            f"【根拠】listening_ports の結果: {finding['line']}\n"
            "【提案（要承認）】想定どおりのプロセスであれば対応は不要です。"
            "心当たりがなければ、管理者の承認を得てから停止可否を確認してください。\n"
            "【不明点】なし")
    if finding and finding["line"]:
        return "注意", (
            "【判定】注意\n"
            f"【結論】ポート{finding['port']}で待ち受けているプロセスがありますが、"
            "プロセス名までは取得できませんでした（権限不足の可能性があります）。\n"
            f"【根拠】listening_ports の結果: {finding['line']}\n"
            "【提案（要承認）】管理者の承認を得て、権限のあるユーザーで"
            f" ss -tlnp の該当行を確認してください。\n"
            "【不明点】プロセス名とpid")
    if finding:
        return "注意", (
            "【判定】注意\n"
            f"【結論】ポート{finding['port']}で待ち受けているプロセスは"
            "確認できませんでした。\n"
            "【根拠】listening_ports の結果に対象ポートの行がありませんでした。\n"
            "【提案（要承認）】対象サービスが起動しているか、管理者の承認を得て"
            "確認してください。\n"
            "【不明点】サービスが停止しているのか、別のポートで待ち受けているのか")
    evidence = []
    for r in tool_results[-3:]:
        head = clean_report(r["result"])[:400].replace("\n", " / ")
        if head:
            evidence.append(f"- {r['name']}: {head}")
    if reason == "error":
        conclusion = ("モデル側で調査を続けられなくなったため、"
                      "ここまでに集めた結果から報告します。原因は断定できませんでした。")
    else:
        conclusion = "調査ステップの上限に達したため、原因を断定できませんでした。"
    return "注意", (
        "【判定】注意\n"
        f"【結論】{conclusion}\n"
        "【根拠】\n" + ("\n".join(evidence) if evidence else "- ツール結果なし") + "\n"
        "【提案（要承認）】上の根拠を管理者が確認し、必要なら質問を絞って"
        "再度調査してください。修正操作は承認後に行ってください。\n"
        "【不明点】根本原因")


def _force_final_report(client, messages, question, tool_results,
                        cancel_event=None):
    """ツール使用を打ち切り、収集済みの結果だけで最終報告を出させる。"""
    finding = _port_finding(question, tool_results)
    hint = ""
    if finding and finding["process"]:
        hint = (f"\nlistening_ports の結果では、ポート{finding['port']}は"
                f"プロセス「{finding['process']}」（pid {finding['pid']}）が"
                "使っています。このプロセス名を【結論】に必ず含めてください。")
    elif finding and finding["line"]:
        hint = (f"\nlistening_ports の結果: {finding['line']}\n"
                "プロセス名が取れていない場合は、その旨を【結論】と【不明点】に"
                "書いてください。")
    messages.append({"role": "user", "content":
        "調査はここで終了です。これ以上ツールは使えません。"
        "上のツール結果だけを根拠に、タグを含めず、次の形式で最終報告だけを"
        "出力してください。\n"
        "【判定】正常/注意/障害\n【結論】…\n【根拠】…\n"
        "【提案（要承認）】…\n【不明点】…" + hint})
    for _ in range(2):
        _check_cancelled(cancel_event)
        try:
            out = _chat_with_retry(client, messages, cancel_event)
        except InvestigationCancelled:
            raise
        except Exception:  # noqa: BLE001 - モデル側失敗時は決定的報告へ
            _check_cancelled(cancel_event)
            return _fallback_report(question, tool_results, reason="error")
        _check_cancelled(cancel_event)
        messages.append({"role": "assistant", "content": out})
        report = clean_report(out)
        jm = JUDGEMENT_RE.search(report)
        if jm and "【結論】" in report:
            return jm.group(1), report
        messages.append({"role": "user", "content":
            "ツール呼び出しやタグは禁止です。【判定】正常/注意/障害、"
            "【結論】、【根拠】、【提案（要承認）】、【不明点】の形式で"
            "最終報告だけを出力してください。"})
    return _fallback_report(question, tool_results)


class LlamaClient:
    """llama.cpp llama-server の OpenAI互換 /v1/chat/completions を使う。"""

    def __init__(self, base_url="http://127.0.0.1:8080"):
        self.base_url = base_url.rstrip("/")
        self._cancel_event = threading.Event()
        self._active_resp = None
        self._resp_lock = threading.Lock()

    def cancel(self):
        """進行中の生成を止める（HTTP接続を閉じる）。"""
        self._cancel_event.set()
        with self._resp_lock:
            resp = self._active_resp
        if resp is not None:
            # 読み取り中のスレッドを起こすため、可能ならソケットも落とす
            try:
                sock = resp.fp.raw._sock  # noqa: SLF001
                sock.shutdown(2)
            except Exception:  # noqa: BLE001
                pass
            try:
                resp.close()
            except Exception:  # noqa: BLE001
                pass

    def chat(self, messages, max_tokens=700):
        _check_cancelled(self._cancel_event)
        body = json.dumps({
            "messages": messages,
            "temperature": 0,
            "max_tokens": max_tokens,
            "stop": ["</tool_call>"],
        }).encode()
        req = urllib.request.Request(
            self.base_url + "/v1/chat/completions", data=body,
            headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=600) as r:
                with self._resp_lock:
                    self._active_resp = r
                if self._cancel_event.is_set():
                    r.close()
                    raise InvestigationCancelled()
                data = json.load(r)
        except InvestigationCancelled:
            raise
        except urllib.error.HTTPError as e:
            # ctx超過等は400で返る。生ボディは画面に出さず、コードだけ渡す
            _check_cancelled(self._cancel_event)
            raise ModelRequestError(status=e.code) from None
        except Exception:
            # cancel() で接続を閉じた場合の読み取りエラーは停止として扱う
            _check_cancelled(self._cancel_event)
            raise
        finally:
            with self._resp_lock:
                self._active_resp = None
        _check_cancelled(self._cancel_event)
        text = data["choices"][0]["message"]["content"]
        # stop で切れた </tool_call> を補完
        if "<tool_call>" in text and "</tool_call>" not in text:
            text += "</tool_call>"
        return text

    def health(self):
        try:
            with urllib.request.urlopen(self.base_url + "/health", timeout=5) as r:
                return r.status == 200
        except Exception:  # noqa: BLE001
            return False


def investigate(client, toolbox, question, max_steps=6, log=print,
                cancel_event=None):
    """質問を受けて調査ループを回し、(判定, 報告文, 履歴) を返す。

    cancel_event がセットされると InvestigationCancelled を送出する
    （生成中は client.cancel() 併用で接続ごと止める）。
    """
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": question},
    ]
    tool_results = []
    for step in range(max_steps):
        _check_cancelled(cancel_event)
        try:
            out = _chat_with_retry(client, messages, cancel_event)
        except InvestigationCancelled:
            raise
        except Exception:  # noqa: BLE001 - 400リトライ後も駄目なら生エラーを出さない
            _check_cancelled(cancel_event)
            judgement, report = _fallback_report(
                question, tool_results, reason="error")
            return judgement, clean_report(report), messages
        _check_cancelled(cancel_event)
        messages.append({"role": "assistant", "content": out})
        report = clean_report(out)
        jm = JUDGEMENT_RE.search(report)
        if jm and "【結論】" in report:
            return jm.group(1), report, messages
        m = TOOL_CALL_RE.search(out)
        if m:
            try:
                call = json.loads(m.group(1))
                name = call.get("name", "")
                args = _sanitize_args(name, call.get("arguments") or {})
            except json.JSONDecodeError:
                name, args = "", {}
            label = TOOL_LABELS.get(name, name or "不明なツール")
            log(f"手順{step + 1}: {label}を確認中")
            _check_cancelled(cancel_event)
            result = toolbox.call(name, args)
            _check_cancelled(cancel_event)
            tool_results.append(
                {"name": name, "arguments": args, "result": str(result)})
            # 履歴へは2000字程度に切り詰めて入れる（ctx超過400防止）。
            # 元の結果は tool_results に残し、フォールバック報告で使う。
            messages.append({"role": "user", "content":
                             "<tool_response>\n"
                             + clip_tool_result(result)
                             + "\n</tool_response>"})
            continue
        # 判定もツールも無い出力: 判定を促して続行（上限で強制報告へ）
        messages.append({"role": "user",
                         "content": "根拠が揃ったら【判定】正常/注意/障害の形式で報告してください。"})
    _check_cancelled(cancel_event)
    judgement, report = _force_final_report(
        client, messages, question, tool_results, cancel_event=cancel_event)
    return judgement, clean_report(report), messages
