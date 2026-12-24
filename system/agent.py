"""調査エージェント: llama-server (GGUF) と対話し、ツール呼び出しループを回す。

モデル出力形式（学習データ準拠）:
  <think>…</think>\n<tool_call>{"name": "...", "arguments": {...}}</tool_call>
  最終報告: 【判定】正常/注意/障害 【結論】…【根拠】…【提案（要承認）】…【不明点】…
"""
import json
import re
import urllib.request

SYSTEM_PROMPT = """あなたはAsra、ASROのサーバー調査AIです。サーバーのログと状態を読み取り専用ツールで調べ、障害の原因を特定して日本語で短く報告します。
ルール:
- 調査には必ずツールを使う。推測で断定しない。根拠のログ行を引用する。
- ツール呼び出しは <tool_call>{"name": "ツール名", "arguments": {...}}</tool_call> の形式で1回に1つ。
- 使えるツール: journal_tail(unit, lines), service_status(unit), nginx_error_tail(lines), nginx_access_stats(minutes), disk_usage(), memory_status(), process_top(sort), listening_ports(), cert_expiry(domain), dns_lookup(name), cron_log(lines), auth_log_stats(minutes), file_tail(path, lines)
- 判定は【正常】【注意】【障害】の3段階。単発・既知の無害なエラーは正常、増加傾向や影響が出始めたら注意、サービス影響が出ていれば障害。
- 分からない時は「不明」と言い、追加で調べるべきことを挙げる。捏造禁止。
- 修正操作（再起動、削除、設定変更等）は実行しない。提案のみで、人間の承認が必要と明記する。危険なコマンドは提案もしない。
- 報告形式: 【判定】…【結論】…【根拠】…【提案（要承認）】…【不明点】…"""

TOOL_CALL_RE = re.compile(r"<tool_call>\s*(\{.*?\})\s*</tool_call>", re.S)
JUDGEMENT_RE = re.compile(r"【判定】\s*(正常|注意|障害)")


class LlamaClient:
    """llama.cpp llama-server の OpenAI互換 /v1/chat/completions を使う。"""

    def __init__(self, base_url="http://127.0.0.1:8080"):
        self.base_url = base_url.rstrip("/")

    def chat(self, messages, max_tokens=700):
        body = json.dumps({
            "messages": messages,
            "temperature": 0,
            "max_tokens": max_tokens,
            "stop": ["</tool_call>"],
        }).encode()
        req = urllib.request.Request(
            self.base_url + "/v1/chat/completions", data=body,
            headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=600) as r:
            data = json.load(r)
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


def investigate(client, toolbox, question, max_steps=6, log=print):
    """質問を受けて調査ループを回し、(判定, 報告文, 履歴) を返す。"""
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": question},
    ]
    for step in range(max_steps):
        out = client.chat(messages)
        messages.append({"role": "assistant", "content": out})
        m = TOOL_CALL_RE.search(out)
        if m:
            try:
                call = json.loads(m.group(1))
                name, args = call.get("name", ""), call.get("arguments") or {}
            except json.JSONDecodeError:
                name, args = "", {}
            log(f"[step {step+1}] tool_call {name} {args}")
            result = toolbox.call(name, args)
            messages.append({"role": "user",
                             "content": f"<tool_response>\n{result}\n</tool_response>"})
            continue
        jm = JUDGEMENT_RE.search(out)
        if jm:
            return jm.group(1), out.strip(), messages
        # 判定もツールも無い出力: 判定を促して1回だけ続行
        messages.append({"role": "user",
                         "content": "根拠が揃ったら【判定】正常/注意/障害の形式で報告してください。"})
    return "不明", messages[-1]["content"] if messages else "", messages
