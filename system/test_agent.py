#!/usr/bin/env python3
"""agent.py / tools.py の単体テスト（モデル不要）。

使い方: python3 test_agent.py
実機で起きた「ステップ上限到達時に生の <tool_response> が返る」問題の回帰テスト。
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from agent import InvestigationCancelled, clean_report, investigate  # noqa: E402
from tools import ToolBox, listening_ports  # noqa: E402

SS_LINE = ('LISTEN 0 5 0.0.0.0:12345 0.0.0.0:* '
           'users:(("python3",pid=4242,fd=3))')
TOOL_CALL = ('<think>調べる</think>'
             '<tool_call>{"name": "listening_ports", '
             '"arguments": {"port": 12345}}</tool_call>')


class FakeClient:
    """outputs を順に返し、尽きたら最後を繰り返す。"""

    def __init__(self, outputs):
        self.outputs = list(outputs)
        self.calls = 0

    def chat(self, messages, max_tokens=700):
        self.calls += 1
        if len(self.outputs) > 1:
            return self.outputs.pop(0)
        return self.outputs[0]


class FakeToolBox:
    def __init__(self, result=SS_LINE):
        self.result = result
        self.calls = []

    def call(self, name, arguments):
        self.calls.append((name, arguments))
        return self.result


def assert_clean(report):
    for tag in ("<tool_response>", "</tool_response>",
                "<tool_call>", "</tool_call>", "<think>", "</think>"):
        assert tag not in report, (tag, report)


def main():
    # 1. 上限までツール呼び出しを続け、強制報告でもツールしか出さないモデル
    #    → 決定的フォールバックでプロセス名入りの最終報告になる
    steps = []
    client = FakeClient([TOOL_CALL])
    toolbox = FakeToolBox()
    judgement, report, _ = investigate(
        client, toolbox, "12345のポートを使っているのは誰？",
        max_steps=6, log=steps.append)
    assert judgement == "正常", (judgement, report)
    assert "【判定】正常" in report and "【結論】" in report, report
    assert "python3" in report and "4242" in report, report
    assert "【根拠】" in report and "【提案（要承認）】" in report, report
    assert_clean(report)
    assert all("tool_call" not in s and "<" not in s for s in steps), steps
    # 余分な引数は落とし、port は通る
    assert toolbox.calls[0] == ("listening_ports", {"port": 12345}), toolbox.calls
    print("ok: 上限到達時は生tool_responseでなくプロセス名入り最終報告")

    # 2. 強制報告でモデルが形式どおり返したらそれを使う（タグは除去）
    client = FakeClient([TOOL_CALL] * 6 + [
        "<think>まとめ</think>【判定】正常\n"
        "【結論】ポート12345はプロセス「python3」が使っています。\n"
        "【根拠】listening_ports の結果\n"
        "【提案（要承認）】対応不要です。\n【不明点】なし"
        "<tool_response>生データ</tool_response>"])
    judgement, report, _ = investigate(
        client, FakeToolBox(), "12345のポートを使っているのは誰？",
        max_steps=6, log=lambda s: None)
    assert judgement == "正常" and "python3" in report, report
    assert_clean(report)
    print("ok: 強制生成された最終報告を使い、生タグは除去")

    # 3. 通常の判定報告にタグが混ざっても除去される
    client = FakeClient([
        "<think>確認済み</think>【判定】注意\n【結論】様子見です。\n"
        "【根拠】ログ行\n【提案（要承認）】経過観察\n【不明点】なし"])
    judgement, report, _ = investigate(
        client, FakeToolBox(), "大丈夫？", log=lambda s: None)
    assert judgement == "注意", report
    assert_clean(report)
    print("ok: 通常報告の生タグ除去")

    # 4. プロセス名が取れない場合は注意として正直に報告する
    client = FakeClient([TOOL_CALL])
    toolbox = FakeToolBox(result="LISTEN 0 5 0.0.0.0:12345 0.0.0.0:*")
    judgement, report, _ = investigate(
        client, toolbox, "12345のポートを使っているのは誰？",
        max_steps=3, log=lambda s: None)
    assert judgement == "注意" and "プロセス名" in report, report
    assert_clean(report)
    print("ok: プロセス名不明時は注意で報告")

    # 5. clean_report 単体
    assert clean_report(
        "a<tool_response>x</tool_response>b</tool_call>c") == "abc"
    print("ok: clean_report")

    # 6. listening_ports(port) の引数検証（実 ss は環境依存なので検証のみ）
    assert listening_ports(port="abc") == "(invalid port)"
    assert listening_ports(port=99999) == "(invalid port)"
    # ToolBox 経由でも port 引数で TypeError にならない
    result = ToolBox(fixtures={"listening_ports": SS_LINE}).call(
        "listening_ports", {"port": 12345})
    assert "python3" in result, result
    print("ok: listening_ports(port) 引数")

    # 7. 停止ボタン: cancel_event がセットされたら調査を打ち切る
    import threading
    event = threading.Event()
    event.set()
    try:
        investigate(FakeClient([TOOL_CALL]), FakeToolBox(), "調べて",
                    log=lambda s: None, cancel_event=event)
        raise AssertionError("cancelled investigation should raise")
    except InvestigationCancelled:
        pass
    # 生成中にセットされた場合も、ツール実行前に止まる
    event2 = threading.Event()

    class CancellingClient(FakeClient):
        def chat(self, messages, max_tokens=700):
            event2.set()
            return TOOL_CALL

    toolbox = FakeToolBox()
    try:
        investigate(CancellingClient([TOOL_CALL]), toolbox, "調べて",
                    log=lambda s: None, cancel_event=event2)
        raise AssertionError("cancelled investigation should raise")
    except InvestigationCancelled:
        pass
    assert toolbox.calls == [], toolbox.calls
    print("ok: 停止で調査を打ち切る（ツールも実行しない）")

    # 8. Web UI ジョブのキャンセル: 状態/履歴に「停止しました」が残り、
    #    実行スレッドが後から上書きしない
    import tempfile
    import time
    tmp = tempfile.mkdtemp(prefix="asra-cancel-test-")
    os.environ["ASRA_CONFIG"] = os.path.join(tmp, "config.json")
    os.environ["ASRA_CHAT"] = os.path.join(tmp, "chat_history.json")
    import webui

    class FakeLlama:
        def __init__(self, url=None):
            self.cancelled = False

        def health(self):
            return True

        def cancel(self):
            self.cancelled = True

    def blocking_investigate(client, toolbox, question, log=print,
                             cancel_event=None):
        log("手順1: ディスク容量を確認中")
        assert cancel_event.wait(timeout=5), "cancel event never set"
        raise InvestigationCancelled()

    webui.LlamaClient = FakeLlama
    webui.investigate = blocking_investigate
    app = webui.App()
    msg = app.chat_add({"id": "m1", "role": "assistant", "text": None,
                        "status": "queued", "steps": [], "judgement": None,
                        "report": None, "job_id": None, "time": "18:41"})
    job = app.start_job("manual", "ディスク容量は大丈夫？", chat_msg_id="m1")
    app.chat_update("m1", job_id=job["id"])
    for _ in range(50):
        if job["status"] == "running" and job["steps"]:
            break
        time.sleep(0.1)
    assert job["status"] == "running", job
    assert app.cancel_job(job["id"]) is True
    assert job["status"] == "cancelled" and job["report"] == "停止しました", job
    assert app.cancel_job(job["id"]) is False  # 二重停止は不可
    assert app.cancel_job("no-such-job") is False
    time.sleep(0.5)  # 実行スレッドが終わっても上書きされない
    assert job["status"] == "cancelled" and job["report"] == "停止しました", job
    assert app.active_jobs() == [], app.active_jobs()
    view = [m for m in app.chat_view() if m["id"] == "m1"][0]
    assert view["status"] == "cancelled", view
    assert view["report"] == "停止しました", view
    assert view["steps"], view  # 途中ステップも履歴に残る
    print("ok: ジョブ停止 → 履歴に「停止しました」+途中ステップ")

    print("\nALL PASS")


if __name__ == "__main__":
    main()
