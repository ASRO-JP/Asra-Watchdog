#!/usr/bin/env python3
"""agent.py / tools.py の単体テスト（モデル不要）。

使い方: python3 test_agent.py
実機で起きた「ステップ上限到達時に生の <tool_response> が返る」問題の回帰テスト。
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from agent import (  # noqa: E402
    InvestigationCancelled, ModelRequestError, clean_report, clip_tool_result,
    compact_messages, investigate)
from tools import ToolBox, journal_tail, listening_ports, service_status  # noqa: E402
from watcher import (  # noqa: E402
    COOLDOWN_SEC, PATTERNS, detection_label, detection_question,
    detection_signature, is_user_service_line)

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

    # 9. ctx超過対策: ツール結果の切り詰め（先頭と末尾を残す）
    long_result = "HEAD-MARKER " + "x" * 10000 + " TAIL-MARKER"
    clipped = clip_tool_result(long_result)
    assert len(clipped) < 2200, len(clipped)
    assert "HEAD-MARKER" in clipped and "TAIL-MARKER" in clipped, clipped[:200]
    assert "中略" in clipped
    assert clip_tool_result("短い結果") == "短い結果"
    print("ok: ツール結果を2000字程度に切り詰める")

    # 10. 履歴圧縮: 長い履歴が予算内に収まり、system/質問/最新結果は残る
    msgs = [{"role": "system", "content": "システム指示" * 100},
            {"role": "user", "content": "12345のポート何が使ってる？"}]
    for i in range(6):
        msgs.append({"role": "assistant",
                     "content": "<think>" + "考え中" * 500 + "</think>"
                                '<tool_call>{"name": "journal_tail",'
                                ' "arguments": {}}</tool_call>'})
        msgs.append({"role": "user", "content":
                     "<tool_response>\n" + f"結果{i} " + "ログ行です。" * 600
                     + "\n</tool_response>"})
    from agent import _messages_tokens
    from agent import PROMPT_TOKEN_BUDGET, RETRY_TOKEN_BUDGET
    assert PROMPT_TOKEN_BUDGET <= 3000  # ctx4096 前提（メモリ対策）
    assert _messages_tokens(msgs) > PROMPT_TOKEN_BUDGET
    compacted = compact_messages(msgs)
    assert _messages_tokens(compacted) <= PROMPT_TOKEN_BUDGET, _messages_tokens(compacted)
    assert compacted[0]["content"].startswith("システム指示")
    assert "12345" in compacted[1]["content"]
    assert "結果5" in compacted[-1]["content"]  # 最新のツール結果は残る
    assert all("<think>" not in m["content"] for m in compacted)
    # 元の履歴は変更されない
    assert "<think>" in msgs[2]["content"]
    # リトライ用にさらに削れる（旧ctx 4096でも通る大きさ）
    retry = compact_messages(msgs, RETRY_TOKEN_BUDGET)
    assert _messages_tokens(retry) <= RETRY_TOKEN_BUDGET, _messages_tokens(retry)
    print("ok: 履歴圧縮で予算内に収まる")

    # 11. 400 → 履歴を削って1回リトライして成功する
    class Flaky400Client:
        def __init__(self):
            self.calls = 0
            self.seen_sizes = []

        def chat(self, messages, max_tokens=700):
            self.calls += 1
            self.seen_sizes.append(_messages_tokens(messages))
            if self.calls == 1:
                raise ModelRequestError(status=400)
            return ("【判定】正常\n【結論】問題ありません。\n"
                    "【根拠】確認済み\n【提案（要承認）】対応不要\n【不明点】なし")

    client = Flaky400Client()
    judgement, report, _ = investigate(
        client, FakeToolBox(), "大丈夫？", log=lambda s: None)
    assert judgement == "正常" and client.calls == 2, (judgement, client.calls)
    assert client.seen_sizes[1] <= client.seen_sizes[0], client.seen_sizes
    print("ok: 400時は履歴を削ってリトライ")

    # 12. 400 が続く場合: 生エラーを出さず決定的フォールバック報告
    class Always400Client:
        def __init__(self):
            self.calls = 0

        def chat(self, messages, max_tokens=700):
            self.calls += 1
            # 1ステップ目はツール呼び出し、以降は400
            if self.calls == 1:
                return TOOL_CALL
            raise ModelRequestError(status=400)

    client = Always400Client()
    judgement, report, _ = investigate(
        client, FakeToolBox(), "12345のポートを使っているのは誰？",
        log=lambda s: None)
    assert judgement == "正常", (judgement, report)  # ポート結果から判定
    assert "python3" in report and "4242" in report, report
    assert "400" not in report and "Bad Request" not in report, report
    assert_clean(report)
    # リトライは1回だけ（初回+リトライで打ち切り）
    assert client.calls == 3, client.calls
    print("ok: 400が続いても生エラーなしでフォールバック報告")

    # 13. 大きいツール結果が続いても履歴が膨らみ続けない
    big = "ログ行です。" * 2000  # 12000字
    client = FakeClient([TOOL_CALL])
    judgement, report, history = investigate(
        client, FakeToolBox(result=big), "調べて",
        max_steps=6, log=lambda s: None)
    for m in history:
        if "<tool_response>" in str(m.get("content") or ""):
            assert len(m["content"]) < 2300, len(m["content"])
    assert_clean(report)
    print("ok: 大きいツール結果でも履歴は2000字程度に抑えられる")

    # 14. listening_ports: 切り詰め前にフィルタする（実機の not found 誤判定）
    import tools

    def with_mocks(ss_out, ss_ok, proc, self_owner, fn):
        orig = (tools._run_raw, tools._proc_listen_sockets,
                tools._self_owner, tools._inode_owners)
        tools._run_raw = lambda argv, timeout=10: (ss_out, ss_ok)
        tools._proc_listen_sockets = lambda port: proc
        tools._self_owner = lambda port: self_owner
        tools._inode_owners = lambda inodes: {}
        try:
            return fn()
        finally:
            (tools._run_raw, tools._proc_listen_sockets,
             tools._self_owner, tools._inode_owners) = orig

    header = "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
    filler = "".join(
        f'LISTEN 0 128 0.0.0.0:{20000 + i} 0.0.0.0:* '
        f'users:(("filler{i}",pid={1000 + i},fd=3))\n' for i in range(200))
    assert len(header + filler) > 4000  # 旧実装では対象行が切り捨てられた
    result = with_mocks(header + filler + SS_LINE + "\n", True,
                        ([], True), None,
                        lambda: listening_ports(port=12345))
    assert "process=python3 pid=4242" in result, result
    assert "not found" not in result, result
    print("ok: ss出力が長くても対象ポート行を切り捨てない")

    # プロセス名が取れない（権限）場合も「使用中」と分かる
    result = with_mocks(
        header + "LISTEN 0 5 192.168.3.54:12345 0.0.0.0:*\n", True,
        ([], True), None, lambda: listening_ports(port=12345))
    assert "使用中（プロセス名不明）" in result, result
    assert "not found" not in result, result
    print("ok: プロセス名不明でも使用中と報告する")

    # ピア側だけ一致する行は対象にしない → 本当に無ければ not found
    result = with_mocks(
        header + "LISTEN 0 5 0.0.0.0:22 192.168.3.54:12345\n", True,
        ([], True), None, lambda: listening_ports(port=12345))
    assert result == "port 12345: listening process not found", result
    print("ok: ピア側一致は数えず、無い時だけ not found")

    # ss で拾えなくても /proc の LISTEN で使用中を検出する
    result = with_mocks(header, True,
                        ([("tcp", "0.0.0.0:12345", "999")], True), None,
                        lambda: listening_ports(port=12345))
    assert "使用中（プロセス名不明）" in result, result
    assert "0.0.0.0:12345" in result, result
    # 自管理画面（pidfile/config 照合）ならプロセス名まで出す
    result = with_mocks(header, True,
                        ([("tcp", "0.0.0.0:12345", "999")], True),
                        (4242, "python3"),
                        lambda: listening_ports(port=12345))
    assert "process=python3 pid=4242" in result, result
    assert "この管理画面自身" in result, result
    print("ok: /proc フォールバックと自プロセス照合")

    # ss も /proc も読めない時は not found と断定しない
    result = with_mocks("", False, ([], False), None,
                        lambda: listening_ports(port=12345))
    assert "not found" not in result and "確認できません" in result, result
    print("ok: 確認できない時は not found と言わない")

    # 実ソケット: 自分で bind したポートは実ツールで見つかる
    import socket as _socket
    srv = _socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    try:
        real_port = srv.getsockname()[1]
        result = listening_ports(port=real_port)
        assert "not found" not in result, result
        assert f"port {real_port}:" in result, result
        assert ("process=" in result or "使用中" in result), result
    finally:
        srv.close()
    print("ok: 実bindしたポートを検出する")

    # agent フォールバックは要約行だけでもプロセス名を拾う
    client = FakeClient([TOOL_CALL])
    judgement, report, _ = investigate(
        client,
        FakeToolBox(result="port 12345: process=python3 pid=4242 "
                           "(この管理画面自身)"),
        "12345ポートは何が使ってる？", max_steps=3, log=lambda s: None)
    assert judgement == "正常" and "python3" in report, report
    assert "4242" in report, report
    print("ok: 要約行からもフォールバック報告にプロセス名が入る")

    # service_fail: 正常終了では発火せず、失敗文脈でのみ発火する
    rx = dict((n, r) for n, r, *_ in PATTERNS)["service_fail"]
    assert not rx.search(
        "systemd[1]: cron.service: Main process exited, code=exited, status=0/SUCCESS")
    assert rx.search(
        "systemd[1]: myapp.service: Main process exited, code=killed, status=9/KILL")
    assert rx.search("systemd[1]: myapp.service: Failed with result 'exit-code'.")
    # 同じサービスの繰り返しは同じ署名、別サービスは別署名
    a = detection_signature("service_fail", "x myapp.service: Failed to start")
    b = detection_signature("service_fail", "y myapp.service: Failed with result")
    c = detection_signature("service_fail", "x other.service: Failed to start")
    assert a == b and a != c, (a, b, c)
    # 調査質問には検知した実ログ行が入り、対象外サービスの推測を禁じる
    q = detection_question("service_fail", "原因を調べて",
                           "systemd[1]: myapp.service: Failed to start", "/var/log/syslog")
    assert "myapp.service" in q and "app-api" not in q and "推測" in q, q
    print("ok: service_fail検知（正常終了で誤発火しない/署名/根拠行）")

    # 再検知クールダウン既定は6時間（既知の壊れたサービスの連発防止）
    assert COOLDOWN_SEC == 6 * 3600, COOLDOWN_SEC
    assert detection_label(
        "service_fail", "systemd[1]: sora-ai.service: Failed") == "sora-ai.service"
    assert detection_label("oom", "Out of memory") == "oom"
    print("ok: 再検知クールダウン既定6時間 / 検知ラベル")

    # user service: systemd[1558] は user manager。質問にもヒントが入る
    user_line = ("Dec 24 21:26:34 host systemd[1558]: "
                 "asra-memory-watch.service: Main process exited, "
                 "code=exited, status=1/FAILURE")
    assert is_user_service_line(user_line)
    assert not is_user_service_line(
        "systemd[1]: sora-ai.service: Main process exited, status=200/CHDIR")
    q = detection_question("service_fail", "原因を調べて", user_line,
                           "/var/log/syslog")
    assert "--user" in q and "asra-memory-watch.service" in q, q
    print("ok: user service 行の判定と調査ヒント")

    # journal_tail / service_status: システム側で見つからなければ --user も見る
    def with_run_raw(handler, fn):
        orig = tools._run_raw
        tools._run_raw = handler
        try:
            return fn()
        finally:
            tools._run_raw = orig

    def journal_handler(argv, timeout=10):
        if "--user" in argv:
            return ("2026-12-24T21:26:34+09:00 host python[9]: boom\n", True)
        return ("-- No entries --\n", True)

    result = with_run_raw(
        journal_handler, lambda: journal_tail("asra-memory-watch.service"))
    assert "user journal" in result and "boom" in result, result
    result = with_run_raw(
        lambda argv, timeout=10: ("-- No entries --\n", True),
        lambda: journal_tail("nope.service"))
    assert "system / --user どちらにもありません" in result, result
    # システム側にあればそちらを返す（--user は見に行かない）
    calls = []

    def journal_system(argv, timeout=10):
        calls.append(argv)
        return ("2026-12-24T21:25:06+09:00 host systemd[1]: failed\n", True)

    result = with_run_raw(
        journal_system, lambda: journal_tail("sora-ai.service"))
    assert "system journal" in result and len(calls) == 1, (result, calls)
    print("ok: journal_tail は --user 側も見る")

    def status_handler(argv, timeout=10):
        if "--user" in argv:
            return ("● asra-memory-watch.service - watch\n"
                    "   Active: failed (Result: exit-code)\n", False)
        return ("Unit asra-memory-watch.service could not be found.\n", False)

    result = with_run_raw(
        status_handler, lambda: service_status("asra-memory-watch.service"))
    assert "user service" in result and "Active: failed" in result, result
    # システム側で failed（非0終了でも出力あり）なら --user は見ない
    calls = []

    def status_system(argv, timeout=10):
        calls.append(argv)
        return ("● sora-ai.service\n   Active: failed (Result: exit-code)\n"
                "   Main PID: 123 (code=exited, status=200/CHDIR)\n", False)

    result = with_run_raw(
        status_system, lambda: service_status("sora-ai.service"))
    assert "system service" in result and "200/CHDIR" in result, result
    assert len(calls) == 1, calls
    result = with_run_raw(
        lambda argv, timeout=10: ("Unit nope.service could not be found.\n",
                                  False),
        lambda: service_status("nope.service"))
    assert "system / --user どちらにもありません" in result, result
    print("ok: service_status は --user 側も見る")

    # メモリ自己防衛: 匿名メモリ上限超えで再起動、調査中は待つ、緊急時は即再起動
    app.config = {"model_kind": "q4"}
    app._llama_pids = lambda: [99999]
    restarted = []
    app._restart_llama = lambda kind: restarted.append(kind) or (True, "")
    app._mem_available_ratio = staticmethod(lambda *a, **k: 0.5)
    app._rss_anon_mb = staticmethod(lambda pid, *a, **k: 4000)  # 上限3072超え
    assert app._memory_guard(now=100000.0) is True
    time.sleep(0.3)
    assert restarted == ["q4"], restarted
    # クールダウン中は再起動しない
    assert app._memory_guard(now=100100.0) is False
    # 調査中は（緊急でなければ）待つ
    app._last_llama_restart = 0.0
    app.jobs["busy"] = {"id": "busy", "status": "running",
                        "trigger": "manual", "question": "x", "steps": [],
                        "created": "00:00:00", "created_at": 0}
    assert app._memory_guard(now=200000.0) is False
    # ホスト空きが危険水準なら調査中でも再起動
    app._mem_available_ratio = staticmethod(lambda *a, **k: 0.01)
    assert app._memory_guard(now=200100.0) is True
    time.sleep(0.3)
    assert restarted == ["q4", "q4"], restarted
    # 匿名メモリが上限内なら何もしない（総RSSが高くても: mmapページ分）
    app._last_llama_restart = 0.0
    app._rss_anon_mb = staticmethod(lambda pid, *a, **k: 2411)
    app._mem_available_ratio = staticmethod(lambda *a, **k: 0.5)
    del app.jobs["busy"]
    assert app._memory_guard(now=300000.0) is False
    # 匿名メモリが読めなければ総RSSでは判定しない（誤再起動防止）
    app._rss_anon_mb = staticmethod(lambda pid, *a, **k: None)
    assert app._memory_guard(now=300100.0) is False
    print("ok: メモリ自己防衛（匿名メモリ上限/調査中待機/緊急再起動/クールダウン）")

    # ジョブ蓄積防止: 終了済みは上限まで間引かれる
    for i in range(webui.JOBS_MAX + 20):
        app.jobs[f"old{i}"] = {"id": f"old{i}", "status": "done",
                               "trigger": "periodic", "question": "x",
                               "steps": [], "created": "00:00:00",
                               "created_at": i}
    with app.jobs_lock:
        app._prune_jobs_locked()
    done = [j for j in app.jobs.values()
            if j["status"] not in ("queued", "running")]
    assert len(done) <= webui.JOBS_MAX, len(done)
    print("ok: 終了済みジョブは上限まで間引かれる")

    # serve.sh / install.sh のメモリ上限設定が入っている
    here = os.path.dirname(os.path.abspath(__file__))
    serve = open(os.path.join(here, "serve.sh"), encoding="utf-8").read()
    for needle in ("-c \"$CTX\"", "ASRA_CTX:-4096", "--parallel 1",
                   "--cache-ram 0", "MemoryMax=", "MemorySwapMax=0",
                   "oom_score_adj"):
        assert needle in serve, needle
    assert "-c 8192" not in serve and '-t "$(nproc)"' not in serve
    install = open(os.path.join(here, "..", "install.sh"),
                   encoding="utf-8").read()
    assert "MemoryMax=$UNIT_MEM_MAX" in install
    assert "MemorySwapMax=0" in install and "OOMScoreAdjust=500" in install
    print("ok: serve.sh/install.sh にメモリ上限（ctx4096/parallel1/cache-ram0/"
          "MemoryMax/swap0）")

    # 調査処理数の上限: 実行1+待ち3まで。超えた手動質問は受け付けない
    app2 = webui.App()
    jobs = [app2.start_job("manual", f"質問{i}") for i in range(4)]
    assert all(jobs), jobs
    assert app2.start_job("manual", "5件目") is None
    ok, reason = app2.job_admission("manual")
    assert not ok and "上限" in reason, reason
    for j in jobs:
        app2.cancel_job(j["id"])
    time.sleep(0.3)
    print("ok: 調査キュー上限（実行1+待ち3、超えたら受け付けない）")

    # 自動調査の上限と検知集中の間引き。手動の枠は残る
    app3 = webui.App()
    auto1 = app3.start_job("service_fail", "自動1")
    auto2 = app3.start_job("oom", "自動2")
    assert auto1 and auto2
    assert app3.start_job("disk_full", "自動3") is None
    manual = app3.start_job("manual", "手動は入る")
    assert manual, "自動調査で手動の枠を塞がない"
    for j in (auto1, auto2, manual):
        app3.cancel_job(j["id"])
    time.sleep(0.3)
    # 直近10分に自動調査を上限まで開始していたら間引く
    now = time.time()
    for _ in range(webui.DETECTION_BURST_MAX):
        app3._auto_job_starts.append(now)
    ok, reason = app3.job_admission("service_fail", now=now)
    assert not ok and "集中" in reason, reason
    ok, _ = app3.job_admission("manual", now=now)
    assert ok, "間引き中でも手動は受け付ける"
    print("ok: 自動調査上限/検知集中の間引き（手動枠は確保）")

    # 優先度: 待ち行列では手動 > 検知 > 定期チェック
    app4 = webui.App()
    first = app4.start_job("manual", "実行中")
    for _ in range(50):
        if first["status"] == "running":
            break
        time.sleep(0.1)
    periodic = app4.start_job("periodic", "定期")
    detection = app4.start_job("service_fail", "検知")
    manual2 = app4.start_job("manual", "手動2")
    assert periodic and detection and manual2
    app4.cancel_job(first["id"])
    for _ in range(50):
        if manual2["status"] == "running":
            break
        time.sleep(0.1)
    assert manual2["status"] == "running", \
        (manual2["status"], detection["status"], periodic["status"])
    for j in (periodic, detection, manual2):
        app4.cancel_job(j["id"])
    time.sleep(0.3)
    print("ok: 調査の優先度（手動 > 検知 > 定期）")

    # 間引いた検知は隠さず、まとめて通知する
    app3.note_suppressed_detection(
        "service_fail:a.service", "a.service", "service_fail",
        "検知が集中しているため", now=now)
    app3.note_suppressed_detection(
        "oom:b.service", "b.service", "oom",
        "検知が集中しているため", now=now)
    assert app3._flush_suppressed_summary(now=now) is False  # まとめ待ち
    assert app3._flush_suppressed_summary(
        now=now + webui.SUPPRESSED_SUMMARY_DELAY_SEC + 1) is True
    texts = [m.get("text") or "" for m in app3.chat_view()]
    assert any("2件の自動調査を間引きました" in t and "a.service" in t
               for t in texts), texts
    assert app3._suppressed_total == 2
    print("ok: 間引いた検知のまとめ通知")

    # モデル再起動ループ対策: 連続失敗でバックオフ→ブレーカー開放→通知
    app5 = webui.App()
    app5.config = {"model_kind": "q4"}
    notice = None
    for i in range(webui.LLAMA_RESTART_MAX_FAILURES):
        notice = app5._record_llama_restart_result(
            False, "起動直後に終了", "テスト", now=1000.0 + i)
    assert notice and "自動再起動を" in notice and "止めます" in notice, notice
    st = app5.llama_restart_state(now=1010.0)
    assert st["breaker_open"] and st["failures"] == \
        webui.LLAMA_RESTART_MAX_FAILURES, st
    started, _ = app5._request_llama_restart("q4", "テスト", now=1010.0)
    assert started is False, "ブレーカー開放中は自動再起動しない"
    assert "止めています" in app5._llama_restart_note(now=1010.0)
    # 成功したら失敗カウントとブレーカーが戻る
    app5._record_llama_restart_result(True, "", "テスト", now=2000.0)
    st = app5.llama_restart_state(now=2000.0)
    assert not st["breaker_open"] and st["failures"] == 0, st
    # バックオフ: 1回失敗直後は再試行しない
    app5._record_llama_restart_result(False, "x", "テスト", now=3000.0)
    started, _ = app5._request_llama_restart("q4", "テスト", now=3001.0)
    assert started is False
    print("ok: 再起動バックオフ/サーキットブレーカー/復旧でリセット")

    # モデル監督: 落ち続けたら猶予後に自動再起動、調査中は待つ
    model_tmp = tempfile.mkdtemp(prefix="asra-model-test-")
    with open(os.path.join(
            model_tmp, webui.MODELS["q4"]["file"]), "wb") as f:
        f.write(b"fake")
    orig_model_dir = webui.MODEL_DIR
    webui.MODEL_DIR = model_tmp
    try:
        app6 = webui.App()
        app6.config = {"model_kind": "q4"}
        app6.model_health = lambda: False
        restarted6 = []
        app6._restart_llama = \
            lambda kind: restarted6.append(kind) or (True, "")
        assert app6._model_supervisor(now=10000.0) is False  # 猶予開始
        assert app6._model_supervisor(now=10030.0) is False  # 猶予中
        app6.jobs["busy"] = {"id": "busy", "status": "running",
                             "trigger": "manual", "question": "x",
                             "steps": [], "created": "00:00:00",
                             "created_at": 0}
        assert app6._model_supervisor(now=10100.0) is False  # 調査中は待つ
        del app6.jobs["busy"]
        assert app6._model_supervisor(now=10101.0) is True
        time.sleep(0.3)
        assert restarted6 == ["q4"], restarted6
    finally:
        webui.MODEL_DIR = orig_model_dir
    print("ok: モデル監督（猶予/調査中待機/異常終了で自動再起動）")

    # リソース表示用データ（CPU/メモリ/キュー/再起動状態）
    res = app6.resources()
    for key in ("host_cpu_percent", "mem_total_mb", "mem_available_mb",
                "swap_used_mb", "llama", "webui", "jobs",
                "suppressed_total", "llama_restart", "uptime_sec"):
        assert key in res, (key, res)
    assert res["jobs"]["running_max"] == webui.JOB_RUNNING_MAX
    assert res["jobs"]["queue_max"] == webui.JOB_QUEUE_MAX
    assert res["webui"]["rss_mb"] and res["webui"]["rss_mb"] > 0, res
    time.sleep(0.6)
    res2 = app6.resources()
    assert res2["host_cpu_percent"] is not None, res2
    print("ok: リソース計測（CPU/メモリ/swap/キュー）")

    # soak_test: /proc 解析と短時間ドライランでCSVが書ける
    import csv as csv_mod
    import subprocess
    import soak_test
    meminfo = os.path.join(tmp, "meminfo")
    with open(meminfo, "w") as f:
        f.write("MemTotal:       16384000 kB\n"
                "MemAvailable:    8192000 kB\n"
                "SwapTotal:       2097152 kB\n"
                "SwapFree:        1048576 kB\n")
    vals = soak_test.read_meminfo_mb(meminfo)
    assert vals["MemTotal"] == 16000 and vals["SwapFree"] == 1024, vals
    assert soak_test.cpu_percent((1000, 500), (2000, 750), 10, True) == 75.0
    soak_csv = os.path.join(tmp, "soak.csv")
    out = subprocess.run(
        [sys.executable, os.path.join(here, "soak_test.py"),
         "--dry-run", "--out", soak_csv,
         "--llama-url", "http://127.0.0.1:9",
         "--webui-url", ""],
        capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, (out.stdout, out.stderr)
    with open(soak_csv, encoding="utf-8") as f:
        rows = list(csv_mod.DictReader(f))
    assert len(rows) >= 2, rows
    for key in ("timestamp_iso", "mem_available_mb", "swap_used_mb",
                "llama_rss_mb", "llama_health", "inference_tok_per_sec"):
        assert key in rows[0], rows[0]
    assert rows[0]["llama_health"] == "ng", rows[0]  # 落ちていても記録する
    print("ok: soak_test（解析/ドライランCSV/異常時も記録）")

    # systemd/start.sh の再起動ループ上限
    assert "StartLimitBurst=5" in install and "RestartSec=30" in install
    start_sh = open(os.path.join(here, "start.sh"), encoding="utf-8").read()
    assert "RESTART_DELAYS=(5 15 30 60 120)" in start_sh
    assert "再起動を止めます" in start_sh
    print("ok: systemd/start.sh に再起動回数・間隔の上限")

    print("\nALL PASS")


if __name__ == "__main__":
    main()
