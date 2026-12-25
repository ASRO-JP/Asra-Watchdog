#!/usr/bin/env python3
"""webui.py のスモークテスト（モデル不要部分）。使い方: python3 test_webui.py"""
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = 18765
BASE = f"http://127.0.0.1:{PORT}"


def req(path, data=None, cookie=None, csrf=None, ui=True, base=BASE):
    headers = {"Content-Type": "application/json"}
    if ui:
        headers["X-Asra-UI"] = "1"
    if cookie:
        headers["Cookie"] = cookie
    if csrf:
        headers["X-CSRF-Token"] = csrf
    body = json.dumps(data).encode() if data is not None else None
    r = urllib.request.Request(base + path, data=body, headers=headers,
                               method="POST" if data is not None else "GET")
    try:
        with urllib.request.urlopen(r, timeout=10) as resp:
            return resp.status, json.load(resp), resp.headers.get("Set-Cookie")
    except urllib.error.HTTPError as e:
        return e.code, json.load(e), e.headers.get("Set-Cookie")


def main():
    tmp = tempfile.mkdtemp(prefix="asra-webui-test-")
    model_dir = os.path.join(tmp, "model")
    os.makedirs(model_dir)
    for name in ("asra-log-investigator-v3-Q4_K_M.gguf",
                 "asra-log-investigator-v3-Q8_0.gguf"):
        with open(os.path.join(model_dir, name), "wb") as f:
            f.write(b"fake-gguf")
    env = dict(os.environ, ASRA_CONFIG=os.path.join(tmp, "config.json"),
               ASRA_MODEL_DIR=model_dir)
    proc = subprocess.Popen(
        [sys.executable, os.path.join(HERE, "webui.py"), "--demo", "--port", str(PORT)],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        for _ in range(50):
            try:
                code, state, _ = req("/api/state")
                break
            except Exception:
                time.sleep(0.2)
        assert state["setup_done"] is False, state
        print("ok: 初回はセットアップ未完了状態")

        # LAN公開はパスワード必須
        code, d, _ = req("/api/setup", {"bind": "lan", "port": PORT, "password": ""})
        assert code == 400, (code, d)
        print("ok: LAN公開はパスワード無しで拒否")

        # セットアップ（LAN + パスワード、ポートは同じにして再bind確認）
        code, d, cookie = req("/api/setup", {
            "bind": "lan", "port": PORT, "password": "testpass1",
            "demo": True, "watch_logs": []})
        assert code == 200 and d["ok"], (code, d)
        assert cookie and "HttpOnly" in cookie
        cookie = cookie.split(";")[0]
        time.sleep(1.5)  # 再bind待ち
        print("ok: セットアップ完了 + セッション発行")

        # 二重セットアップ拒否
        code, d, _ = req("/api/setup", {"bind": "local", "port": PORT})
        assert code == 409, (code, d)
        print("ok: 二重セットアップ拒否")

        # 未認証は弾く
        code, d, _ = req("/api/reports")
        assert code == 401, (code, d)
        # 誤パスワード
        code, d, _ = req("/api/login", {"password": "wrong"})
        assert code == 401, (code, d)
        # 正パスワード
        code, d, cookie2 = req("/api/login", {"password": "testpass1"})
        assert code == 200, (code, d)
        cookie = cookie2.split(";")[0]
        code, state, _ = req("/api/state", cookie=cookie)
        assert state["authed"] and state["bind"] == "lan" and state["demo"], state
        csrf = state["csrf"]
        print("ok: 認証（未認証401 / 誤PW401 / 正PWで入れる）")

        # CSRF無しPOST拒否
        code, d, _ = req("/api/watch", {"action": "stop"}, cookie=cookie)
        assert code == 403, (code, d)
        print("ok: CSRFトークン無しPOST拒否")

        # 報告一覧・パストラバーサル拒否
        code, d, _ = req("/api/reports", cookie=cookie)
        assert code == 200 and "reports" in d, (code, d)
        code, d, _ = req("/api/report?name=../../config.json", cookie=cookie)
        assert code == 404, (code, d)
        print("ok: 報告一覧 / パストラバーサル拒否")

        # 設定保存
        code, d, _ = req("/api/settings", {"watch_logs": ["/var/log/nginx/access.log"]},
                         cookie=cookie, csrf=csrf)
        assert code == 200, (code, d)
        # パスワードが平文で保存されていない
        with open(env["ASRA_CONFIG"], encoding="utf-8") as f:
            assert "testpass1" not in f.read()
        print("ok: 設定保存 / パスワードはハッシュ保存")

        # 定期チェック/通知/深掘り/常駐の設定が保存され state に出る
        code, d, _ = req("/api/settings",
                         {"check_interval_min": 5, "report_mode": "always",
                          "deep_dive": False, "daemon": True},
                         cookie=cookie, csrf=csrf)
        assert code == 200, (code, d)
        code, state, _ = req("/api/state", cookie=cookie)
        assert state["check_interval_min"] == 5, state
        assert state["report_mode"] == "always", state
        assert state["deep_dive"] is False, state
        assert state["daemon"] is True, state
        with open(env["ASRA_CONFIG"], encoding="utf-8") as f:
            saved = json.load(f)
        assert saved["check_interval_min"] == 5 and saved["deep_dive"] is False
        # 不正な間隔/通知モードは拒否
        code, d, _ = req("/api/settings", {"check_interval_min": 7},
                         cookie=cookie, csrf=csrf)
        assert code == 400, (code, d)
        code, d, _ = req("/api/settings", {"report_mode": "sometimes"},
                         cookie=cookie, csrf=csrf)
        assert code == 400, (code, d)
        print("ok: 定期チェック/通知/深掘り/常駐の設定保存と検証")

        # 再検知クールダウン: 既定6時間、設定で変更可、不正値は拒否
        code, state, _ = req("/api/state", cookie=cookie)
        assert state["detection_cooldown_min"] == 360, state
        assert state["ignored_detections"] == [], state
        code, d, _ = req("/api/settings", {"detection_cooldown_min": 60},
                         cookie=cookie, csrf=csrf)
        assert code == 200, (code, d)
        code, state, _ = req("/api/state", cookie=cookie)
        assert state["detection_cooldown_min"] == 60, state
        with open(env["ASRA_CONFIG"], encoding="utf-8") as f:
            assert json.load(f)["detection_cooldown_min"] == 60
        code, d, _ = req("/api/settings", {"detection_cooldown_min": 30},
                         cookie=cookie, csrf=csrf)
        assert code == 400, (code, d)
        print("ok: 再検知クールダウン（既定6時間/変更可/不正値拒否）")

        # モデル切替（DL済みならサイトから切り替えられ config に残る）
        code, d, _ = req("/api/model-status", cookie=cookie)
        assert code == 200 and d["models"]["q8"]["ready"], (code, d)
        code, d, _ = req("/api/model", {"model_kind": "q9"},
                         cookie=cookie, csrf=csrf)
        assert code == 400, (code, d)
        code, d, _ = req("/api/model", {"model_kind": "q8"},
                         cookie=cookie, csrf=csrf)
        assert code == 200 and d["model_kind"] == "q8", (code, d)
        with open(env["ASRA_CONFIG"], encoding="utf-8") as f:
            assert json.load(f)["model_kind"] == "q8"
        print("ok: サイトからモデル切替（Q4→Q8、config保持）")

        # 挨拶は調査せず定型返信（ジョブを作らない）
        code, d, _ = req("/api/ask", {"question": "こんにちは"},
                         cookie=cookie, csrf=csrf)
        assert code == 200 and d.get("reply") and "job_id" not in d, (code, d)
        code, d, _ = req("/api/ask", {"question": "ありがとう"},
                         cookie=cookie, csrf=csrf)
        assert code == 200 and d.get("reply"), (code, d)
        # 調査系質問はジョブになる
        code, d, _ = req("/api/ask", {"question": "ディスク容量は大丈夫？"},
                         cookie=cookie, csrf=csrf)
        assert code == 200 and d.get("job_id"), (code, d)
        print("ok: 挨拶は定型返信 / 調査系はジョブ")

        # 停止ボタン: ページにあり、存在しない/完了済みジョブは ok:false
        with urllib.request.urlopen(BASE + "/", timeout=10) as resp:
            page = resp.read().decode("utf-8")
        assert "data-cancel" in page and "■ 停止" in page
        assert "/api/job/cancel" in page
        # スマホでスクロールできること: チャット/他タブ/セットアップの各領域
        assert "#chatlog{flex:1 1 auto;overflow-y:auto" in page
        assert "-webkit-overflow-scrolling:touch;touch-action:pan-y" in page
        assert "#tabbody.scrollable{overflow-y:auto" in page
        assert 'classList.toggle("scrollable",tab!=="chat")' in page
        # 読み込み中で固まらない: fetchタイムアウト+失敗時のエラー/再試行/自動再試行
        assert "AbortController" in page and "タイムアウト" in page
        assert "bootRetry" in page and "今すぐ再試行" in page
        assert "chat-retry" in page and "data-load-error" in page
        assert "自動で再試行中" in page
        # 検知ごとの「無視する」ボタンと設定タブの解除/間隔
        assert "data-ignore" in page and "無視する" in page
        assert "/api/detection/ignore" in page
        assert "data-unignore" in page and "解除する" in page
        assert 'id="cooldown"' in page and "6時間（おすすめ）" in page
        # リソース表示（CPU/メモリ/キュー/再起動状態）と5秒更新
        assert "resourcesHtml" in page and "リソース（安定性確認）" in page
        assert "調査キュー" in page and "モデル再起動" in page
        assert "statusPoll" in page
        # 認証済み state にリソースが入り、未認証には出ない
        code, state, _ = req("/api/state", cookie=cookie)
        assert state["resources"], state
        for key in ("host_cpu_percent", "mem_available_mb", "swap_used_mb",
                    "llama", "webui", "jobs", "llama_restart"):
            assert key in state["resources"], state["resources"]
        assert state["resources"]["jobs"]["queue_max"] == 3, state
        code, state, _ = req("/api/state")
        assert state["resources"] is None, state
        print("ok: リソース表示（認証後のみ/CPU・メモリ/キュー）")
        code, d, _ = req("/api/job/cancel", {"job_id": "no-such-job"},
                         cookie=cookie, csrf=csrf)
        assert code == 200 and d["ok"] is False, (code, d)
        # CSRF無しでは止められない
        code, d, _ = req("/api/job/cancel", {"job_id": "x"}, cookie=cookie)
        assert code == 403, (code, d)
        print("ok: 停止ボタン / 停止API")

        # 監視ログが使えない状態で開始 → 400でなく案内メッセージ+候補
        # （--demo 上書きのため未設定だとデモログにフォールバックするので、
        #   存在しないパスで同じ案内経路を通す）
        req("/api/settings", {"watch_logs": ["/nonexistent/nope.log"]},
            cookie=cookie, csrf=csrf)
        code, d, _ = req("/api/watch", {"action": "start"},
                         cookie=cookie, csrf=csrf)
        assert code == 200 and d["ok"] is False and "設定" in d["message"], (code, d)
        assert "suggestions" in d, d
        req("/api/settings", {"watch_logs": []}, cookie=cookie, csrf=csrf)
        # 未設定ならデモログへ自動フォールバックせず、監視も始まらない
        code, d, _ = req("/api/watch", {"action": "start"},
                         cookie=cookie, csrf=csrf)
        assert code == 200 and d["ok"] is False, (code, d)
        code, state, _ = req("/api/state", cookie=cookie)
        assert state["watcher_running"] is False, state
        # デモログは通常の監視対象として保存されない
        demo_log = os.path.join(HERE, "demo", "access.log")
        req("/api/settings", {"watch_logs": [demo_log]},
            cookie=cookie, csrf=csrf)
        code, state, _ = req("/api/state", cookie=cookie)
        assert state["watch_logs"] == [], state
        print("ok: 監視ログ未設定は案内メッセージ（HTTP 400にしない）")
        print("ok: 未設定でデモ検知しない / デモログは監視対象に保存されない")

        # チャット履歴がサーバー側に残る（サイトを閉じて開き直しても復元）
        code, d, _ = req("/api/chat", cookie=cookie)
        assert code == 200, (code, d)
        texts = [m.get("text") for m in d["messages"]]
        assert "こんにちは" in texts and "ディスク容量は大丈夫？" in texts, texts
        assert any(m["role"] == "assistant" and m.get("status") in
                   ("queued", "running", "done", "error")
                   for m in d["messages"]), d["messages"]
        assert "active_jobs" in d, d
        # 履歴クリア（進行中は残る）
        code, d, _ = req("/api/chat/clear", {}, cookie=cookie, csrf=csrf)
        assert code == 200 and d["ok"], (code, d)
        code, d, _ = req("/api/chat", cookie=cookie)
        assert all(m.get("status") in ("queued", "running")
                   for m in d["messages"] if m["role"] == "assistant"), d
        assert not any(m.get("text") == "こんにちは" for m in d["messages"]), d
        print("ok: チャット履歴の保存・復元・クリア")

        # デモ注入（モデル未起動でも検知イベントは積まれる）
        code, d, _ = req("/api/demo/inject", {}, cookie=cookie, csrf=csrf)
        assert code == 200, (code, d)
        time.sleep(3)
        code, d, _ = req("/api/reports", cookie=cookie)
        assert any(e["trigger"] == "http_5xx" for e in d["events"]), d["events"]
        print("ok: デモ注入 → http_5xx 検知イベント")
        # 同じ検知を繰り返し注入してもクールダウンで重複しない（永続化も確認）
        req("/api/demo/inject", {}, cookie=cookie, csrf=csrf)
        time.sleep(3)
        code, d, _ = req("/api/reports", cookie=cookie)
        assert sum(e["trigger"] == "http_5xx" for e in d["events"]) == 1, d["events"]
        with open(os.path.join(tmp, "watch_state.json"), encoding="utf-8") as f:
            assert any(k.startswith("http_5xx:")
                       for k in json.load(f)["last_fired"])
        print("ok: 同じ検知の繰り返し抑制（永続クールダウン）")

        # ---- 通常モード（デモでない）実ログ監視
        base2 = "http://127.0.0.1:18766"
        log2 = os.path.join(tmp, "app.log")
        with open(log2, "w", encoding="utf-8") as f:
            f.write("start\n")
        env2 = dict(env, ASRA_CONFIG=os.path.join(tmp, "config2.json"),
                    ASRA_CHAT=os.path.join(tmp, "chat2.json"),
                    ASRA_WATCH_STATE=os.path.join(tmp, "watch_state2.json"))
        proc2 = subprocess.Popen(
            [sys.executable, os.path.join(HERE, "webui.py"), "--port", "18766"],
            env=env2, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        try:
            for _ in range(50):
                try:
                    code, state, _ = req("/api/state", base=base2)
                    break
                except Exception:
                    time.sleep(0.2)
            code, d, _ = req("/api/setup",
                             {"bind": "local", "port": 18766, "password": "",
                              "demo": False, "watch_logs": []}, base=base2)
            assert code == 200 and d["ok"], (code, d)
            time.sleep(1.0)
            req("/api/settings", {"deep_dive": False, "check_interval_min": 0},
                base=base2)
            # 無視リストに入れたサービスは、クールダウンと関係なく検知しない
            code, d, _ = req("/api/detection/ignore",
                             {"signature": "service_fail:noisy.service",
                              "label": "noisy.service",
                              "trigger": "service_fail"}, base=base2)
            assert code == 200 and d["ok"], (code, d)
            code, state, _ = req("/api/state", base=base2)
            assert [i["label"] for i in state["ignored_detections"]] == \
                ["noisy.service"], state
            with open(env2["ASRA_CONFIG"], encoding="utf-8") as f:
                assert json.load(f)["ignored_detections"][0]["signature"] == \
                    "service_fail:noisy.service"
            # 未設定では監視開始できず検知もしない
            code, d, _ = req("/api/watch", {"action": "start"}, base=base2)
            assert d["ok"] is False, (code, d)
            code, d, _ = req("/api/watch", {"action": "start", "logs": [log2]},
                             base=base2)
            assert d["ok"], (code, d)
            time.sleep(0.7)
            with open(log2, "a", encoding="utf-8") as f:
                f.write("systemd[1]: cron.service: Main process exited, "
                        "code=exited, status=0/SUCCESS\n")
                # 無視済みサービスが本当に失敗しても検知しない
                f.write("systemd[1]: noisy.service: Failed to start.\n")
                # user service の失敗行も検知する（systemd[1558]）
                f.write("systemd[1558]: userapp.service: Main process "
                        "exited, code=exited, status=1/FAILURE\n")
            time.sleep(1.5)
            code, d, _ = req("/api/reports", base=base2)
            # 正常終了と無視済みは検知せず、user service だけ検知する
            assert len(d["events"]) == 1, d["events"]
            assert d["events"][0]["label"] == "userapp.service", d["events"]
            assert "--user" in d["events"][0]["question"], d["events"]
            with open(log2, "a", encoding="utf-8") as f:
                f.write("systemd[1]: myapp.service: Main process exited, "
                        "code=killed, status=9/KILL\n")
            time.sleep(1.5)
            code, d, _ = req("/api/reports", base=base2)
            assert len(d["events"]) == 2, d["events"]
            assert "myapp.service" in d["events"][0]["question"]
            assert "app-api" not in d["events"][0]["question"]
            # 検知メッセージには無視ボタン用の情報が付き、message_id で無視できる
            code, d, _ = req("/api/chat", base=base2)
            det = [m for m in d["messages"]
                   if m.get("detection_label") == "myapp.service"]
            assert det and det[0]["detection_signature"] == \
                "service_fail:myapp.service", d["messages"]
            assert det[0]["detection_ignored"] is False, det
            code, d, _ = req("/api/detection/ignore",
                             {"message_id": det[0]["id"]}, base=base2)
            assert code == 200 and d["ok"], (code, d)
            code, d, _ = req("/api/chat", base=base2)
            det = [m for m in d["messages"]
                   if m.get("detection_label") == "myapp.service"]
            assert det[0]["detection_ignored"] is True, det
            # 設定タブ相当の解除もできる（解除後もクールダウン中は再検知しない）
            code, d, _ = req("/api/detection/unignore",
                             {"signature": "service_fail:myapp.service"},
                             base=base2)
            assert code == 200 and d["ok"], (code, d)
            code, state, _ = req("/api/state", base=base2)
            assert [i["label"] for i in state["ignored_detections"]] == \
                ["noisy.service"], state
            print("ok: 検知ごとの無視（保存/表示/解除）")
            # 同じ検知の繰り返し＋監視再起動でも重複しない
            with open(log2, "a", encoding="utf-8") as f:
                f.write("systemd[1]: myapp.service: Failed with result "
                        "'signal'.\n")
            time.sleep(1.5)
            req("/api/watch", {"action": "stop"}, base=base2)
            req("/api/watch", {"action": "start", "logs": [log2]}, base=base2)
            time.sleep(0.7)
            with open(log2, "a", encoding="utf-8") as f:
                f.write("systemd[1]: myapp.service: Failed to start.\n")
            time.sleep(1.5)
            code, d, _ = req("/api/reports", base=base2)
            assert len(d["events"]) == 2, d["events"]
            # 監視対象を空にしたら即停止し、以降は検知しない
            req("/api/settings", {"watch_logs": []}, base=base2)
            code, state, _ = req("/api/state", base=base2)
            assert state["watcher_running"] is False, state
            with open(log2, "a", encoding="utf-8") as f:
                f.write("systemd[1]: other.service: Failed to start.\n")
            time.sleep(1.5)
            code, d, _ = req("/api/reports", base=base2)
            assert len(d["events"]) == 2, d["events"]
            print("ok: 通常監視（正常終了で誤発火なし/無視済みは検知しない/"
                  "user service検知/繰り返し抑制/未設定で停止）")
        finally:
            proc2.terminate()

        print("\nALL PASS")
    finally:
        proc.terminate()
        try:
            print(proc.stdout.read()[-2000:])
        except Exception:
            pass


if __name__ == "__main__":
    main()
