"""常駐監視デーモン試作。

- ログファイルを tail し、異常パターンの出現頻度でトリガーを引く（ルールベース一次検知）。
- トリガー時にモデル調査（agent.investigate）を実行し、reports/ に JSON+Markdown を保存。
- 同一パターンはクールダウン中は再調査しない（通知スパム防止）。
- 修正は一切実行しない。報告の【提案（要承認）】を人間が承認して初めて人が実施する。

使い方:
  python3 watcher.py --demo                 # 疑似ログ+疑似ホストでデモ（GGUF必須）
  python3 watcher.py --log /var/log/app.log # 実ログ監視
  python3 watcher.py --ask "ログインできない人がいる"  # 単発調査
"""
import argparse
import json
import os
import re
import time
from collections import deque
from datetime import datetime

from agent import LlamaClient, investigate
from tools import ToolBox

HERE = os.path.dirname(os.path.abspath(__file__))
REPORTS = os.path.join(HERE, "reports")

# 一次検知パターン: (名前, 正規表現, 閾値回数, 窓秒, 調査質問テンプレート)
PATTERNS = [
    ("http_5xx", re.compile(r'" 5\d\d '), 5, 60, "5xxエラーが頻発している。原因を調べて"),
    ("upstream", re.compile(r"upstream.*(timed out|refused|prematurely closed)", re.I), 3, 60,
     "nginxのupstreamエラーが出ている。原因を調べて"),
    ("oom", re.compile(r"Out of memory|oom-kill|Killed process", re.I), 1, 60,
     "OOMが発生した。原因と影響を調べて"),
    ("disk_full", re.compile(r"No space left on device", re.I), 1, 60,
     "ディスク容量不足のエラーが出ている。調べて"),
    ("ssh_fail", re.compile(r"Failed password"), 10, 60,
     "SSH認証失敗が多発している。攻撃か誤操作か調べて"),
    ("service_fail", re.compile(r"Failed to start|entered failed state|Main process exited", re.I), 1, 60,
     "サービスが失敗している。原因を調べて"),
    ("cert", re.compile(r"certificate (has expired|verify failed)", re.I), 1, 60,
     "証明書エラーが出ている。調べて"),
    ("error_burst", re.compile(r"\b(ERROR|FATAL|CRITICAL)\b"), 10, 60,
     "エラーログが急増している。原因を調べて"),
]
COOLDOWN_SEC = 600


def save_report(trigger, question, judgement, report, tool_calls):
    os.makedirs(REPORTS, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = os.path.join(REPORTS, f"{ts}-{trigger}")
    payload = {"time": ts, "trigger": trigger, "question": question,
               "judgement": judgement, "report": report, "tool_calls": tool_calls}
    with open(base + ".json", "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
    with open(base + ".md", "w", encoding="utf-8") as f:
        f.write(f"# 調査報告 {ts}（トリガー: {trigger}）\n\n質問: {question}\n\n{report}\n")
    return base + ".md"


def run_investigation(client, toolbox, trigger, question):
    print(f"=== 調査開始 [{trigger}] {question}")
    judgement, report, _ = investigate(client, toolbox, question)
    path = save_report(trigger, question, judgement, report, toolbox.calls)
    print(report)
    print(f"=== 判定: {judgement} / 報告保存: {path}")
    return judgement, report


def watch(client, toolbox, log_paths, poll=1.0, duration=None, stop_after_first=False):
    """ログを tail して一次検知→調査。duration 秒で終了（デモ用）。"""
    files = {}
    for p in log_paths:
        f = open(p, encoding="utf-8", errors="replace")
        f.seek(0, os.SEEK_END)
        files[p] = f
    hits = {name: deque() for name, *_ in PATTERNS}
    last_fired = {}
    start = time.time()
    print(f"監視開始: {log_paths}")
    while duration is None or time.time() - start < duration:
        for p, f in files.items():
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
                        run_investigation(client, toolbox, name, question)
                        if stop_after_first:
                            print("監視終了（デモ: 1件調査完了）", flush=True)
                            return
        time.sleep(poll)
    print("監視終了")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--demo", action="store_true", help="疑似ログ+疑似ホストでデモ")
    ap.add_argument("--log", action="append", default=[], help="監視するログファイル")
    ap.add_argument("--ask", help="単発の調査質問")
    ap.add_argument("--server", default="http://127.0.0.1:8080", help="llama-server URL")
    args = ap.parse_args()

    client = LlamaClient(args.server)
    if not client.health():
        raise SystemExit(f"llama-server に接続できません: {args.server}（先に serve.sh で起動）")

    if args.demo:
        import demo_scenario
        toolbox = ToolBox(fixtures=demo_scenario.FIXTURES)
        log_path = demo_scenario.write_demo_log()
        # デモは生成済みログを先頭から読むため、watch の seek を回避して直接走査
        import threading
        t = threading.Thread(target=watch, args=(client, toolbox, [log_path]),
                             kwargs={"duration": 1800, "stop_after_first": True}, daemon=True)
        t.start()
        time.sleep(1.5)
        demo_scenario.append_incident(log_path)
        t.join(timeout=1800)
    elif args.ask:
        run_investigation(client, ToolBox(), "manual", args.ask)
    elif args.log:
        watch(client, ToolBox(), args.log)
    else:
        ap.print_help()


if __name__ == "__main__":
    main()
