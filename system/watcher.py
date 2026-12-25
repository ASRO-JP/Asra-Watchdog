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
    # 「Main process exited」単体は正常終了（oneshot等）でも出るので、
    # 失敗を示す文脈がある行だけを検知する（通常監視で繰り返し誤発火しないため）
    ("service_fail", re.compile(
        r"Failed to start|entered failed state|Failed with result|"
        r"Main process exited, code=(killed|dumped|trapped|watchdog)|"
        r"Main process exited.*status=[1-9]", re.I), 1, 60,
     "サービスが失敗している。原因を調べて"),
    ("cert", re.compile(r"certificate (has expired|verify failed)", re.I), 1, 60,
     "証明書エラーが出ている。調べて"),
    ("error_burst", re.compile(r"\b(ERROR|FATAL|CRITICAL)\b"), 10, 60,
     "エラーログが急増している。原因を調べて"),
]
# 同じサービスの再検知は既定6時間あける。何十万回も再起動を繰り返す
# 既知の壊れたサービスで検知が次々積み上がらないようにするため。
# Web UI では設定（detection_cooldown_min）で変更できる。
COOLDOWN_SEC = 6 * 3600

_UNIT_RE = re.compile(r"([\w@.\-]+\.service)\b")
_SYSTEMD_PID_RE = re.compile(r"\bsystemd\[(\d+)\]:")


def detection_unit(line):
    """検知行に出ているサービス名（無ければ None）。"""
    m = _UNIT_RE.search(line or "")
    return m.group(1) if m else None


def detection_label(name, line):
    """無視ボタン/設定画面に出す名前。サービス名があればそれ。"""
    return detection_unit(line) or name


def is_user_service_line(line):
    """systemd[1558] のように PID が 1 でない = user manager の可能性。

    システムの systemd は PID 1。user service は journalctl --user /
    systemctl --user でないと見えない（tools.py が両方見る）。
    """
    m = _SYSTEMD_PID_RE.search(line or "")
    return bool(m) and m.group(1) != "1"


def detection_signature(name, line):
    """同じ検知かどうかのキー。サービス名があればそれ単位、無ければ
    時刻・数値を伏せた行内容単位（再起動をまたいだクールダウン用）。"""
    unit = detection_unit(line)
    if unit:
        return f"{name}:{unit}"
    norm = re.sub(r"\d+", "#", (line or "").strip().lower())[:200]
    return f"{name}:{norm}"


def detection_question(name, base_question, line, log_path=None):
    """検知した実際の行を根拠として調査質問に入れる。

    行が無いとモデルが学習データ由来のサービス名（app-api等）を
    勝手に調べに行くため、対象はこの行に出ているものだけに限定する。
    """
    line = (line or "").strip()[:300]
    where = f"（監視ログ: {log_path}）" if log_path else ""
    hint = ""
    if is_user_service_line(line):
        hint = ("この行は user service（systemd --user）の可能性があります。"
                "journal_tail / service_status は --user 側も自動で見るので、"
                "システム側で見つからなくても「存在しない」と断定しないでください。\n")
    return (f"{base_question}{where}\n"
            f"検知したログ行: {line}\n"
            f"{hint}"
            "この行に出ているサービス・対象だけを調べてください。"
            "行に出ていないサービス名を推測で調べないでください。")


REPORTS_MAX = 200  # 報告ファイルの保持上限（件）。古いものから消す


def _prune_reports():
    try:
        names = sorted(n for n in os.listdir(REPORTS) if n.endswith(".json"))
    except OSError:
        return
    for name in names[:-REPORTS_MAX]:
        for ext in (".json", ".md"):
            try:
                os.remove(os.path.join(REPORTS, name[:-5] + ext))
            except OSError:
                pass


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
    _prune_reports()
    return base + ".md"


def run_investigation(client, toolbox, trigger, question):
    print(f"=== 調査開始 [{trigger}] {question}")
    judgement, report, _ = investigate(client, toolbox, question)
    path = save_report(trigger, question, judgement, report, toolbox.calls)
    print(report)
    print(f"=== 判定: {judgement} / 報告保存: {path}")
    return judgement, report


# 検知集中時の間引き（CLI監視でも調査を無制限に積み上げない）。
# 調査は直列実行だが、終わった直後に次の検知が連続すると
# ホストのCPUを占有し続けるため、開始レートにも上限を置く。
BURST_WINDOW_SEC = 600
BURST_MAX = 3


def watch(client, toolbox, log_paths, poll=1.0, duration=None, stop_after_first=False,
          cooldown_sec=COOLDOWN_SEC, ignored_signatures=(),
          burst_window_sec=BURST_WINDOW_SEC, burst_max=BURST_MAX):
    """ログを tail して一次検知→調査。duration 秒で終了（デモ用）。"""
    if not log_paths:
        print("監視対象ログが未設定のため検知しません")
        return
    files = {}
    for p in log_paths:
        f = open(p, encoding="utf-8", errors="replace")
        f.seek(0, os.SEEK_END)
        files[p] = f
    hits = {name: deque() for name, *_ in PATTERNS}
    last_fired = {}
    investigation_starts = deque()  # 間引き判定用の開始時刻
    suppressed = 0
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
                    sig = detection_signature(name, line)
                    if sig in ignored_signatures:
                        dq.clear()
                        continue
                    if len(dq) >= thresh and now - last_fired.get(sig, 0) > cooldown_sec:
                        while investigation_starts and \
                                investigation_starts[0] < now - burst_window_sec:
                            investigation_starts.popleft()
                        if len(investigation_starts) >= burst_max:
                            # 間引く。黙って捨てず、件数を出して
                            # クールダウンは消費しない（落ち着けば再検知）
                            suppressed += 1
                            print(f"検知が集中しているため間引きました"
                                  f"（累計{suppressed}件）: {name} "
                                  f"{detection_label(name, line)}",
                                  flush=True)
                            dq.clear()
                            continue
                        last_fired[sig] = now
                        investigation_starts.append(now)
                        dq.clear()
                        run_investigation(
                            client, toolbox, name,
                            detection_question(name, question, line, p))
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
    ap.add_argument("--cooldown-hours", type=float, default=COOLDOWN_SEC / 3600,
                    help="同じ検知の再調査までの間隔（時間、既定6）")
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
        watch(client, ToolBox(), args.log,
              cooldown_sec=max(0, args.cooldown_hours) * 3600)
    else:
        ap.print_help()


if __name__ == "__main__":
    main()
