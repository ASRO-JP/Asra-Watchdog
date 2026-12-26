#!/usr/bin/env python3
"""長時間稼働（soak）テスト: メモリ/CPU/swap/推論速度をCSVに記録する。

見張る側（Watchdog 自身）が長時間で膨張・劣化しないかを確認するための
計測専用スクリプト。ホストや Watchdog の設定は一切変更しない
（推論プローブだけが llama-server に小さな生成を依頼する）。

使い方:
  # 24時間（既定: 60秒間隔、推論プローブは1時間に1回）
  python3 soak_test.py --hours 24 --out soak-24h.csv
  python3 soak_test.py --hours 72  --out soak-72h.csv
  python3 soak_test.py --hours 168 --out soak-168h.csv

  # 短時間ドライラン（約3秒、3サンプル、推論なし）
  python3 soak_test.py --dry-run --out /tmp/soak-dry.csv

  # 推論プローブなしで資源だけ見る / 間隔を変える
  python3 soak_test.py --hours 24 --inference-every-sec 0
  python3 soak_test.py --duration-sec 600 --interval-sec 10

注意:
  - 推論プローブは調査キューとは別に llama-server へ直接投げる。
    調査実行中だと競合して遅く見えることがある（--parallel 1）。
    既定は1時間に1回・最大32トークンの小さな生成だけ。
  - CSV は追記式。同じファイルに再実行すると続きに足される
    （ヘッダーは空ファイルの時だけ書く）。Ctrl-C で止めても
    そこまでの記録は残り、要約を表示する。
  - CPU% はサンプル間隔の差分。プロセス分はマルチスレッドで
    100% を超えることがある（コア数×100% が上限）。
"""
import argparse
import csv
import json
import os
import signal
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))

FIELDS = [
    "timestamp_iso", "elapsed_sec",
    "host_cpu_percent", "load1", "load5", "load15",
    "mem_total_mb", "mem_available_mb", "mem_available_percent",
    "swap_total_mb", "swap_used_mb",
    "webui_pid", "webui_rss_mb", "webui_cpu_percent",
    "llama_pid", "llama_rss_mb", "llama_cpu_percent",
    "llama_health", "webui_health", "active_jobs",
    "inference_latency_sec", "inference_tokens",
    "inference_tok_per_sec", "inference_error",
]


# ---------------------------------------------------------------- /proc 読み取り
def read_meminfo_mb(path="/proc/meminfo"):
    vals = {}
    try:
        with open(path) as f:
            for line in f:
                k, _, v = line.partition(":")
                if k in ("MemTotal", "MemAvailable", "SwapTotal", "SwapFree"):
                    vals[k] = int(v.split()[0]) // 1024
    except (OSError, ValueError, IndexError):
        return {}
    return vals


def host_cpu_times(path="/proc/stat"):
    """(total, idle) の累積ティック。取れなければ None。"""
    try:
        with open(path) as f:
            nums = [int(x) for x in f.readline().split()[1:]]
        idle = nums[3] + (nums[4] if len(nums) > 4 else 0)
        return sum(nums), idle
    except (OSError, ValueError, IndexError):
        return None


def proc_cpu_ticks(pid, proc_root="/proc"):
    try:
        with open(f"{proc_root}/{pid}/stat") as f:
            rest = f.read().rsplit(")", 1)[1].split()
        return int(rest[11]) + int(rest[12])  # utime + stime
    except (OSError, ValueError, IndexError):
        return None


def proc_rss_mb(pid, proc_root="/proc"):
    try:
        with open(f"{proc_root}/{pid}/status") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) // 1024
    except (OSError, ValueError, IndexError):
        return None
    return None


def pid_from_file(path):
    try:
        with open(path) as f:
            pid = int(f.read().strip())
        os.kill(pid, 0)
        return pid
    except (OSError, ValueError):
        return None


def _cmdline(pid, proc_root="/proc"):
    try:
        with open(f"{proc_root}/{pid}/cmdline", "rb") as f:
            return f.read().replace(b"\0", b" ").decode(
                "utf-8", "replace")
    except OSError:
        return ""


def resolve_webui_pid(pid, proc_root="/proc"):
    """webui.pid は起動用シェル（start.sh）を指すことがある。

    その場合は子プロセスの webui.py 本体を返す。見つからなければ
    元の pid をそのまま返す（計測を止めない）。
    """
    if not pid or "webui.py" in _cmdline(pid, proc_root):
        return pid
    try:
        entries = os.listdir(proc_root)
    except OSError:
        return pid
    for name in entries:
        if not name.isdigit():
            continue
        try:
            with open(f"{proc_root}/{name}/stat") as f:
                ppid = int(f.read().rsplit(")", 1)[1].split()[1])
        except (OSError, ValueError, IndexError):
            continue
        if ppid == pid and "webui.py" in _cmdline(int(name), proc_root):
            return int(name)
    return pid


def config_webui_url(here=HERE):
    """config.json のポートから管理画面URLを作る（無ければ既定8765）。"""
    port = 8765
    try:
        with open(os.path.join(here, "config.json"),
                  encoding="utf-8") as f:
            port = int(json.load(f).get("port", port))
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        pass
    return f"http://127.0.0.1:{port}"


def cpu_percent(prev, cur, dt, is_host):
    """prev/cur は host=(total,idle) / proc=(None,ticks)。初回は None。"""
    if not prev or not cur or dt <= 0:
        return None
    if is_host:
        d_total, d_idle = cur[0] - prev[0], cur[1] - prev[1]
        if d_total <= 0:
            return None
        return round(max(0.0, (1 - d_idle / d_total) * 100), 2)
    d_ticks = cur[1] - prev[1]
    if d_ticks < 0:
        return None
    try:
        clk = os.sysconf("SC_CLK_TCK")
    except (ValueError, OSError, AttributeError):
        clk = 100
    return round(d_ticks / clk / dt * 100, 2)


# ---------------------------------------------------------------- プローブ
def http_json(url, timeout=5, body=None):
    req = urllib.request.Request(
        url, data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


def inference_probe(llama_url, timeout=180):
    """小さな固定生成で速度を測る。(latency, tokens, tok/s, error)"""
    body = {"messages": [{"role": "user",
                          "content": "サーバー監視の要点を一文で述べてください。"}],
            "max_tokens": 32, "temperature": 0}
    start = time.time()
    try:
        d = http_json(llama_url.rstrip("/") + "/v1/chat/completions",
                      timeout=timeout, body=body)
    except Exception as e:  # noqa: BLE001 計測は止めずにエラーとして記録
        return round(time.time() - start, 3), None, None, type(e).__name__
    latency = time.time() - start
    tokens = (d.get("usage") or {}).get("completion_tokens")
    tok_s = round(tokens / latency, 2) if tokens and latency > 0 else None
    return round(latency, 3), tokens, tok_s, ""


# ---------------------------------------------------------------- サンプリング
class Sampler:
    def __init__(self, args):
        self.args = args
        self.prev = {}       # key -> (時刻, cpu値)
        self.started = time.time()

    def _cpu(self, key, cur, now, is_host):
        prev = self.prev.get(key)
        self.prev[key] = (now, cur)
        if not prev or cur is None or prev[1] is None:
            return None
        return cpu_percent(prev[1], cur, now - prev[0], is_host)

    def sample(self, do_inference=False):
        args = self.args
        now = time.time()
        mem = read_meminfo_mb()
        try:
            load = os.getloadavg()
        except OSError:
            load = (None, None, None)
        webui_pid = resolve_webui_pid(args.webui_pid or pid_from_file(
            os.path.join(HERE, "webui.pid")))
        llama_pid = args.llama_pid or pid_from_file(
            os.path.join(HERE, "llama.pid"))
        row = {
            "timestamp_iso": datetime.now(timezone.utc).astimezone()
                             .isoformat(timespec="seconds"),
            "elapsed_sec": round(now - self.started, 1),
            "host_cpu_percent": self._cpu(
                "host", host_cpu_times(), now, True),
            "load1": round(load[0], 2) if load[0] is not None else None,
            "load5": round(load[1], 2) if load[1] is not None else None,
            "load15": round(load[2], 2) if load[2] is not None else None,
            "mem_total_mb": mem.get("MemTotal"),
            "mem_available_mb": mem.get("MemAvailable"),
            "mem_available_percent": round(
                mem["MemAvailable"] / mem["MemTotal"] * 100, 2)
            if mem.get("MemTotal") and mem.get("MemAvailable") is not None
            else None,
            "swap_total_mb": mem.get("SwapTotal"),
            "swap_used_mb": (mem["SwapTotal"] - mem.get("SwapFree", 0))
            if mem.get("SwapTotal") is not None else None,
            "webui_pid": webui_pid,
            "webui_rss_mb": proc_rss_mb(webui_pid) if webui_pid else None,
            "webui_cpu_percent": self._cpu(
                "webui",
                (None, proc_cpu_ticks(webui_pid)) if webui_pid else None,
                now, False),
            "llama_pid": llama_pid,
            "llama_rss_mb": proc_rss_mb(llama_pid) if llama_pid else None,
            "llama_cpu_percent": self._cpu(
                "llama",
                (None, proc_cpu_ticks(llama_pid)) if llama_pid else None,
                now, False),
            "llama_health": "", "webui_health": "", "active_jobs": None,
            "inference_latency_sec": None, "inference_tokens": None,
            "inference_tok_per_sec": None, "inference_error": "",
        }
        try:
            d = http_json(args.llama_url.rstrip("/") + "/health", timeout=5)
            row["llama_health"] = "ok" if d.get("status") == "ok" else "ng"
        except Exception:  # noqa: BLE001
            row["llama_health"] = "ng"
        if args.webui_url:
            try:
                d = http_json(args.webui_url.rstrip("/") + "/api/state",
                              timeout=5)
                row["webui_health"] = "ok"
                row["active_jobs"] = len(d.get("active_jobs") or [])
            except urllib.error.HTTPError as e:
                # LAN公開+パスワード必須だと401。応答自体はあるので
                # 「停止」と区別して auth と記録する
                row["webui_health"] = (
                    "auth" if e.code in (401, 403) else "ng")
            except Exception:  # noqa: BLE001
                row["webui_health"] = "ng"
        if do_inference:
            lat, tokens, tok_s, err = inference_probe(args.llama_url)
            row["inference_latency_sec"] = lat
            row["inference_tokens"] = tokens
            row["inference_tok_per_sec"] = tok_s
            row["inference_error"] = err
        return row


def summarize(rows):
    def vals(key):
        return [r[key] for r in rows if isinstance(r.get(key), (int, float))]
    lines = [f"サンプル数: {len(rows)}"]
    if vals("mem_available_mb"):
        lines.append(f"メモリ空き 最小: {min(vals('mem_available_mb'))}MB"
                     f" / 最大: {max(vals('mem_available_mb'))}MB")
    if vals("llama_rss_mb"):
        lines.append(f"llama RSS 最大: {max(vals('llama_rss_mb'))}MB")
    if vals("webui_rss_mb"):
        lines.append(f"WebUI RSS 最大: {max(vals('webui_rss_mb'))}MB")
    if vals("swap_used_mb"):
        lines.append(f"swap使用 最大: {max(vals('swap_used_mb'))}MB")
    ng = sum(1 for r in rows if r.get("llama_health") == "ng")
    lines.append(f"llama health NG: {ng}/{len(rows)} 回")
    webui = [r.get("webui_health") for r in rows if r.get("webui_health")]
    if webui:
        lines.append(
            "WebUI health: "
            + " / ".join(f"{k} {webui.count(k)}回"
                         for k in ("ok", "auth", "ng") if webui.count(k)))
    tok = vals("inference_tok_per_sec")
    if tok:
        lines.append(f"推論速度 平均: {sum(tok) / len(tok):.2f} tok/s"
                     f"（{len(tok)}回、最小 {min(tok)} / 最大 {max(tok)}）")
    errs = sum(1 for r in rows if r.get("inference_error"))
    if errs:
        lines.append(f"推論プローブ失敗: {errs}回")
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Asra Watchdog 長時間稼働テスト（CSV記録）")
    ap.add_argument("--hours", type=float,
                    help="計測時間（時間）。例: 24 / 72 / 168")
    ap.add_argument("--duration-sec", type=float,
                    help="計測時間（秒）。--hours より優先")
    ap.add_argument("--interval-sec", type=float, default=60,
                    help="サンプル間隔（秒、既定60）")
    ap.add_argument("--out", default="soak.csv", help="CSV出力先")
    ap.add_argument("--llama-url", default="http://127.0.0.1:8080")
    ap.add_argument("--webui-url", default=None,
                    help="既定は config.json のポート。空文字でWebUI確認をしない")
    ap.add_argument("--webui-pid", type=int, help="既定は webui.pid")
    ap.add_argument("--llama-pid", type=int, help="既定は llama.pid")
    ap.add_argument("--inference-every-sec", type=float, default=3600,
                    help="推論プローブ間隔（秒、既定3600、0=しない）")
    ap.add_argument("--dry-run", action="store_true",
                    help="短時間ドライラン（3サンプル・推論なし）")
    args = ap.parse_args(argv)
    if args.webui_url is None:
        args.webui_url = config_webui_url()

    if args.dry_run:
        duration, interval, inference_every = 2.0, 1.0, 0
    else:
        duration = args.duration_sec or (args.hours or 24) * 3600
        interval = max(1.0, args.interval_sec)
        inference_every = args.inference_every_sec
    if duration <= 0 or interval <= 0:
        ap.error("duration / interval は正の値にしてください")

    stop = {"flag": False}

    def on_signal(_sig, _frm):
        stop["flag"] = True
    signal.signal(signal.SIGINT, on_signal)
    signal.signal(signal.SIGTERM, on_signal)

    sampler = Sampler(args)
    rows = []
    new_file = not os.path.exists(args.out) or os.path.getsize(args.out) == 0
    print(f"soak計測開始: {duration:.0f}秒 / {interval:.0f}秒間隔"
          f" / 推論プローブ {inference_every:.0f}秒ごと"
          f" -> {args.out}（Ctrl-Cで中断可）", flush=True)
    with open(args.out, "a", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        if new_file:
            writer.writeheader()
            f.flush()
        deadline = time.time() + duration
        next_inference = time.time() if inference_every else None
        while not stop["flag"]:
            do_inf = bool(inference_every and time.time() >= next_inference)
            if do_inf:
                next_inference = time.time() + inference_every
            row = sampler.sample(do_inference=do_inf)
            rows.append(row)
            writer.writerow({k: ("" if row.get(k) is None else row[k])
                             for k in FIELDS})
            f.flush()
            print(f"[{row['timestamp_iso']}] 経過{row['elapsed_sec']:.0f}s "
                  f"空き{row['mem_available_mb']}MB "
                  f"llamaRSS{row['llama_rss_mb']}MB "
                  f"health={row['llama_health']}"
                  + (f" 推論{row['inference_tok_per_sec']}tok/s"
                     if row["inference_tok_per_sec"] else ""),
                  flush=True)
            remaining = deadline - time.time()
            if remaining <= 0:
                break
            # 中断にすぐ反応できるよう細かく待つ
            wait_until = time.time() + min(interval, remaining)
            while not stop["flag"] and time.time() < wait_until:
                time.sleep(min(0.2, wait_until - time.time()))
    print("--- 要約 ---")
    print(summarize(rows))
    print(f"CSV: {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
