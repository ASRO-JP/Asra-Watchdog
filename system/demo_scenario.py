"""疑似ログ + 疑似ホスト（フィクスチャ）デモ。

シナリオ: nginx 502 頻発。原因は app-api の OOM kill → 再起動ループ。
モデルが nginx_error_tail / journal_tail / service_status / memory_status 等を
自律的に呼んで原因に辿り着くかを見る。実コマンドは実行しない。
"""
import os
from datetime import datetime, timedelta

HERE = os.path.dirname(os.path.abspath(__file__))
DEMO_LOG = os.path.join(HERE, "demo", "access.log")


def _ts(minutes_ago=0):
    return (datetime.now() - timedelta(minutes=minutes_ago)).strftime("%d/%b/%Y:%H:%M:%S +0900")


def write_demo_log():
    os.makedirs(os.path.dirname(DEMO_LOG), exist_ok=True)
    lines = [
        f'203.0.113.10 - - [{_ts(5)}] "GET / HTTP/1.1" 200 4312',
        f'203.0.113.11 - - [{_ts(4)}] "GET /api/items HTTP/1.1" 200 9021',
        f'203.0.113.12 - - [{_ts(3)}] "GET / HTTP/1.1" 200 4312',
    ]
    with open(DEMO_LOG, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    return DEMO_LOG


def append_incident(path):
    """502 が頻発し始める（一次検知トリガー: http_5xx 5回/60秒）。"""
    with open(path, "a", encoding="utf-8") as f:
        for i in range(8):
            f.write(f'203.0.113.{20+i} - - [{_ts(0)}] "GET /api/items HTTP/1.1" 502 157\n')
        f.write(f'203.0.113.30 - - [{_ts(0)}] "GET / HTTP/1.1" 502 157\n')


FIXTURES = {
    "nginx_error_tail": (
        "2026-12-24 12:50:01 [error] connect() failed (111: Connection refused) "
        "while connecting to upstream, upstream: http://127.0.0.1:3000/api/items\n"
        "2026-12-24 12:50:03 [error] connect() failed (111: Connection refused) "
        "while connecting to upstream, upstream: http://127.0.0.1:3000/api/items\n"
        "2026-12-24 12:50:05 [error] connect() failed (111: Connection refused) "
        "while connecting to upstream, upstream: http://127.0.0.1:3000/api/items"
    ),
    "nginx_access_stats": "直近10分: 200=142件, 404=3件, 502=61件（12:50以降に集中）",
    "journal_tail": lambda a: (
        "2026-12-24 12:49:40 app-api[1234]: memory usage 1.9GiB, cache growing\n"
        "2026-12-24 12:49:55 kernel: Out of memory: Killed process 1234 (app-api) "
        "total-vm:3900000kB, anon-rss:2010000kB\n"
        "2026-12-24 12:49:56 systemd[1]: app-api.service: Main process exited, code=killed, status=9/KILL\n"
        "2026-12-24 12:49:56 systemd[1]: app-api.service: Failed with result 'oom-kill'.\n"
        "2026-12-24 12:50:10 systemd[1]: app-api.service: Scheduled restart job, restart counter is at 3.\n"
        "2026-12-24 12:50:12 app-api[1301]: starting, loading cache...\n"
        "2026-12-24 12:50:40 kernel: Out of memory: Killed process 1301 (app-api) "
        "total-vm:3950000kB, anon-rss:2050000kB\n"
        "2026-12-24 12:50:41 systemd[1]: app-api.service: Failed with result 'oom-kill'."
        if str(a.get("unit", "")).startswith("app") or a.get("unit") in (None, "system")
        else f"-- No entries for unit {a.get('unit')} --"
    ),
    "service_status": lambda a: (
        "● app-api.service - App API\n"
        "   Active: activating (auto-restart) since 2026-12-24 12:50:41 JST\n"
        "   Main PID: 1301 (code=killed, signal=KILL)\n"
        "   Memory: 2.0G (limit: 2.0G)"
        if str(a.get("unit", "")).startswith("app")
        else f"● {a.get('unit')}.service - Active: active (running)"
    ),
    "memory_status": (
        "               total        used        free      shared  buff/cache   available\n"
        "Mem:           3.8Gi       3.6Gi       0.1Gi       0.0Gi       0.1Gi       0.1Gi\n"
        "Swap:          1.0Gi       1.0Gi       0.0Gi"
    ),
    "disk_usage": (
        "Filesystem      Size  Used Avail Use% Mounted on\n"
        "/dev/sda1        40G   22G   16G  58% /"
    ),
    "process_top": (
        "USER       PID %CPU %MEM    VSZ   RSS COMMAND\n"
        "app       1301  85.0 52.0 3950000 2050000 app-api\n"
        "www-data   900   2.0  3.0  500000 120000 nginx"
    ),
    "listening_ports": (
        "State  Recv-Q Send-Q Local Address:Port Process\n"
        "LISTEN 0      511          0.0.0.0:80    users:((\"nginx\",pid=900))\n"
        "LISTEN 0      511          0.0.0.0:443   users:((\"nginx\",pid=900))\n"
        "(3000番ポートは listen していない)"
    ),
}
