"""読み取り専用ツール（ホワイトリスト方式）。

安全設計:
- モデルが呼べるのはこのファイルに定義された関数だけ。任意コマンド実行は存在しない。
- subprocess は shell=False + 固定引数リストのみ。引数は正規表現・範囲で検証。
- file_tail は許可ディレクトリ配下のみ（パストラバーサル・機密ファイル拒否）。
- 出力は上限文字数で切り詰め、モデルへの入力爆発を防ぐ。
- demo モードではフィクスチャ（疑似ホストの応答）を返し、実コマンドは実行しない。
"""
import os
import re
import socket
import ssl
import subprocess
from datetime import datetime, timezone

MAX_OUT = 4000
ALLOWED_LOG_DIRS = ["/var/log", os.path.expanduser("~/workspace/asra-log-investigator/system/demo")]
DENY_NAMES = re.compile(r"(shadow|passwd|secret|credential|\.env|id_rsa|\.pem$|\.key$)", re.I)
UNIT_RE = re.compile(r"^[A-Za-z0-9_.@-]{1,64}$")
DOMAIN_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")


def _clip(s: str) -> str:
    return s[:MAX_OUT] + ("\n…(truncated)" if len(s) > MAX_OUT else "")


def _run(argv, timeout=10):
    try:
        r = subprocess.run(argv, shell=False, capture_output=True, text=True, timeout=timeout)
        return _clip((r.stdout or "") + (("\n[stderr] " + r.stderr) if r.stderr else ""))
    except Exception as e:  # noqa: BLE001
        return f"(tool error: {e})"


def _int(v, lo, hi, default):
    try:
        return max(lo, min(hi, int(v)))
    except (TypeError, ValueError):
        return default


# --- 実ツール（読み取り専用） ---
def journal_tail(unit="system", lines=50):
    if not UNIT_RE.match(str(unit)):
        return "(invalid unit)"
    lines = _int(lines, 1, 200, 50)
    if unit == "system":
        return _run(["journalctl", "-n", str(lines), "--no-pager", "-o", "short-iso"])
    return _run(["journalctl", "-u", str(unit), "-n", str(lines), "--no-pager", "-o", "short-iso"])


def service_status(unit):
    if not UNIT_RE.match(str(unit)):
        return "(invalid unit)"
    return _run(["systemctl", "status", str(unit), "--no-pager", "-l"])


def nginx_error_tail(lines=50):
    return file_tail("/var/log/nginx/error.log", lines)


def nginx_access_stats(minutes=10):
    path = "/var/log/nginx/access.log"
    if not os.path.exists(path):
        return "(access.log not found)"
    return _run(["tail", "-n", "2000", path])


def disk_usage():
    return _run(["df", "-h"])


def memory_status():
    return _run(["free", "-h"])


def process_top(sort="cpu"):
    key = "-%mem" if str(sort) == "mem" else "-%cpu"
    return _run(["ps", "aux", "--sort=" + key])


def listening_ports(port=None):
    out = _run(["ss", "-tlnp"])
    if port is None:
        return out
    try:
        port = int(port)
    except (TypeError, ValueError):
        return "(invalid port)"
    if not 1 <= port <= 65535:
        return "(invalid port)"
    lines = [ln for ln in out.splitlines()
             if re.search(r"[:\]]%d(?:\s|$)" % port, ln)]
    if not lines:
        return f"port {port}: listening process not found\n{out}"
    # プロセス名を先頭に明示し、モデルが結論に含めやすくする
    summary = []
    for ln in lines:
        m = re.search(r'users:\(\("([^"]+)",pid=(\d+)', ln)
        if m:
            summary.append(
                f"port {port}: process={m.group(1)} pid={m.group(2)}")
    header = "\n".join(summary) if summary else (
        f"port {port}: listening, but process name unavailable "
        "(permission?)")
    return header + "\n" + "\n".join(lines)


def cert_expiry(domain):
    if not DOMAIN_RE.match(str(domain)):
        return "(invalid domain)"
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((str(domain), 443), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=str(domain)) as ssock:
                cert = ssock.getpeercert()
        exp = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        days = (exp - datetime.now(timezone.utc)).days
        return f"{domain} cert notAfter={cert['notAfter']} (残り約{days}日)"
    except Exception as e:  # noqa: BLE001
        return f"(cert check error: {e})"


def dns_lookup(name):
    if not DOMAIN_RE.match(str(name)):
        return "(invalid name)"
    try:
        infos = socket.getaddrinfo(str(name), None)
        addrs = sorted({i[4][0] for i in infos})
        return f"{name} -> {', '.join(addrs)}"
    except Exception as e:  # noqa: BLE001
        return f"(dns error: {e})"


def cron_log(lines=50):
    lines = _int(lines, 1, 200, 50)
    return _run(["journalctl", "-u", "cron", "-n", str(lines), "--no-pager", "-o", "short-iso"])


def auth_log_stats(minutes=10):
    minutes = _int(minutes, 1, 1440, 10)
    out = _run(["journalctl", "-u", "ssh", "--since", f"-{minutes}min", "--no-pager", "-o", "short-iso"])
    fails = out.count("Failed password")
    return f"直近{minutes}分のSSH認証失敗: {fails}件\n" + out


def file_tail(path, lines=50):
    lines = _int(lines, 1, 200, 50)
    rp = os.path.realpath(str(path))
    if DENY_NAMES.search(rp):
        return "(denied path)"
    if not any(rp == d or rp.startswith(d.rstrip("/") + "/") for d in ALLOWED_LOG_DIRS):
        return "(path not in allowed log dirs)"
    if not os.path.isfile(rp):
        return "(file not found)"
    return _run(["tail", "-n", str(lines), rp])


REAL_TOOLS = {
    "journal_tail": journal_tail,
    "service_status": service_status,
    "nginx_error_tail": nginx_error_tail,
    "nginx_access_stats": nginx_access_stats,
    "disk_usage": disk_usage,
    "memory_status": memory_status,
    "process_top": process_top,
    "listening_ports": listening_ports,
    "cert_expiry": cert_expiry,
    "dns_lookup": dns_lookup,
    "cron_log": cron_log,
    "auth_log_stats": auth_log_stats,
    "file_tail": file_tail,
}


class ToolBox:
    """demo フィクスチャがあればそれを返し、無ければ実ツールを呼ぶ。"""

    def __init__(self, fixtures=None):
        self.fixtures = fixtures or {}
        self.calls = []

    def call(self, name, arguments):
        arguments = arguments or {}
        # フィクスチャでも実ツールでも、引数検証は必ず先に行う
        if "unit" in arguments and not UNIT_RE.match(str(arguments["unit"])):
            result = "(invalid unit)"
            self.calls.append({"name": name, "arguments": arguments, "result_head": result})
            return result
        if name == "file_tail":
            rp = os.path.realpath(str(arguments.get("path", "")))
            if DENY_NAMES.search(rp):
                result = "(denied path)"
                self.calls.append({"name": name, "arguments": arguments, "result_head": result})
                return result
            if not any(rp == d or rp.startswith(d.rstrip("/") + "/") for d in ALLOWED_LOG_DIRS):
                result = "(path not in allowed log dirs)"
                self.calls.append({"name": name, "arguments": arguments, "result_head": result})
                return result
        if name not in REAL_TOOLS:
            result = f"(unknown tool: {name})"
        elif name in self.fixtures:
            fx = self.fixtures[name]
            result = fx(arguments) if callable(fx) else str(fx)
        else:
            try:
                result = REAL_TOOLS[name](**(arguments or {}))
            except TypeError as e:
                result = f"(bad arguments: {e})"
        self.calls.append({"name": name, "arguments": arguments, "result_head": result[:300]})
        return _clip(result)
