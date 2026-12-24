"""読み取り専用ツール（ホワイトリスト方式）。

安全設計:
- モデルが呼べるのはこのファイルに定義された関数だけ。任意コマンド実行は存在しない。
- subprocess は shell=False + 固定引数リストのみ。引数は正規表現・範囲で検証。
- file_tail は許可ディレクトリ配下のみ（パストラバーサル・機密ファイル拒否）。
- 出力は上限文字数で切り詰め、モデルへの入力爆発を防ぐ。
- demo モードではフィクスチャ（疑似ホストの応答）を返し、実コマンドは実行しない。
"""
import json
import os
import re
import socket
import ssl
import subprocess
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))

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
def _no_journal_entries(out):
    s = (out or "").strip()
    return not s or s == "-- No entries --" or s.startswith("-- No entries --")


def journal_tail(unit="system", lines=50):
    if not UNIT_RE.match(str(unit)):
        return "(invalid unit)"
    lines = _int(lines, 1, 200, 50)
    if unit == "system":
        return _run(["journalctl", "-n", str(lines), "--no-pager", "-o", "short-iso"])
    # user service（systemd --user）はシステム側 journal に出ない。
    # システム側で見つからなければ --user 側も必ず見る
    # （「Entriesがありません＝存在しない」と誤判定しないため）。
    out, _ok = _run_raw(["journalctl", "-u", str(unit), "-n", str(lines),
                         "--no-pager", "-o", "short-iso"])
    if not _no_journal_entries(out):
        return _clip("[system journal]\n" + out)
    user_out, _user_ok = _run_raw(
        ["journalctl", "--user", "-u", str(unit), "-n", str(lines),
         "--no-pager", "-o", "short-iso"])
    if not _no_journal_entries(user_out):
        return _clip("[user journal (journalctl --user)]\n" + user_out)
    return (f"(journal entries not found for {unit}: "
            "system / --user どちらにもありません)")


def _unit_not_found(out):
    s = out or ""
    return ("could not be found" in s or "not-found" in s
            or "Unit " in s and "not found" in s)


def service_status(unit):
    if not UNIT_RE.match(str(unit)):
        return "(invalid unit)"
    out, _ok = _run_raw(["systemctl", "status", str(unit), "--no-pager", "-l"])
    # inactive/failed は終了コードが非0でも有用な出力なのでそのまま返す。
    # 「見つからない」時だけ user service として --user 側も見る。
    if out.strip() and not _unit_not_found(out):
        return _clip("[system service]\n" + out)
    user_out, _user_ok = _run_raw(
        ["systemctl", "--user", "status", str(unit), "--no-pager", "-l"])
    if user_out.strip() and not _unit_not_found(user_out):
        return _clip("[user service (systemctl --user)]\n" + user_out)
    return _clip(f"(unit not found: {unit} — system / --user どちらにもありません)\n"
                 + (out or "") + ("\n" + user_out if user_out else ""))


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


def _run_raw(argv, timeout=10):
    """切り詰めなしで実行。(stdout, 成功したか) を返す。

    listening_ports は「全体を4000字に切り詰めてから対象行を探す」と
    待ち受けが多いホストで対象行が切り捨てられ、使われているポートを
    not found と誤判定する。フィルタは必ず切り詰め前に行う。
    """
    try:
        r = subprocess.run(argv, shell=False, capture_output=True,
                           text=True, timeout=timeout)
    except Exception:  # noqa: BLE001
        return "", False
    if r.returncode != 0:
        return (r.stdout or ""), False
    return (r.stdout or ""), True


def _ss_local_port(line):
    """ss -tlnp の行からローカル側ポートを取り出す（ピア側は見ない）。"""
    parts = line.split()
    if len(parts) < 4 or parts[0] == "State":
        return None
    local = parts[3]
    if ":" not in local:
        return None
    try:
        return int(local.rsplit(":", 1)[1])
    except ValueError:
        return None


def _proc_listen_sockets(port):
    """(/proc/net/tcp{,6} で LISTEN 中の [(proto, local_addr, inode)], 読めたか)。"""
    found, readable = [], False
    for proto in ("tcp", "tcp6"):
        try:
            with open(f"/proc/net/{proto}") as f:
                rows = f.read().splitlines()[1:]
        except OSError:
            continue
        readable = True
        for row in rows:
            fields = row.split()
            # sl local rem st ... uid timeout inode
            if len(fields) < 10 or fields[3] != "0A":  # 0A = LISTEN
                continue
            local = fields[1]
            try:
                if int(local.rsplit(":", 1)[1], 16) != port:
                    continue
            except (ValueError, IndexError):
                continue
            found.append((proto, _decode_proc_addr(local, proto),
                          fields[9]))
    return found, readable


def _decode_proc_addr(local, proto):
    hex_ip, _, hex_port = local.rpartition(":")
    try:
        port = int(hex_port, 16)
        if proto == "tcp" and len(hex_ip) == 8:
            ip = ".".join(str(int(hex_ip[i:i + 2], 16))
                          for i in (6, 4, 2, 0))
            return f"{ip}:{port}"
        if proto == "tcp6" and len(hex_ip) == 32:
            raw = b"".join(bytes.fromhex(hex_ip[i:i + 8])[::-1]
                           for i in range(0, 32, 8))
            return f"[{socket.inet_ntop(socket.AF_INET6, raw)}]:{port}"
    except (ValueError, OSError):
        pass
    return f"*:{port}" if hex_port else "*"


def _inode_owners(inodes):
    """socket inode -> (pid, プロセス名)。権限で読めないプロセスは飛ばす。"""
    wanted = {str(i) for i in inodes}
    owners = {}
    try:
        pids = [n for n in os.listdir("/proc") if n.isdigit()]
    except OSError:
        return owners
    for pid in pids:
        if len(owners) >= len(wanted):
            break
        try:
            fds = os.listdir(f"/proc/{pid}/fd")
        except OSError:
            continue  # 他ユーザーのプロセス等（権限不足）
        for fd in fds:
            try:
                target = os.readlink(f"/proc/{pid}/fd/{fd}")
            except OSError:
                continue
            m = re.fullmatch(r"socket:\[(\d+)\]", target)
            if m and m.group(1) in wanted and m.group(1) not in owners:
                try:
                    with open(f"/proc/{pid}/comm") as f:
                        name = f.read().strip() or "unknown"
                except OSError:
                    name = "unknown"
                owners[m.group(1)] = (int(pid), name)
    return owners


def _self_owner(port):
    """管理画面自身（自プロセス/pidfile+config）がそのポートか照合する。"""
    try:
        with open(os.path.join(HERE, "config.json")) as f:
            cfg_port = int(json.load(f).get("port"))
    except (OSError, ValueError, TypeError, AttributeError):
        return None
    if cfg_port != port:
        return None
    for pidfile in ("webui.pid", "llama.pid"):
        try:
            with open(os.path.join(HERE, pidfile)) as f:
                pid = int(f.read().strip())
            with open(f"/proc/{pid}/comm") as f:
                name = f.read().strip() or "python3"
            return pid, name
        except (OSError, ValueError):
            continue
    # pidfile が無くても、このツールを実行している管理画面プロセス自身
    try:
        with open("/proc/self/comm") as f:
            return os.getpid(), f.read().strip() or "python3"
    except OSError:
        return os.getpid(), "python3"


def listening_ports(port=None):
    out, ss_ok = _run_raw(["ss", "-tlnp"])
    if port is None:
        if ss_ok and out.strip():
            return _clip(out)
        # ss が使えない環境では /proc の LISTEN 一覧を返す
        lines = []
        for proto in ("tcp", "tcp6"):
            try:
                with open(f"/proc/net/{proto}") as f:
                    rows = f.read().splitlines()[1:]
            except OSError:
                continue
            for row in rows:
                fields = row.split()
                if len(fields) >= 10 and fields[3] == "0A":
                    lines.append(
                        f"LISTEN {proto} "
                        f"{_decode_proc_addr(fields[1], proto)} "
                        f"inode={fields[9]}")
        return _clip("\n".join(lines) if lines else
                     "(listening ports unavailable: ss and /proc failed)")
    try:
        port = int(port)
    except (TypeError, ValueError):
        return "(invalid port)"
    if not 1 <= port <= 65535:
        return "(invalid port)"

    # 1. ss 出力を切り詰める前に、ローカル側ポート一致の行だけ拾う
    lines = [ln for ln in out.splitlines() if _ss_local_port(ln) == port]
    if lines:
        summary = []
        for ln in lines:
            m = re.search(r'users:\(\("([^"]+)",pid=(\d+)', ln)
            if m:
                summary.append(
                    f"port {port}: process={m.group(1)} pid={m.group(2)}")
        header = "\n".join(summary) if summary else (
            f"port {port}: 使用中（プロセス名不明）listening, but "
            "process name unavailable (permission?)")
        return _clip(header + "\n" + "\n".join(lines))

    # 2. ss で見つからなければ /proc/net/tcp{,6} の LISTEN を走査
    sockets, proc_ok = _proc_listen_sockets(port)
    if sockets:
        owners = _inode_owners([inode for _, _, inode in sockets])
        summary, evidence = [], []
        for proto, addr, inode in sockets:
            owner = owners.get(str(inode))
            if owner:
                pid, name = owner
                summary.append(f"port {port}: process={name} pid={pid}")
                evidence.append(
                    f'LISTEN {proto} {addr} users:(("{name}",pid={pid}))')
            else:
                evidence.append(f"LISTEN {proto} {addr} inode={inode}")
        if not summary:
            # inode の持ち主が権限で辿れなくても、自管理画面かは照合する
            self_owner = _self_owner(port)
            if self_owner:
                pid, name = self_owner
                summary.append(f"port {port}: process={name} pid={pid} "
                               "(この管理画面自身)")
                evidence.append(
                    f'LISTEN *:{port} users:(("{name}",pid={pid}))')
        header = "\n".join(summary) if summary else (
            f"port {port}: 使用中（プロセス名不明）listening, but "
            "process name unavailable (permission?)")
        return _clip(header + "\n" + "\n".join(evidence))

    # 3. 自管理画面のポートなのに ss/proc で拾えない場合の最終照合
    self_owner = _self_owner(port)
    if self_owner:
        pid, name = self_owner
        return (f"port {port}: process={name} pid={pid} "
                f"(この管理画面自身)\n"
                f'LISTEN *:{port} users:(("{name}",pid={pid}))')

    # 4. not found は、ss と /proc の両方で本当に無かった時だけ
    if ss_ok and proc_ok:
        return f"port {port}: listening process not found"
    return (f"port {port}: 使用中かどうか確認できませんでした "
            "(ss / /proc のどちらかが読めませんでした)")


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
