#!/usr/bin/env python3
"""Asra Watchdog CLIセットアップ。

Web UIのセットアップ画面と同じ config.json を、ターミナルで対話して作る。
使い方: python3 setup_cli.py [--model q4|q8] [--force]
"""
import argparse
import getpass
import hashlib
import json
import os
import secrets
import sys
from datetime import datetime

HERE = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.environ.get("ASRA_CONFIG", os.path.join(HERE, "config.json"))


def hash_password(password):
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(),
                              bytes.fromhex(salt), 200_000)
    return {"salt": salt, "hash": dk.hex()}


def ask(prompt, default=""):
    try:
        ans = input(prompt).strip()
    except EOFError:
        ans = ""
    return ans or default


def choose(title, options, default=1):
    print(title)
    for i, (label, desc) in enumerate(options, 1):
        print(f"  {i}) {label}（{desc}）")
    while True:
        ans = ask(f"番号 [{default}]: ", str(default))
        if ans.isdigit() and 1 <= int(ans) <= len(options):
            return int(ans) - 1
        print("番号で選んでください。")


def main():
    ap = argparse.ArgumentParser(description="Asra Watchdog CLIセットアップ")
    ap.add_argument("--model", choices=["q4", "q8"],
                    help="ダウンロード済みモデル（指定時はモデル選択を省略）")
    ap.add_argument("--force", action="store_true", help="設定済みでも上書き")
    args = ap.parse_args()

    if os.path.exists(CONFIG_PATH) and not args.force:
        try:
            with open(CONFIG_PATH, encoding="utf-8") as f:
                if json.load(f).get("setup_done"):
                    print("セットアップ済みです（やり直す場合は --force）。")
                    return 0
        except (OSError, json.JSONDecodeError):
            pass

    print("== Asra Watchdog セットアップ ==")

    # 1. モデル
    if args.model:
        model_kind = args.model
        print(f"モデル: {'Q4_K_M' if model_kind == 'q4' else 'Q8_0'}")
    else:
        i = choose("使うモデルを選んでください:", [
            ("Q4_K_M", "2.32 GiB・推奨、軽い"),
            ("Q8_0", "3.98 GiB・品質重視、重い"),
        ])
        model_kind = ["q4", "q8"][i]

    # 2. 公開範囲
    i = choose("管理画面の公開範囲を選んでください:", [
        ("このデバイス内のみ", "127.0.0.1・推奨"),
        ("ローカルネットワーク（LAN）", "同じネットワークの他端末から開ける"),
    ])
    bind = ["local", "lan"][i]

    # 3. パスワード（LAN必須、localは任意）
    password = ""
    if bind == "lan":
        print("LAN公開では管理パスワード（6文字以上）が必須です。")
    while True:
        prompt = "管理パスワード: " if bind == "lan" else \
            "管理パスワード（任意、空欄でなし）: "
        try:
            password = getpass.getpass(prompt)
        except EOFError:
            password = ""
        if bind == "local" and not password:
            break
        if len(password) < 6:
            print("6文字以上にしてください。")
            continue
        try:
            again = getpass.getpass("もう一度: ")
        except EOFError:
            again = ""
        if again != password:
            print("一致しません。もう一度。")
            continue
        break

    # 4. ポート
    while True:
        ans = ask("ポート [8765]: ", "8765")
        if ans.isdigit() and 1024 <= int(ans) <= 65535:
            port = int(ans)
            break
        print("1024〜65535 で指定してください。")

    # 5. 監視ログ
    print("監視するログファイル（カンマ区切り、空欄でなし。後から管理画面でも変更可）")
    print("  例: /var/log/nginx/access.log,/var/log/nginx/error.log")
    raw = ask("ログ: ")
    watch_logs = [p.strip() for p in raw.split(",") if p.strip()]
    for p in watch_logs:
        if not os.path.isfile(p):
            print(f"  注意: {p} は今は存在しません（設定には入れます）")

    # 6. 常駐 / 定期チェック（後から管理画面の設定でも変更可）
    i = choose("ターミナルを閉じても常駐させますか？", [
        ("常駐する", "推奨。閉じても監視が続く"),
        ("常駐しない", "ターミナルで起動している間だけ"),
    ])
    daemon = i == 0
    i = choose("何分に1回チェックしますか？", [
        ("15分に1回", "推奨"),
        ("5分に1回", "こまめ"),
        ("30分に1回", "ゆっくり"),
        ("チェックしない", "ログ検知のみ"),
    ], default=1)
    check_interval_min = [15, 5, 30, 0][i]

    cfg = {
        "setup_done": True,
        "bind": bind,
        "port": port,
        "password": hash_password(password) if password else None,
        "watch_logs": watch_logs,
        "model_kind": model_kind,
        "daemon": daemon,
        "check_interval_min": check_interval_min,
        "report_mode": "anomaly",
        "deep_dive": True,
        "demo": False,
        "llama_url": "http://127.0.0.1:8080",
        "created_at": datetime.now().isoformat(timespec="seconds"),
    }
    tmp = CONFIG_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
    os.chmod(tmp, 0o600)
    os.replace(tmp, CONFIG_PATH)

    scope = "LAN公開" if bind == "lan" else "このデバイス内のみ"
    print(f"セットアップ完了: {scope} http://127.0.0.1:{port}/")
    return 0


if __name__ == "__main__":
    sys.exit(main())
