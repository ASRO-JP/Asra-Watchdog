# Asra Watchdog

サーバーに常駐してログを監視し、異常を検知したら専用AIモデルが読み取り専用ツールで
自律調査して、【判定】正常／注意／障害 と原因・根拠・提案（要承認）を報告するシステム。

- **モデル**: Asra ログ調査モデル v3（4B級、CPUで動くGGUF）。詳細は [model/MODEL-CARD.md](model/MODEL-CARD.md)
- **システム**: 常駐監視 + 調査ループ + セットアップ画面/管理・チャット画面。詳細は [system/README.md](system/README.md)
- **評価**: [docs/evaluation-v3.md](docs/evaluation-v3.md)（新規テスト144件で一致97.9%、誤報0%。すべて合成シナリオ）
- **長時間稼働**: [docs/soak-24h.md](docs/soak-24h.md)（24時間実測。ホストは落ちなかったが、自己防衛の再起動繰り返しが見つかり、安定性は未実証）

## クイックスタート（コマンド1行）

```sh
curl -fsSL https://raw.githubusercontent.com/ASRO-JP/Asra-Watchdog/main/install.sh | bash
```

依存確認 → システム配置（`~/asra-watchdog`、sudo不要）→ llama.cppビルド
（既存の `llama-server` があればそれを使う）→ モデルGGUFを
[Hugging Face](https://huggingface.co/ASRO-JP/Asra-Watchdog) からダウンロード
（sha256検証付き）→ CLIセットアップ → 起動まで進みます。セットアップは
ターミナルで対話形式です（公開範囲：デバイス内のみ / LAN、LANなら
管理パスワード、ポート、監視ログ）。終わると管理画面
（http://127.0.0.1:8765/）が開けるようになります。

- モデルは初期設定で選べます: **Q4_K_M**（2.32 GiB・推奨、軽い）/
  **Q8_0**（3.98 GiB・品質重視）。対話実行時はインストーラが聞き、
  非対話時はQ4が既定です。ダウンロード中は進捗バーが表示されます
  （セットアップ画面でもダウンロード状況を確認できます）
- 要件: Linux、Python 3.9+、curl、cmake+git（llama-serverをビルドする場合）、
  空き容量 約3GB（Q8選択時は約5GB）、メモリ 約4.25GB
- オプション: `--dir <path>` 配置先変更 / `--model q4|q8` モデル選択 /
  `--daemon` 常駐起動（既定。ターミナルを閉じても動く）/ `--foreground` その場で起動 /
  `--systemd-user` systemd userサービス登録（sudo不要）/
  `--systemd` systemd登録（ここだけsudo使用）/
  `--no-start` 起動しない / `--dry-run` 何をするか表示だけ
- 停止・状態確認: `bash ~/asra-watchdog/system/start.sh stop` / `status` / `restart`
- 管理画面の設定タブで変更できます: 何分に1回チェックするか（0/1/5/15/30/60分）、
  結果を毎回送るか異常時だけか、異常時に原因まで探しに行くか（ON/OFF）、
  常駐するか、使うモデル（Q4/Q8。未ダウンロードなら進捗バー付きで取得して切り替え）、
  同じサービスを再び検知するまでの間隔（既定6時間）
- 既知の壊れたサービスは、検知メッセージの「無視する」ボタンで今後検知しないように
  できます（設定タブで解除可）。user service（systemd --user）も調査対象です
- スクリプトを先に読みたい場合は `curl -fsSL .../install.sh | less` で確認できます

手動で入れる場合は、モデルGGUFを `model/` に置き、`cd system && ./start.sh`
（試すだけなら `./start.sh --demo`）。

## 安全設計

- モデルが呼べるのは読み取り専用ツールのホワイトリストのみ。任意コマンド・シェル実行なし
- 修正は提案のみで、実行経路自体が存在しない（人間承認が前提）
- llama-server は常に 127.0.0.1 のみ。LAN公開時は管理パスワード必須

## ライセンス

Apache License 2.0（[LICENSE](LICENSE) / [NOTICE](NOTICE)）。
モデルは Qwen/Qwen3-4B-Thinking-2507（Apache 2.0）を ASRO が fine-tune した派生モデルです。
