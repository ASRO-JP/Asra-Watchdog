# Asra Watchdog

サーバーに常駐してログを監視し、異常を検知したら専用AIモデルが読み取り専用ツールで
自律調査して、【判定】正常／注意／障害 と原因・根拠・提案（要承認）を報告するシステム。

- **モデル**: Asra ログ調査モデル v3（4B級、CPUで動くGGUF）。詳細は [model/MODEL-CARD.md](model/MODEL-CARD.md)
- **システム**: 常駐監視 + 調査ループ + セットアップ画面/管理・チャット画面。詳細は [system/README.md](system/README.md)
- **評価**: [docs/evaluation-v3.md](docs/evaluation-v3.md)（新規テスト144件で一致97.9%、誤報0%。すべて合成シナリオ）

## クイックスタート

1. モデルGGUFを [Releases](../../releases) からダウンロードして `model/` に置く（Q4_K_M 推奨、2.32 GiB）
2. llama.cpp の `llama-server` を用意する
3. `cd system && ./start.sh`（試すだけなら `./start.sh --demo`）
4. 初回起動でセットアップ画面が出る。公開範囲（デバイス内のみ / LAN）を選んで完了すると管理画面が開く

## 安全設計

- モデルが呼べるのは読み取り専用ツールのホワイトリストのみ。任意コマンド・シェル実行なし
- 修正は提案のみで、実行経路自体が存在しない（人間承認が前提）
- llama-server は常に 127.0.0.1 のみ。LAN公開時は管理パスワード必須

## ライセンス

Apache License 2.0（[LICENSE](LICENSE) / [NOTICE](NOTICE)）。
モデルは Qwen/Qwen3-4B-Thinking-2507（Apache 2.0）を ASRO が fine-tune した派生モデルです。
