# LANE-CHECKPOINT

- レーン: lane/blncs-pattern-sweep2
- 対象: BLNCS / origin/main 06cf3a9
- 状態: 完了
- 更新: 2026-12-20
- 済んだこと: バックアップ関連経路を棚卸し、不正設定 restore・source 全欠損の空成功・checksum 不参照・directory restore 先違い・manifest/metadata 型不正・空 directory 欠落・非SQLite restore・HA 空成功などを再現した。実害が明確な欠陥へ回帰テスト16件を追加し、修正後は対象102件、全走385 passed / 9 skipped / 0 failed（PYTEST_EXIT=0）をサンドボックスで確認した。REPORT.md に経路×結果、判断保留、自己レビューを記録した。
- いまやっていること: なし。
- 次にやること: 報告・チェックポイントをコミットし、ブランチを push する。
- 詰まっている点: patterns.md 本体はツリー内になく、明示された4型定義のみを根拠に棚卸しした。判断が要る項目は実装せず REPORT.md 第6節へ分離した。
