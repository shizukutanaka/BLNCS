# LANE-CHECKPOINT

- レーン: lane/blncs-rsi-measure-2
- 対象: BLNCS / pristine main 074b9ea
- 状態: 実装完了、最終確認中
- 更新: 2026-12-17
- 実測: pristine で 316 collected / 307 passed / 9 skipped / 0 failed（115.61s、exit 0）。
- patterns 当て: 完了。主な実証は lightweight tar/tar.gz 復元の部分上書き、payment amount=None、config import 経路、DataValidator 深さ、Origin、CGNAT、backup 権限、README backup コマンドずれ。詳細は REPORT.md。
- 実装: `LightweightBackupManager.restore_backup` の tar/tar.gz 復元を staging 経由へ変更し、回帰テスト1件追加。修正前は追加テストが 1 failed / 6 passed、修正後は個別 7 passed、全件 317 collected / 308 passed / 9 skipped / 0 failed（99.16s、exit 0）。
- 再開手順: REPORT.md と diff を最終確認し、コミットして `lane/blncs-rsi-measure-2` を push する。PR は作らない。
