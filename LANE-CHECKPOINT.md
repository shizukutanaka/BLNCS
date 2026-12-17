# LANE-CHECKPOINT

- レーン: lane/blncs-payment-values
- 対象: BLNCS / pristine main b63e6ae
- 状態: 完了
- 更新: 2026-12-18
- 欠陥の再確認: pristine probe で `amount=None` / 文字列 / `nan` / `inf`、および `fees` の同種不正値が受理され、統計で素の `TypeError` または非有限統計になることを再現。JSON 読込経路でも `amount=None` が drop されなかった。
- 回帰テスト: 先に追加したテストが pristine 実装で `11 failed, 5 passed` になることを確認。その後 bool/float/巨大整数の境界も固定した。
- 実装: `amount`/`fees` の整数契約検証を `load_payments` と `add_payment` の両入口へ共通 helper で追加。load では理由つき warning で要素隔離、add では状態・保存前に `ValueError` で拒否。
- 修正後の検証: 対象テスト 21 passed、py_compile 成功、全走 336 collected / 327 passed / 9 skipped / 0 failed（exit 0）。skip 9件は従来どおり `tests/test_unified_comprehensive.py` の IMPORTS_OK ゲート。正常要素の統計は pristine モジュールとの probe 比較で一致。
- 再開手順: 完了済み。`lane/blncs-payment-values` にコミットして push する。PR は作らない。
