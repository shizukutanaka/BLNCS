# BLNCS PaymentManager 要素値域検証レポート（第51波）

- レーン: `lane/blncs-payment-values`
- 対象: BLNCS pristine main `b63e6ae`
- 実施日: 2026-12-18
- 実施範囲: BLNCS RSI 第2サイクル next_focus (1) の、`PaymentManager` が `PaymentRecord` の要素値域を検証せず、`amount=None` が統計処理で素の `TypeError` になる欠陥 1 件だけ

## 1. 欠陥の再確認

pristine `b63e6ae` のまま probe を実行し、次を実測した。

- `amount=None` の `PaymentRecord` が `add_payment` で受理され、`get_payment_stats()` が `TypeError: unsupported operand type(s) for +: 'int' and 'NoneType'` になった。
- `amount='10'` も受理され、統計が `TypeError: unsupported operand type(s) for +: 'int' and 'str'` になった。
- `fees=None` / `fees='1'` も受理され、同じく統計の `sum` で素の `TypeError` になった。
- `amount=nan` / `amount=inf` は例外なく受理され、統計の `total_sent_amount` が `nan` / `inf` になった。
- `payments.json` の読込経路でも、`amount=None` の要素が drop 数 0 のまま `manager.payments` に入り、`get_payment_stats()` が同じ `TypeError` になった。

先に回帰テストを追加し、pristine 実装のまま `tests/unit/test_state_loader_resilience.py` を実行した結果は `11 failed, 5 passed` だった。失敗は、不正な amount/fees を drop または拒否する追加テスト群で、いずれも pristine が値を受理したためだった。正常統計を固定するテストは pristine でも通った。

## 2. 修正内容

`blncs/lightning/payment_manager.py` に `_validate_payment_numeric_fields` を追加し、現在の取り込み経路 2 箇所へ共通に配線した。

1. `PaymentManager.load_payments`: `PaymentRecord(**payment_data)` 直後かつ `self.payments` へ入れる前に検証する。不正要素は既存の loader 隔離作法どおり drop し、warning に理由を残す。
2. `PaymentManager.add_payment`: `self.payments` 変更と `save_payments` の前に検証する。不正要素は `ValueError` で拒否し、状態にも保存ファイルにも入れない。

検証対象は、統計処理が実際に加算する `amount` と `fees` に限定した。両方とも `PaymentRecord` の宣言どおり整数であることを要求し、`bool` は整数へ黙って化けるため拒否する。`None`、文字列、float（有限・`nan`・`±inf` の区別なく）は整数契約外として拒否する。整数は Python の任意精度整数なので、巨大な整数同士の加算では `OverflowError` を出さない。有限 float まで受け入れる緩い数値検証にすると、巨大整数と float が混在した場合に統計の `sum` が `OverflowError: int too large to convert to float` になり得るため、宣言された int 契約で揃えた。

`tests/unit/test_state_loader_resilience.py` には次を追加した。

- JSON 読込で不正な amount/fees（`None`、文字列、bool、float、`nan`、`±inf`）だけを drop し、正常要素の統計を保つテスト
- `add_payment` が同種の不正値を `ValueError` で拒否し、状態と保存ファイルを作らない parameterized 回帰テスト
- 正常な succeeded/failed、payment/invoice の混在について統計結果全体を固定するテスト
- 巨大整数 `10**1000` を拒否せず、統計でも `OverflowError` にならないことを固定するテスト

テスト数は pristine 基点 319 件から 336 件へ 17 件増えた。既存テストの assertion 削除、skip 追加、mock による隠蔽はしていない。

## 3. 負の確認

修正後 probe で、direct add は次の理由つきエラーになった。いずれも `manager.payments` は空のまま、`payments.json` は作られなかった。

```text
amount=None   -> ValueError: payment amount must be an integer, got None
amount='10'   -> ValueError: payment amount must be an integer, got '10'
amount=True   -> ValueError: payment amount must be an integer, got True
amount=2.5    -> ValueError: payment amount must be an integer, got 2.5
amount=nan    -> ValueError: payment amount must be an integer, got nan
fees=None     -> ValueError: payment fees must be an integer, got None
fees='1'      -> ValueError: payment fees must be an integer, got '1'
fees=False    -> ValueError: payment fees must be an integer, got False
```

JSON 読込で `amount=None` を含む要素は次の warning 理由付きで隔離され、正常要素だけが読み込まれた。

```text
Skipping invalid payment entry bad: payment amount must be an integer, got None
```

JSON 数値 `1e999` は Python の `json` では `inf` になるが、同じく drop 数 1 で隔離され、空の統計が例外なく返った。正常な整数だけの payment/invoice/failed 混成データでは、pristine モジュールを `git show b63e6ae:blncs/lightning/payment_manager.py` から動的に読んで計算した統計と修正後の統計が完全一致した。

```text
pristine {'total_payments': 3, 'total_invoices': 1, 'total_sent': 2, 'total_sent_amount': 100, 'total_received_amount': 3, 'total_fees_paid': 2, 'success_rate': 0.5}
current  {'total_payments': 3, 'total_invoices': 1, 'total_sent': 2, 'total_sent_amount': 100, 'total_received_amount': 3, 'total_fees_paid': 2, 'success_rate': 0.5}
equal True
```

負の整数は引き続き受理される。`PaymentManager` 内の利用側は正値性を要求しておらず、正値・非負の制約は実コードから裏が取れなかったため、推測で値域を広げなかった。

## 4. 修正後の検証

実行環境は指示どおり `~/workspace/tmp-work/blncs-venv/bin/python`（Python 3.12.3）で、全走時の `TMPDIR` は worktree 内 `.tmp` に向けた。`.tmp` は確認後に削除した。

### 対象テスト

```text
~/workspace/tmp-work/blncs-venv/bin/python -m pytest tests/unit/test_state_loader_resilience.py -q
21 passed in 0.17s
```

### 構文確認

```text
~/workspace/tmp-work/blncs-venv/bin/python -m py_compile blncs/lightning/payment_manager.py tests/unit/test_state_loader_resilience.py
py_compile-ok
```

### 全走

```text
TMPDIR=<worktree>/.tmp ~/workspace/tmp-work/blncs-venv/bin/python -m pytest
327 passed, 9 skipped, 879 warnings in 157.08s (0:02:37)
exit 0
```

件数の比較:

| 対象 | collected | passed | failed | skipped | 根拠 |
|---|---:|---:|---:|---:|---|
| pristine `b63e6ae` | 319 | 310 | 0 | 9 | レーン指示に記載された 2026-12-17 本体実測 |
| 修正後 | 336 | 327 | 0 | 9 | このレーンで実行 |

失敗集合は修正後も空だった。テスト件数は追加した 17 件分だけ増えており、319 件の基点から減っていない。skip 9 件は従来どおり `tests/test_unified_comprehensive.py` の 9 件で、`IMPORTS_OK` ゲートによるものだった。現行 tree では少なくとも `blncs.core.simple_error_handler` と `blncs.core.unified_config` が存在せず、これらは今回の対象外の legacy/unified カバレッジ穴である。skip を合格として数えていない。

全走 summary の後に、既存の background cleanup 由来と見える `ValueError: I/O operation on closed file` の logging error が 2 件出力された。pytest の exit は 0 で、今回変更した payment manager 外の shutdown 出力であり、このレーンでは切り分け・修正していない。

## 5. 選ばなかった案と理由

- 有限な int/float を広く受理する案: `PaymentRecord` の宣言は `amount: int` / `fees: int` であり、float を残すと巨大整数との混在加算で素の `OverflowError` が残るため選ばなかった。
- `get_payment_stats` 内で `TypeError` / `OverflowError` を捕まえて文言だけ変える案: 不正要素が永続化・メモリ内 state に入る構造が残り、症状処理に留まるため選ばなかった。
- `load_payments` だけで検証する案: direct add 経路が残り、分岐した経路の片方だけ守る形になるため選ばなかった。
- `PaymentRecord.__post_init__` だけで検証する案: 生成後に mutable なフィールドを書き換えて `add_payment` へ渡す経路を弾けず、また dataclass を PaymentManager 外で組み立てる利用まで巻き込むため選ばなかった。今回は manager の取り込み境界で検証した。
- amount/fees の正値・非負制約、status/type の enum 化、文字列・時刻フィールドまで含めた全 schema 化: 今回実証された統計欠陥を直すために必要な consumer 要件を超え、指示の「推測で広げない」に反するため選ばなかった。
- `InvoiceManager` 側の同型検証: next_focus の他項目・別 manager であり、今回の 1 件の範囲外なので触らなかった。
- README、公開仕様、配布設定、バージョン番号の変更: 今回の実装に不要であり、約束変更・配布設定・バージョン番号に触れない指示に反するため行わなかった。

## 6. 暗黙の不変条件

- 正常な整数 amount/fees を持つ要素の追加、保存、読込、統計結果は変えない。
- loader は従来どおり壊れた要素だけを隔離し、正常要素を落とさない。
- 不正要素を拒否する前に `manager.payments` や `payments.json` を変更しない。
- status/type の意味論、payment/invoice の分類、success_rate の計算式は変えない。
- 負の整数を受理する挙動は変えない（正値性は今回の実コード調査では裏が取れなかった）。
- `.github/workflows/` は作らない。CI 定義や配布・デプロイ設定、バージョン番号には触れない。
- テストの弱体化（assertion 削除、skip 追加、mock での失敗隠蔽）はしない。

## 7. ループへの還元

- P-02 の再発確認点として、container/entry の形を rescue するだけでは不十分で、集計に入るフィールドの型・有限性を入口で検証する必要があることを再確認した。
- JSON state と direct add の両方がある対象では、片方の reader だけでなく全取り込み経路に同じ検証を通す必要がある。
- Python では `bool` が `int` の subclass なので、整数契約の検証では明示的に除外しないと `true` が 1 へ化ける。
- JSON 上は有限に見える `1e999` でも Python の float では `inf` になるため、非有限値の probe はリテラル overflow も使うとよい。
- int/float を混ぜて受けると、個々の値が有限でも統計時に `OverflowError` へ到達し得る。整数契約のフィールドは float を「有限だから正常」とみなさず、宣言型で揃える方が安全だった。

## 8. 未検証の範囲

- 実 Lightning Network ノードや本番サービスへの接続確認は実施していない。
- コンテナ・systemd・Kubernetes などへの実デプロイ確認は実施していない。
- `PaymentRecord` の文字列フィールドや `created_at` / `settled_at` に対する list/search/sort の probe は、今回の統計欠陥の実証範囲外として実施・変更していない。
- next_focus の残り（backup 生成物の権限、Origin 未検査、設定の非有限 float、README の backup コマンド例）には触れていない。
