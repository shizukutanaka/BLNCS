# BLNCS 設定の非有限 float 拒否レポート（第56波）

- レーン: `lane/blncs-config-nonfinite`
- pristine 基点: `319fce292b739023d1054eaf3bf620db06392406`（main 先端 `319fce2`）
- 実装・検証コミット: `30c3b6c4f321611774941e77f204dec9f8986b07`
- 実施日: 2026-12-18
- 実施範囲: `blncs/core/config.py` の設定読込・import・環境変数・public setter の検証、`tests/unit/test_config.py`、`REPORT.md`、`LANE-CHECKPOINT.md`

`30c3b6c4f321611774941e77f204dec9f8986b07` は REPORT.md 記録時点のブランチ先端であり、実装と回帰テストを含むコミットである。git の commit hash は commit 内容から計算されるため、REPORT.md 自体を同じ commit へ入れながらその commit の hash をファイル内へ固定することは構造上できない。最終的な報告コミット後の先端 hash はセッション終了報告に記す。

## 1. pristine での再現実測

pristine `319fce2` の `blncs/core/config.py` を `git show` から取得して別 module として load し、同一 probe を pristine module と修正後 module の両方へ実行した。さらに、pristine tree を `git archive` で一時展開し、今回追加した `tests/unit/test_config.py` だけを重ねて対象テストを実行した。

pristine では次の経路で非有限 float が受理された。

| 経路 | 入力 | pristine の実測 |
|---|---|---|
| JSON ファイル | `security.rate_limit = NaN` | constructor が完了し、`_load_error` は `None`、`security.rate_limit` と `_raw_config` の両方が `nan` |
| YAML ファイル | `custom.nested[0].limit = -.inf` | constructor が完了し、`_load_error` は `None`、raw config に `-inf` |
| YAML ファイル | `custom` の `!!set` 要素 `.inf` | constructor が完了し、`_load_error` は `None` |
| import（dict） | `security.rate_limit = inf` | `import_configuration` が受理し、dataclass と保存 JSON の両方が `inf` |
| import（dict） | `custom.items = (nan,)` | tuple 内の `nan` が raw config に残った |
| import（YAML 文字列） | `cache.ttl = .nan` | `cache.ttl` が `nan` になった |
| 環境変数 | `BLNCS_SECURITY_RATE_LIMIT=nan` | constructor が完了し、`security.rate_limit` が `nan` |
| public setter | `set("security.rate_limit", inf)` | 受理され、`security.rate_limit` が `inf` |

有限値の control（`0.25` と nested `1.5`）は pristine・修正後の両方でそのまま受理された。

回帰テストを pristine tree へ重ねた実行結果は次のとおりだった。

```text
8 failed, 24 passed in 0.55s
```

失敗した 8 件は、JSON/YAML ファイル、YAML `!!set`、dict/YAML import、tuple、環境変数、public setter に対する非有限拒否テストだった。有限値 control を含む残り 24 件は通った。

## 2. 非有限に正規の意味があるか

`blncs` 内を `float("inf")`、`math.inf`、`isinf`、`infinite`、`unlimited` で調べた。見つかった `float("inf")` は performance profiler の最小値初期化、microservice gateway の最良時間初期化、distributed cache の TTL 比較 sentinel で、いずれも設定項目の意味ではなかった。`system_info` の infinite/unlimited は watch 回数・時間の CLI 説明で、BLNCS の設定ファイル項目として無限大を使う根拠ではなかった。

したがって、非有限を例外的に許す設定項目は今回の対象から外さなかった。

## 3. 修正内容

`blncs/core/config.py` に `_validate_finite_float_values` を追加した。

- `math.isfinite` で `float` の `nan`、`inf`、`-inf` を拒否する。有限値の置換や丸めはしない。
- dict、list、tuple、set、frozenset を iterative に走査する。再帰しないため、検証自体が深い入力で `RecursionError` にならない。
- 訪問済み container を id で記録し、共有構造や cyclic 構造で無限ループしない。
- エラーには `security.rate_limit`、`custom.nested[0].limit`、`custom.items[0]` のような path と、実際の値 `nan` / `inf` / `-inf` を含める。

この helper を次の入口へ配線した。

1. `_validate_loaded_config_data`
   - JSON/YAML ファイル読込と `import_configuration` の共通入口。第48波で import がこの共通検証を通るようになっていたため、非有限検査もここへ置いた。
2. `_set_nested_value`
   - 環境変数 override と public `set()` が共通して使う mutation 境界。ファイル/import だけではこの 2 経路が残るため、同じ helper で拒否する。

ファイル読込では、従来の unparseable config と同じ fail-safe 構造を維持した。非有限を含むファイルデータは採用せず、`_raw_config` を空へ退避して dataclass は既定値のままにし、理由を warning・`_load_error`・`validate_configuration_integrity()` の error に残す。0 や既定値へ「値を書き換えて受理」するのではなく、その入力データ自体を拒否している。

import と public setter では、状態変更や保存前に `ConfigurationError` を返す。環境変数 override では constructor から同じ理由つき `ConfigurationError` が出る。

追加した回帰テストは 9 件である。

- JSON ファイルの `NaN` が path・理由つきで拒否され、integrity check でも invalid になること
- YAML nested list の `-.inf` が path・理由つきで拒否されること
- YAML `!!set` の `.inf` が有限性走査を bypass しないこと
- dict import の `inf` が dataclass・raw config・保存ファイルを置き換えないこと
- tuple 内の `nan` が direct dict import で拒否されること
- YAML 文字列 import の `.nan` が拒否されること
- 環境変数 `nan` が拒否されること
- public setter の `inf` が状態を変えずに拒否されること
- 有限 float `0.25` / `1.5` がそのまま受理されること

既存テストの assertion 削除、skip 追加、mock による失敗隠蔽はしていない。

## 4. 修正後の実測

修正後 probe の結果は次のとおりだった。

| 経路 | 修正後の実測 |
|---|---|
| JSON ファイル `security.rate_limit = NaN` | 入力は採用されず、`_load_error` に `Configuration value 'security.rate_limit' must be a finite number, got nan`。dataclass は既定値 100 |
| YAML ファイル nested `-.inf` | 入力は採用されず、`_load_error` に `custom.nested[0].limit` と `got -inf` |
| import dict `security.rate_limit = inf` | `ConfigurationError: Import failed: Configuration value 'security.rate_limit' must be a finite number, got inf`。dataclass・保存ファイルは 100 のまま |
| import dict tuple `nan` | `Configuration value 'custom.items[0]' must be a finite number, got nan`。`custom` は raw config に入らない |
| import YAML `cache.ttl = .nan` | `Configuration value 'cache.ttl' must be a finite number, got nan`。`cache.ttl` は既定値 3600 のまま |
| 環境変数 `nan` | constructor が `ConfigurationError: Configuration value 'security.rate_limit' must be a finite number, got nan` |
| public setter `inf` | `ConfigurationError: Configuration value 'security.rate_limit' must be a finite number, got inf`。値は 100 のまま |
| 有限 float control | `_load_error` は `None`、`0.25` と `1.5` がそのまま残る |

## 5. 検証結果

実行環境は指定どおり `~/workspace/tmp-work/blncs-venv/bin/python`（Python 3.12.3）を使った。全走時の `TMPDIR` は worktree 内 `.tmp-nonfinite-run` に向け、確認後に削除した。

### 対象テスト（修正後）

```text
TMPDIR=<worktree> ~/workspace/tmp-work/blncs-venv/bin/python -m pytest tests/unit/test_config.py -q
32 passed in 0.37s
```

### pristine 回帰確認

pristine `319fce2` の archive へ今回の `tests/unit/test_config.py` を重ねた一時 tree で実行した。

```text
8 failed, 24 passed in 0.55s
```

### 構文確認

```text
~/workspace/tmp-work/blncs-venv/bin/python -m py_compile blncs/core/config.py tests/unit/test_config.py
py_compile-ok
```

### 全走

```text
TMPDIR=<worktree>/.tmp-nonfinite-run ~/workspace/tmp-work/blncs-venv/bin/python -m pytest
336 passed, 9 skipped, 888 warnings in 121.90s (0:02:01)
PYTEST_EXIT=0
```

件数の比較:

| 対象 | collected | passed | failed | skipped | 根拠 |
|---|---:|---:|---:|---:|---|
| pristine `319fce2` | 336 | 327 | 0 | 9 | レーン指示の基点件数と skip 内訳 |
| 修正後 | 345 | 336 | 0 | 9 | このレーンで実行 |

追加した 9 件分だけ collected が 336 から 345 へ増え、failed は 0 のままだった。skip 9 件は従来の legacy/unified カバレッジ穴で、合格として数えていない。

全走 summary の後に、既存の background cleanup 由来の `ValueError: I/O operation on closed file` logging error が `unified_security` と `unified_performance` から 1 件ずつ出力された。pytest exit は 0 で、今回変更した config の外にある shutdown 出力なので、このレーンでは修正していない。

### 補助確認

- `git diff --check 319fce2..HEAD`: 出力なし。
- `.github/workflows/` は既存ファイルがあり、今回作成も変更もしていない。
- `black --check` は pristine 時点でも `blncs/core/config.py` と `tests/unit/test_config.py` の両方が reformat 対象だった。`flake8` も pristine 時点から多数の既存違反があるため、今回の完了ゲートには使わなかった。依存追加はしていない。

## 6. 選ばなかった案と理由

- 非有限を 0・最大値・既定値へ黙って置き換える案: 指示で禁止されており、設定の意味を失うため選ばなかった。
- `rate_limit` など既知項目だけを個別検査する案: unknown/custom 設定や nested container に同じ欠陥が残るため選ばなかった。現行コードにも無限大を正当な意味として使う設定項目は見つからなかった。
- ファイル読込で constructor を必ず例外終了させる案: 第48波以前からある unparseable config の fail-safe 契約（既定値へ退避し、`_load_error` と integrity error に理由を残す）を変えるため選ばなかった。データ自体は採用せず、理由つきで拒否する現行形に留めた。
- dict/list だけを走査する案: direct dict import の tuple、YAML `!!set` の set を抜け道として残すため選ばなかった。
- dataclass の `__setattr__` まで変更する案: `config.security.rate_limit = nan` のような直接代入まで防げる一方、全 dataclass 代入の挙動を変える広い変更になり、今回のファイル/import 境界を超えるため選ばなかった。
- mapping key の型まで含めた schema 検証へ拡大する案: 非有限な「値」の欠陥とは別の構造検証であり、既存の key 型ポリシーを推測で変えるため選ばなかった。
- backup、PaymentManager、REST API Origin、README の backup コマンド例への変更: 今回の対象外として明示されているため触らなかった。

## 7. 暗黙の不変条件

- 正常な有限値の読込、import、環境変数 override、public setter、保存、意味は変えない。
- 非有限値は別値へ置き換えず、path と理由つきで拒否する。
- import の検証失敗時には dataclass、raw config、保存ファイルを先に書き換えない。
- public setter の検証失敗時には既存値を書き換えない。
- ファイル読込の fail-safe 構造は変えない。不正ファイルデータは採用しないが、理由を `_load_error` と integrity check に残す。
- 既存の構造検証（root object、section object、深さ・循環制限）の意味は変えない。
- 依存追加、バージョン変更、README/公開仕様の変更、`.github/workflows/` の新規作成はしない。

## 8. 自己レビュー

- helper は scalar の非有限値を見つけた時点で `ConfigurationError` を返し、値の正規化やコピーを行わない。有限入力の object identity や内容を変えない。
- container 走査は iterative で、共有構造を二度走らず、cyclic 構造でも停止する。dict/list の cyclic input は既存の `_validate_config_nesting` が先に拒否する。
- import は検証後に `_raw_config` を置き換えているため、非有限で失敗した入力が部分適用されないことをテストで固定した。
- YAML `!!set` は順序を持たないため、エラー path は個別 key を偽って推測せず `<set-element>` とした。原因値自体は `got inf` の部分で特定できる。
- 検査対象は Python の `float` に限定した。`Decimal('NaN')` など別数値型は JSON/YAML の通常読込では生成されず、今回の「非有限 float」の範囲外である。
- mapping key は設定項目名であって数値設定値ではないため、今回の走査対象に入れていない。key 型全体の schema は別問題である。
- `config.security.rate_limit = float("nan")` のような dataclass 属性への直接代入は、公開 setter を介さない内部操作であり、今回の境界では防いでいない。これを防ぐには dataclass 全体の代入契約を変える必要がある。
- `restore_from_backup` は backup 機能として今回の対象外であり触っていない。restore 後の `reload()` はファイル読込検証を通るが、backup ファイルの copy 自体の扱いは本レーンでは検証・変更していない。

## 9. ループへの還元

- 分類: P-02（値域検証の欠落）。構造検証を通っても、数値として意味を持たない `nan` / `±inf` が設定値として残る事例だった。
- 再発点検: 入力境界を検査するときは、file/import だけでなく、environment override と public mutation helper も列挙する。JSON/YAML の表現だけでなく、direct dict import にだけ現れる tuple/set 系 container も probe 対象にする。
- 再発点検: JSON では `NaN` / `Infinity` のほか、有限に見える `1e999` が Python では `inf` になり得る。YAML では `.nan`、`.inf`、`-.inf`、`!!set` を使うと parser 実装経路の抜けを見つけやすい。
- 再発点検: 「有限な数値か」と「宣言された型か」は別の検査である。今回は設定値一般の有限性だけを扱い、各項目の int/str/bool schema までは推測で広げなかった。
- 次の種候補: dataclass 属性への直接代入を公開契約とみなすか、backup restore が不正ファイルを copy してから reload する挙動を backup レーンでどう扱うかは、それぞれ別スコープとして本体側で判断する価値がある。

## 10. 未検証の範囲

- 実 Lightning Network ノード、本番サービス、コンテナ、systemd、Kubernetes への接続・デプロイ確認はしていない。
- `security.rate_limit` を含む各設定項目の downstream consumer への実運用影響は、unit test と probe を超えて確認していない。
- backup、REST API Origin、README backup コマンド例など、明示的に対象外とされた残件には触れていない。
