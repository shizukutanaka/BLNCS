# BLNCS import_configuration 構造検証レポート（第48波）

- レーン: `lane/blncs-import-validate`
- 対象: BLNCS pristine main `df8bb46`
- 実施日: 2026-12-17
- 実施範囲: 第43波 REPORT.md の P-04 として実測された、`import_configuration` がファイル読込と同じ構造検証を通らない欠陥 1 件だけ

## 1. 欠陥の再確認

pristine `df8bb46` で次の probe を実行し、欠陥を再現した。

```python
config.import_configuration({'lightning': ['not', 'object']}, format_type='json')
```

pristine の実際の例外は次のとおりだった。

```text
ConfigurationError: Import failed: 'list' object has no attribute 'items'
```

これは、import された `lightning` セクションが dict かどうかを検証せず、`_update_dataclass(..., data)` の `data.items()` まで進んでいたためである。利用者から見ると、入力のどこが不正か分からない内部エラーだった。

先に回帰テストを追加し、修正前に `tests/unit/test_config.py` を実行した結果は `1 failed, 22 passed` だった。失敗したのは追加した不正構造 import のテストで、同じ pristine の内部エラー文言を示した。

## 2. 修正内容

`blncs/core/config.py` の `ConfigManager.import_configuration` を変更し、parse 直後かつ `_raw_config` 差し替え前に、ファイル読込と同じ `_validate_loaded_config_data` を通すようにした。

これにより、import でもファイル読込と同じく次の構造検証が効く。

- root が object/dict であること
- 既知の設定セクションが object/dict であること
- 循環参照がないこと
- ネスト深さが上限以内であること

`tests/unit/test_config.py` には次の 2 件を追加した。

1. `lightning` が list の import を、理由の分かる `ConfigurationError` で拒否し、既存 state が置き換えられていないことを確認する回帰テスト
2. 正常な dict import が従来どおり dataclass へ反映され、保存されることを確認するテスト

import 後の意味論（`_raw_config` を import データへ差し替え、dataclass を更新し、検証して保存する従来の流れ）、format 自動判定、JSON/YAML の扱いは変えていない。

## 3. 負の確認

修正後に probe を実行し、`{'lightning': ['not', 'object']}` の import は次の理由付きエラーになった。

```text
ConfigurationError: Import failed: Configuration section 'lightning' must be an object (dict), got list
```

同じ probe で、拒否後も `config.lightning.network` は `testnet` のまま、`config._raw_config['lightning']` は dict のままだった。JSON 文字列での不正 import では、保存先ファイル内容も変わっていないことを確認した。

追加 probe では、文字列入力の root list が `Configuration root must be an object (dict), got list`、過度に深い入力が `maximum supported depth`、循環 YAML alias が `circular reference` で拒否されることを確認した。direct input として list 自体を渡す場合は、従来どおり型チェックで `Invalid config data type` になる。

## 4. 修正後の検証

実行環境は指示どおり `~/workspace/tmp-work/blncs-venv/bin/python`（Python 3.12.3）で、`TMPDIR` は worktree 内 `.tmp` に向けた。

### 個別テスト

```text
TMPDIR=<worktree>/.tmp ~/workspace/tmp-work/blncs-venv/bin/python -m pytest tests/unit/test_config.py -q
23 passed in 0.68s
```

これには、追加した不正構造 import の回帰テストと、正常 import の更新・保存テストが含まれる。

### 構文確認

```text
~/workspace/tmp-work/blncs-venv/bin/python -m py_compile blncs/core/config.py tests/unit/test_config.py
py_compile-ok
```

### 全走比較

pristine 全走は変更着手前に起動し、修正後全走と同じ入口 `python -m pytest` を使った。

| 対象 | collected | passed | failed | skipped | warnings | time | exit |
|---|---:|---:|---:|---:|---:|---:|---:|
| pristine `df8bb46` | 317 | 308 | 0 | 9 | 819 | 159.41s | 0 |
| 修正後 | 319 | 310 | 0 | 9 | 825 | 84.20s | 0 |

失敗集合は両方とも空であり、修正後も空のままだった。テスト件数は追加した 2 件分だけ増えており、減っていない。skip 数は 9 件で変わっていない。

## 5. 選ばなかった案と理由

- `AttributeError` を捕まえて文言だけ翻訳する案: 内部エラーの表示は改善されても、不正データが `_raw_config` へ入ってから失敗する構造は残るため選ばなかった。
- import 専用の構造検証を新たに書く案: ファイル読込用 `_validate_loaded_config_data` と重複し、今後片方だけ直るリスクがあるため選ばなかった。
- import の意味論をマージへ変える案、または置き換え意味論を再設計する案: 今回の欠陥は構造検証欠落であり、意味論変更は指示範囲外のため選ばなかった。
- README、公開仕様、配布設定、バージョン番号の変更: 今回の実装に不要であり、約束変更・配布設定・バージョン番号に触れない指示に反するため行わなかった。

## 6. 暗黙の不変条件

- 正常な import は従来どおり、import データを現在設定へ反映して保存する。
- JSON/YAML の format 判定と `auto` の挙動は変えない。
- `import_configuration` の入力型制約（dict または文字列）は変えない。
- 不正構造の拒否前に現在の設定 state や保存先ファイルを壊さない。
- ファイル読込と import で構造検証の基準を共有する。
- `.github/workflows/` は作らない。CI 定義や配布・デプロイ設定、バージョン番号には触れない。
- テストの弱体化（assertion 削除、skip 追加、mock での失敗隠蔽）はしない。

## 7. 未検証の範囲

- 実 Lightning Network ノードや本番サービスへの接続確認は実施していない。
- コンテナ・systemd・Kubernetes などへの実デプロイ確認は実施していない。
- 上記以外で今回変更していない next_focus の項目（PaymentManager の要素値域、生成物の権限、Origin、非有限 float、README のコマンド例）は、このレーンでは検証・修正していない。
