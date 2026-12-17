# BLNCS RSI 初回実測レポート

- レーン: `lane/blncs-rsi-measure-2`
- 対象: BLNCS pristine main `074b9ea`
- 実測日: 2026-12-17
- 実施範囲: pristine 実測、`~/workspace/github-rsi/patterns.md` P-01〜P-13 と BLNCS 応用候補の適用、実証済み欠陥のうち 1 件だけ修正

## 1. pristine 実測

### 実行環境と入口

- Python: `~/workspace/tmp-work/blncs-venv/bin/python`（Python 3.12.3）
- pytest: 9.2.0
- 実行コマンド: `TMPDIR=<worktree>/.tmp ~/workspace/tmp-work/blncs-venv/bin/python -m pytest`
- 事前の想定どおり pytest 入口と venv は使えた。`pytest.ini` と `pyproject.toml` の両方があり、実行時には `configfile: pytest.ini (WARNING: ignoring pytest config in pyproject.toml!)` と出た。
- 想定との差: `pytest.ini` に `testpaths = tests` とあるにもかかわらず、実際の収集には `tests/` 配下だけでなく、worktree 直下の `test_i18n.py`、`test_maintenance.py`、`test_system_recovery.py` も含まれた。今回は実態どおり「`python -m pytest` で収集される全件」を自前テスト全走として扱った。

### 結果（変更前 pristine main `074b9ea`）

- collected: 316
- passed: 307
- failed: 0
- skipped: 9
- warnings: 819
- 実行時間: 115.61 秒
- 終了コード: 0

失敗は 0 件だったため、環境要因と実欠陥の切り分けが必要なテスト失敗はなかった。

9 件の skip はすべて `tests/test_unified_comprehensive.py` 側の `IMPORTS_OK` 条件に見える。個別 import probe では `blncs.core.simple_error_handler` と `blncs.core.unified_config` が pristine main に存在せず `ModuleNotFoundError` となった。したがって、これは VM 依存の欠落ではなく、現行リポジトリに対する legacy/unified テストのカバレッジ穴である。pytest 上は意図的 skip として失敗扱いにならないが、この 9 件は「実測できた」とは扱わない。

pytest 完了後、 pristine でも修正後でも stdout/stderr の末尾に `ValueError: I/O operation on closed file` を伴う logging error が 2 件出た（`unified_security` と `unified_performance` の background cleanup）。pytest の終了コードは 0 でありテスト失敗ではない。今回は再現確認に留め、原因切り分けや修正はしていない。

## 2. patterns.md 適用結果

「当たった」は、コード観察だけでなく probe または既存テストとの突き合わせで裏が取れたものを示す。実装は最大 1 件の指示なので、当たったものの全ては直していない。

| pattern | 結果 | 実測・観察 |
| --- | --- | --- |
| P-01 読み込み経路が複数あり、片方だけ守りが直っている | **当たった（修正対象）** | `blncs/core/backup_manager.py` は staging 経由、`blncs/core/disaster_recovery.py` は staging／件数確認を持つが、`blncs/utils/lightweight_backup.py` の tar/tar.gz 復元だけが直接 `target.parent` へ `extractall` していた。破損 tar.gz probe で、途中の `first.txt` だけが既存ファイルを上書きすることを pristine で確認した。 |
| P-02 配列は検証するが要素は検証しない | **当たった（未修正）** | `PaymentManager.load_payments` は壊れた entry を skip するが、`PaymentRecord(**payment_data)` のフィールド値は検証しない。`amount=None` の succeeded payment が drop 数 0 で読み込まれ、`get_payment_stats()` が `TypeError: unsupported operand type(s) for +: 'int' and 'NoneType'` になることを probe で確認した。 |
| P-03 形の検証に深さ上限がない | **部分的に当たった（未修正）** | 設定ファイル側には `_MAX_CONFIG_NESTING_DEPTH = 100` と iterative な cycle/depth 検査がある。一方、`DataValidator.validate_json_data` → `sanitize_json` には深さ上限がなく、深さ 1200 の dict probe で `RecursionError` になった。ただし現行コード内の実使用経路は見つけられていない。 |
| P-04 保存データの形を、読み込み入口で検証していない | **当たった（未修正）** | ファイルからの設定読込は `_validate_loaded_config_data` を通るが、`import_configuration` は root が dict かだけを見て同じ構造検証を通さない。`{'lightning': ['not', 'object']}` の import probe は `ConfigurationError: Import failed: 'list' object has no attribute 'items'` となり、理由の分かる構造検証ではなかった。payment/invoice の永続化レコードも dataclass コンストラクタ通過以上の値域検証がない。 |
| P-05 書き込み側の不変条件を、読み込み側が呼んでいない | **独立には当たらなかった** | `simple_cache` は `_serialize_cache_value` / `_deserialize_cache_value`、auth storage は `to_dict` / `from_dict` の対で読み書きしていた。P-01/P-04 に重なる経路差はあったが、正規化関数だけが読込側で素通しになる独立例は今回確認できなかった。 |
| P-06 バックアップは作るが、復元できることを確かめていない | **当たった（修正対象）** | 正常系の復元テストはあったが、lightweight の tar/tar.gz 破損復元は未カバーだった。破損 tar.gz の probe で復元失敗後に既存ファイルが書き換わることを確認した。 |
| P-07 生成ファイルの権限・属性が複製や移動で伝播しない | **当たった（未修正）** | mode 0600 の source を圧縮 backup すると、生成された `.gz` と manifest は umask 022 probe で 0644、backup dir は 0755 だった。非圧縮 copy は `copy2` で 0600 を保持した。README は `backups/` の権限を最小限に保つ運用を求めているが、生成物自体は umask 依存だった。 |
| P-08 境界チェックが Host だけで Origin を見ていない | **当たった（未修正）** | Flask test client probe では、trusted host 相当の `localhost` からの `GET /health` は 200、evil host は 400、valid host + `Origin: http://evil.example` は 200 だった。evil origin には `Access-Control-Allow-Origin` が付かないだけで、サーバー側では実行済みになる。state-changing endpoint の実害確認や exploit 確認はしていない。 |
| P-09 手書きパーサーは実パーサーに負ける | **当たらなかった** | URL 分解箇所を grep し、確認した主な経路（`input_validator`、`lightning_api`、`gui/net_utils` 等）は `urllib.parse.urlparse` を使っていた。`@` split で host を取る手書き分解は見つからなかった。 |
| P-10 特殊用途 IP 範囲の素通り | **限定的に当たった（未修正）** | Python 3.12 では `203.0.113.10` と `198.18.0.1` は `is_private` 扱いになるが、`100.64.0.1`（CGNAT）は `SecurityValidator.validate_ip_address` で warning なしの valid だった。ただしこの validator を拒否境界として使う SSRF guard は今回確認できず、実害は未確認。 |
| P-11 ストレージ例外の無言化 | **対象外／当たらなかった** | repo 内に `localStorage` / `sessionStorage` / `indexedDB` の使用はなかった。 |
| P-12 看板と実態のずれ | **当たった（未修正・約束変更側へ分離）** | README の Backup & Recovery 節は `python blncs_main.py backup list` と `backup verify <backup_id>` を示すが、実 CLI は `backup --list` 形式で、両コマンドとも probe で exit 2 だった。README 修正は看板・公開文書の変更に近く、今回の実装対象から外した。 |
| P-13 壊れた1行・1値での全滅と無言の化け | **当たった（1件修正、他は未修正）** | 破損 tar.gz 復元で、途中まで展開できた部分が既存ファイルを上書きした（修正対象）。また P-02 の `amount=None`、P-04 の import 経路も同型。 |

### BLNCS 応用候補（config float 非有限値）

`patterns.md` 末尾の BLNCS 応用候補を現行 main で再確認した。`BLNCS_SECURITY_RATE_LIMIT=nan` を置くと、`_convert_env_value` は `float('nan')` を返し、`ConfigManager._validate_config()` は受理した。`blncs_main.py` の診断条件 `config.get('security.rate_limit', 0) > 0` は `nan > 0` が False なので「Rate limiting not configured」側へ倒れる。

ただし現行 main でこの `security.rate_limit` が実際の rate limiter 設定へ配線されている経路は見つからず、確認できた実害は診断表示と設定値の型/有限性検証漏れに留まった。直接のデータ損失が実証できた復元欠陥を優先し、これは未修正で残す。

## 3. 実装した 1 件

### 内容

`blncs/utils/lightweight_backup.py` の tar/tar.gz 復元を、直接 `target.parent` に展開する方式から staging 経由へ変更した。

- 新しい `_extract_tar_archive` で一時ディレクトリへ全量展開する。
- 既存の `filter="data"` による containment を維持する。
- 展開が最後まで成功した後だけ、`shutil.copytree(..., dirs_exist_ok=True, symlinks=True)` で従来どおり target.parent へマージする。
- gzip/tar 破損が検出された場合は、既存の復元先へ 1 ファイルも書かない。
- 正常な tar/tar.gz の復元意味論（上書きマージで、余分な既存ファイルを消さない）は変えない。

`tests/unit/test_lightweight_backup.py` に、圧縮 stream が途中で切れた 2 ファイル tar.gz を使う回帰テストを 1 件追加した。

### 負の確認（修正前）

追加テストを pristine 実装へ当てると、意図どおり失敗した。

- `tests/unit/test_lightweight_backup.py`: 6 passed / 1 failed
- 失敗内容: 既存ファイルの内容が `existing-good` ではなく `backup-first` に書き換わっていた。

### 修正後の検証

個別テスト:

- `tests/unit/test_lightweight_backup.py`: 7 passed

全件テスト:

- collected: 317
- passed: 308
- failed: 0
- skipped: 9
- warnings: 819
- 実行時間: 99.16 秒
- 終了コード: 0

テスト数は pristine の 316 から 317 へ 1 件増え、減少していない。assertion 削除、skip 追加、mock による隠蔽はしていない。

## 4. 選ばなかった案と理由

| 案 | 選ばなかった理由 |
| --- | --- |
| `import_configuration` に `_validate_loaded_config_data` を通す | 実害は確認できたが、復元時の既存データ上書きほど直接ではない。最大 1 件のため今回は残した。 |
| payment/invoice の要素型・値域検証 | `amount=None` で後続統計が落ちることを確認できたが、データ損失型ではなく影響面の切り分けが残る。 |
| `DataValidator` の深さ上限 | probe では落ちたが、現行コード内の到達経路を確認できなかった。 |
| REST API の Origin 拒否 | セキュリティ上重要だが、既存クライアント互換性と認証/CORS設計を含む挙動変更になる。実害確認も state-changing endpoint まで進んでいない。 |
| backup 生成物の権限固定 | 単純な chmod に見えるが、運用 group 共有を許す設計かどうかの判断が要る。README は運用権限を求めるだけで生成物の仕様までは明示していない。 |
| README の backup コマンド修正 | 実態とのずれは検証済みだが、公開文書・看板側の変更として分離した。 |
| 非有限 float の設定検証 | `nan` の受理は再現したが、現行 main で実害が確認できたのは診断表示までで、実 rate limiter への配線は見つからなかった。 |

## 5. 暗黙の不変条件

この repo で今回壊してはいけない前提として、少なくとも次を維持した。

- テストを弱めない。件数を減らさない（316 → 317）。
- `tar.extractall(..., filter="data")` による path containment を外さない。
- 復元は「置き換え」ではなく既存ディレクトリへのマージ意味論を保つ。壊れたアーカイブを拒否しても、正常アーカイブでは従来どおり既存ファイルを上書きし、無関係な既存ファイルは消さない。
- `.tar.gz` と `.tar` の両方で同じ防御を通す。
- `.gz` 単体ファイル用に既存の「一時ファイルへ完全展開してから replace」する防御を変えない。
- 配布・デプロイ設定、バージョン番号、README の製品約束、公開 API の意図的な仕様変更には触れない。
- `.github/workflows` は今回作成も変更もしない。
- 秘密情報を追加しない。

## 6. 未検証・残っている観測

- staging 後の `copytree` 自体が途中で失敗する場合（disk full、権限、壊れた symlink 等）は、依然として部分的なマージになりうる。今回の修正は「アーカイブ破損の検出前に既存ファイルを書かない」ことまでで、ファイルシステム障害時の atomic なディレクトリ切替ではない。
- `restore_backup(backup_path, target_path)` は backup id ではなく standalone path を受け取るため、期待ファイル数や checksum を API 上は必ず持たない。gzip 自体が正しく終了し、tar 側だけがメンバー境界で欠けた入力をどこまで検出できるかは未検証。
- `LightweightBackupManager` に `_encrypt_file` 呼び出しはあるが、今回は encryption backup の作成/復元を実走していない。
- REST API の Origin 問題について、state-changing endpoint での実害、認証有無別の影響、既存 GUI からの Origin 値は未検証。
- 9 件の unified comprehensive skip は未実測のまま。該当 module が optional legacy なのか、削除漏れなのかは判断していない。
- 実 Lightning ノード、実 Redis、実 Postgres、外部ネットワークを使う経路は今回の全件 pytest の範囲を超えるため未検証。

## 7. ループへの還元（RSI の型として効きそうな学び）

1. **復元修正は兄弟実装へ横展開して probe する。** P-13 の「復元の部分上書き」が core/disaster 側で直っていても、lightweight/simple 等の sibling に同じ欠陥が残る。今後は「同じ操作の実装列挙 → 各実装に同じ破損入力 probe」を P-01/P-13 の標準手順として強めるとよい。
2. **負の確認は『既存データが守られる』を直接 assert する。** 単に `restore is False` では、部分上書き後に False を返す実装を見逃す。既存ファイル内容と、後続ファイルが出ていないことの両方を見る必要がある。
3. **pass/skip の内訳だけでは実測不足を見える化できない。** 今回の 9 skip は missing optional/unified modules が原因だった。RSI の実測では skip 理由と「その領域を未測定とみなすか」を state に残す価値がある。
4. **pytest 設定はファイルの存在ではなく実収集で確認する。** `testpaths` の記載があるのに root 直置きテストも入った。今後の初回実測では collected node の上位パス分布を簡単に確認すると、入口の誤解を防げる。
5. **単体 path ベースの復元 API は検証情報を持てない。** checksum や期待メンバー数が manifest 側にあっても、standalone path を受け取る API だと復元時に使えない。次の型として「検証メタデータが restore API の入力に乗っていない」を catalogue 候補にできる。
