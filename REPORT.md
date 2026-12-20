# BLNCS 欠陥パターン棚卸しレポート（第245波）

- レーン: `lane/blncs-pattern-sweep2`
- 基点: `origin/main` `06cf3a9`（作業開始時 clean）
- 実施日: 2026-12-20
- 実施範囲: バックアップ保存・復元・検証の各経路と、その manifest/metadata/CLI/API/scheduler 接続部
- 備考: `REPORT.md` と `LANE-CHECKPOINT.md` はこの repo で tracked なので、指示どおり更新対象に含めた。

`patterns.md` は作業ツリー内に存在しなかった。したがって、セッション指示に明示された4型――黙って別値化、黙って空化、上限なし、検証の非対称――だけを棚卸し基準として使った。`P-13` という番号自体の原文定義は確認できなかったため、本報告では番号へ確定的な対応付けをせず、各項目をこの4型の意味で記録する。

## 1. pristine で再現した実害

修正前のブランチで、次を probe または先に追加した回帰テストで再現した。

| 経路 | pristine の実測 |
|---|---|
| `ConfigManager.restore_from_backup` | 構造的に不正な backup（top-level list）でも restore が return し、active config ファイルは不正内容へ書き換わった。`load_error` に理由が残る一方、ファイル自体は失われた。 |
| `BackupManager.create_backup` | source が全部存在しないのに `success=True, file_count=0` の empty tar を作った。 |
| `BackupManager.list_backups/cleanup_old_backups` | `compression="none"` の backup は directory なので一覧に出ず、retention cleanup でも削除されなかった。 |
| `BackupManager` compressed backup | directory 内の空 directory が archive に入らず、restore 後に消えた。 |
| `LightweightBackupManager.restore_backup` | manifest に checksum がある無圧縮 backup を corruption 後も restore し、target が壊れた内容へ書き換わった。`verify_integrity()` は `False` だった。 |
| 同上 directory restore | `target_path` へ復元せず、archive 内の元 directory 名を `target.parent` 側へ復元した。custom target は作られないのに `True` だった。 |
| lightweight manifest | `timestamp` / `size_bytes` が文字列でも entry として残り、`get_backup_stats()` が `TypeError` になった。 |
| `DisasterRecoverySystem.create_backup` | source が全部存在しないのに completed metadata と空 archive を作った。 |
| disaster metadata | `size_bytes` が文字列でも entry として残り、`get_backup_stats()` が `TypeError` になった。 |
| disaster backup/verify | 空 directory だけの source は directory entry を持たない empty archive になり、作成は completed なのに verify が「empty archive」で restore を拒否した。 |
| `blncs_main.py backup --restore` | 非 SQLite ファイルを active DB へそのまま copy し、「復元完了」と表示した。 |
| `IntelligentBackupManager.execute_backup` | source が全部存在しないのに `True` を返し、metadata だけの空 backup を成功履歴へ入れた。 |

各回帰テストは修正前に少なくとも 1 回失敗させた。代表例は、最初の 3 件で `3 failed`、lightweight directory target で `1 failed`、manifest 型テストで `2 failed`、disaster metadata/missing/empty-directory でそれぞれ `1 failed`、CLI DB restore で `1 failed`、HA missing source で `1 failed`、core uncompressed list/retention で `2 failed`、core empty-directory で `1 failed` だった。

## 2. 修正した欠陥

### 2.1 設定 backup restore の事前検証と atomic 適用

`blncs/core/config.py` の `restore_from_backup` を変更した。

- copy 前に、restore 後に使われる active config suffix と同じ parser（`.yaml/.yml` なら YAML、それ以外は JSON）で backup を読む。
- 既存の `_validate_loaded_config_data` を通し、root/section 構造、深さ、循環、非有限 float を拒否する。
- 不正 backup では active config に触れず `ConfigurationError` を返す。
- copy は同 directory の一時ファイルへ行い、成功後に `replace` する。copy 失敗で active config が truncate されない。

JSON/YAML 両方で valid backup roundtrip が通ることを追加 probe で確認した。

### 2.2 source 全欠損の空 backup を成功扱いしない

次の3系統で、指定 source が全部存在しない場合を失敗にした。

- `blncs/core/backup_manager.py`: `success=False`、理由つき、archive を作らない。
- `blncs/core/disaster_recovery.py`: `None` を返し、metadata/archive を作らない。
- `blncs/core/high_availability_system.py`: `execute_backup` が `False` になり、backup directory を作らない。

一部だけ存在しない場合の扱い（失敗にするか、partial backup として明示するか）は仕様判断なので変えていない。第6節へ分離した。

### 2.3 core backup の uncompressed backup を管理対象にする

`BackupManager.list_backups` が file だけを見ていたため、`compression="none"` の directory backup が見えなかった。file/directory の両方を一覧・retention cleanup の対象にした。type 判定も `.tar.gz` を誤って uncompressed と見ないよう suffixes ベースに直した。

### 2.4 空 directory を backup/restore へ残す

core BackupManager と DisasterRecoverySystem の directory archive に directory entry を入れるようにした。これにより、

- nested empty directory が restore 後にも残る。
- 空 directory だけの disaster backup が、作成では completed・検証では empty、という非対称にならない。

### 2.5 lightweight backup の restore を checksum と target_path に従わせる

`blncs/utils/lightweight_backup.py` を変更した。

- restore 対象が manifest 登録済み backup と一致する場合、保存済み checksum を検査し、不一致なら target に触れず `False` を返す。
- directory archive の復元は、single root directory の内容を要求された `target_path` へ置く。元 directory 名を黙って sibling へ復元しない。
- 登録されていない外部 backup は、これまでどおり archive/container 自体の検証だけで restore する。checksum が存在しないものへ拒否を広げるかは変えていない。

### 2.6 backup manifest/metadata の型不正 entry を隔離する

lightweight manifest と disaster metadata で、dataclass へ入った後の保存 entry を読み込み境界で検査するようにした。

- path/backup_id/backup_path は非空文字列
- timestamp/duration は有限数値
- size/file count は非負整数
- flag は bool
- metadata/source_paths は宣言どおりの container

宣言型を壊す entry は残りの valid entries から隔離し、従来どおり dropped count と warning/print で見えるようにする。valid entry の読み込みは継続する。

### 2.7 CLI の DB restore に SQLite 検証と atomic copy を入れる

`blncs_main.py` の `backup --restore` で、

- SQLite header を確認する。
- read-only open して `PRAGMA integrity_check` が `ok` であることを確認する。
- 非 SQLite または破損 DB は active DB を置き換えず拒否する。
- valid backup は sibling 一時ファイル経由で atomic に置き換える。

SQLite として valid でも schema が BLNCS と互換かどうかは別判断なので扱っていない。

## 3. 経路 × 結果の棚卸し

| 経路 | 正常系 | 欠損/空入力 | 破損・検証 | 本波の結果 |
|---|---|---|---|---|
| CLI `backup --create` | SQLite `VACUUM INTO` で作成 | DB不在時はエラー表示 | 作成された DB は restore 側で SQLite/integrity 検証 | restore の非対称を修正 |
| CLI `backup --restore` | valid SQLite backup は復元 | file 不在は従来どおり拒否 | 非SQLite・破損 DB を拒否、copy は atomic | 修正済み |
| CLI `backup --list/cleanup` | `blncs_backup_*.db` を対象 | 対象なしを表示 | restore 検証とは独立 | 変更なし |
| CLI auto-backup | `auto_*.db` を作成 | 実行時例外は表示 | retention は `auto_*.db` に限定 | 変更なし |
| `ConfigManager.create_backup` | 現在の in-memory 状態を保存 | save 失敗は例外 | backup 内容は restore 前検証で確認 | restore 側を修正 |
| `ConfigManager.restore_from_backup` | valid JSON/YAML roundtrip を確認 | 不存在は拒否 | 不正構造・非有限・深さ異常を active file へ適用前に拒否 | 修正済み |
| scheduler config backup | `ConfigManager.create_backup` を呼ぶ | 失敗は log | restore を行わない | 変更なし |
| core compressed backup | gzip roundtrip 確認 | source 全欠損は失敗 | corrupt gzip/bz2 は staging 失敗で既存ファイルを守る | 全欠損と空 directory を修正 |
| core uncompressed backup | directory backup を作成 | source 全欠損は失敗 | format 検証はないが restore 経路は copy | list/retention 対象化 |
| core list/cleanup | compressed/uncompressed を列挙 | stray file の policy は変えず | type 判定を修正 | 修正済み |
| `ConfigurationBackup` wrapper | core manager へ委譲 | core と同じ | core と同じ | core 側修正を継承 |
| lightweight file gzip backup | valid restore 確認 | source 不在は `None` | gzip error は temp file で既存 target を守る | 既存挙動を維持 |
| lightweight plain file backup | intact backup は restore 可能 | source 不在は `None` | 登録済み checksum 不一致を拒否 | 修正済み |
| lightweight directory backup | tar/tar.gz roundtrip 確認 | source 不在は `None` | tar corruption は staging 失敗で既存 target を守る | target_path 解釈を修正 |
| lightweight manifest | valid entries は reload 可能 | 欠損 file entry は隔離 | 型不正 entry を隔離し stats/sort 破壊を防ぐ | 修正済み |
| lightweight `auto_backup` | 既存 path だけ逐一 backup | 全欠損なら空 list | 個別作成結果を返す | 変更なし |
| disaster create/verify/restore | valid backup は verify/restore | source 全欠損は失敗 | checksum・member count・gzip/tar 完整性を restore 前に確認 | 修正済み |
| disaster empty directory | 空 directory だけでも archive member あり | 全欠損とは区別 | verify の empty archive 判定と整合 | 修正済み |
| disaster metadata | valid entries は reload 可能 | malformed entry は隔離 | 型不正 entry を隔離し stats 破壊を防ぐ | 修正済み |
| disaster retention | timestamp/max count に従う | 不正 timestamp 型は entry 隔離 | 削除は metadata 管理対象のみ | 変更なし |
| `SimpleBackup.backup_file` | file copy と item 返却を実測 | 不存在は warning + `None` を実測 | checksum/restore は持たない | 変更なし |
| `SimpleBackup.create_backup` | cwd top-level files を tar.gz 化 | cwd 構造次第 | size/count 上限なし | 上限 policy は判断保留 |
| `emergency_backup` / simple `auto_backup` | 存在 file だけ backup | 不存在は skip して残りを返す | 成否は返り値の list | 変更なし |
| HA `IntelligentBackupManager` | valid source copy は成功を実測 | source 全欠損は失敗へ修正 | verify/restore 経路は存在しない | 全欠損のみ修正 |
| REST backup function |  underlying `auto_backup` は存在 source を処理 | 全欠損なら 400 | 一部欠損の通知なし | API route 未登録も含め判断保留 |
| `SystemRecovery.BACKUP_DATA` | recovery action として未登録 | 実行時に unregistered failure | backup 実経路ではない | 棚卸し対象外として記録 |

## 4. 修正後の検証

### 対象テスト

```text
~/workspace/tmp-work/blncs-venv/bin/python -m pytest \
  tests/unit/test_config.py \
  tests/unit/test_core_backup_manager.py \
  tests/unit/test_lightweight_backup.py \
  tests/unit/test_disaster_recovery_restore.py \
  tests/unit/test_blncs_main_backup_restore.py \
  tests/unit/test_high_availability_backup.py \
  tests/unit/test_state_loader_resilience.py -q

102 passed, 1 warning in 2.59s
```

warning は既存の SQLAlchemy `MovedIn20Warning` で、今回変更した backup 経路の失敗ではない。

### 追加した回帰テスト

- config: 不正 backup が active config を置き換えず拒否されること
- core backup: source 全欠損、uncompressed list、uncompressed retention、empty directory roundtrip
- lightweight backup: manifest 型不正 2 件、custom directory target、intact plain backup、corrupted plain backup
- disaster recovery: metadata 型不正、source 全欠損、empty directory roundtrip
- CLI DB restore: 非 SQLite 拒否、valid SQLite 許可
- HA backup: source 全欠損

既存テストの assertion 削除、skip 追加、mock による失敗隠蔽はしていない。

### 補助 probe

- valid config backup: JSON/YAML 両方で `api.port` が restore 前の値へ戻ることを確認。
- inventory probe: core partial missing、core destination、SimpleBackup existing/missing、HA destination、lightweight encryption、API route registration を実測。結果は第6節の判断保留へ記録。
- `py_compile` を変更した production/test ファイルへ実行し、`py_compile-ok` を確認。
- `git diff --check` は出力なし（`diff-check-ok`）。

### 全テスト

全テストはサンドボックスで実行した。

```text
~/workspace/test-sandbox/run-in-sandbox.sh "$PWD" ~/workspace/tmp-work/blncs-venv/bin/python -m pytest
385 passed, 9 skipped, 968 warnings in 107.31s (0:01:47)
PYTEST_EXIT=0
```

今回追加した回帰テストは 16 件で、それらを含む全件数が 385 passed / 9 skipped だった。skip 9 件は従来の legacy/unified カバレッジ穴であり、合格として数えていない。summary 後には既存の background cleanup 由来の `ValueError: I/O operation on closed file` logging error が `unified_security` と `unified_performance` から出力されたが、pytest exit は 0 であり、今回変更した backup 経路の外にある shutdown 出力なのでこのレーンでは修正していない。

## 5. 変更しなかった既知の判断保留

セッション指示どおり、次の既知判断群には触れていない。

- 請求書デコードの100倍問題
- ゼロ金額の統一
- その他の BLNCS 判断群

## 6. 今回分離した判断保留（実装しない）

実害または差異は裏取れたが、修正方針が仕様判断を伴うため実装しなかった。

1. **一部 source だけ存在しない backup**
   core/disaster/HA では、1件でも存在すれば残りを黙って skip した partial backup が成功する。API adapter も valid source だけを選び、skip した path を response で明示しない。全部失敗にするか、partial であることを result/response に必須化するかは利用者向け契約の判断である。

2. **`destination_path` の意味**
   core `BackupConfig.destination_path` と HA `BackupJob.destination_path` は実測でも使われず、artifact は manager の `backup_root` 側へできた。ただし constructor 側 root と field のどちらを正式にするかが競合しているため、推測で意味を変えなかった。

3. **lightweight encryption**
   `encrypt=True` かつ key ありで `_encrypt_file` 不在により `None` になることを実測した。暗号化方式・鍵導出・restore 形式を新たに決める必要があり、今回のパターン修正ではなく機能実装になる。

4. **REST `/api/system/backup`**
   docs/README は endpoint を示すが、`create_backup` に `@app.route` がなく、実測でも URL map に backup route はなかった。これはパターン修正ではなく公開 API/セキュリティ境界の有効化判断なので分離した。`FEATURE-MAP.md` にも既知事実として記載がある。

5. **archive/manifest のサイズ・件数上限**
   tar/gzip restore には展開後サイズ、file count、compression ratio の上限がない。zip bomb 相当の実害可能性はあるが、上限値は運用 policy なので今回は設定値を発明しなかった。

6. **manifest/metadata 書き込みの atomicity と backup 成功条件**
   lightweight/disaster とも metadata save が失敗しても backup artifact 自体は成功扱いになり得る。atomic write は改善できるが、「metadata が永続化できなければ backup 全体を失敗とするか」「artifact を削除するか」は transactional 契約の判断である。

7. **HA backup の compression/encryption flag**
   metadata に記録されるだけで実装されていない。どの形式で compress/encrypt し、restore をどう公開するかが未定である。

8. **SimpleBackup retention の対象**
   backup directory 内の全 file を retention 対象にする。専用 directory 前提なら仕様どおりだが、混在を許すなら命名 prefix/manifest 管理へ変える必要がある。

9. **valid SQLite の schema 互換性**
   今回は「SQLite として読め、integrity_check が通る」までを restore 条件にした。schema version/table が BLNCS と互換かまで強制するかは migration policy と一緒に決める必要がある。

10. **timestamp 書式の厳密化**
    disaster metadata では timestamp の型を str に限定したが、ISO parse 可能性や timezone aware 必須化までは legacy entry 互換性の判断が必要なので行わなかった。

## 7. 自己レビュー

- **重複**: lightweight/disaster の shape validator は項目が異なるため局部関数に留めた。共通 helper 化すると core/lightning/utils 間の依存方向を広げるので今回は行わなかった。
- **未使用コード**: 今回追加した関数はすべて restore/load/create の実経路から呼ばれる。既存の `sys` import など未使用候補は今回の対象外で増減させていない。
- **命名**: 既存の `BackupInfo`/`BackupMetadata` と `_validate_*_shape` の命名に合わせた。public API 名は変えていない。
- **例外処理**: restore 前検証では入力不正を明示的に拒否し、copy 失敗時は一時ファイルを掃除する。既存の broad exception を全否定で書き換えると公開挙動が変わるため、今回の境界に限定した。
- **コメント**: 新規の説明コメント追加は避け、既存コメントを削除していない。
- **型**: 保存データの検証は宣言 dataclass 型へ寄せた。bool が int subclass として紛れ込む経路は明示的に拒否した。
- **ログ**: lightweight は既存の print ベース、core/disaster/HA は既存 logger ベースを維持した。logging 方針の統一は別課題。
- **性能**: checksum は登録済み backup restore 時に1回読むだけで、未登録 backup や通常 file copy には追加しない。directory entry の追加は tree 走査内で行い、追加の全走査はしていない。SQLite integrity_check は restore 時のみ行う。
- **安全性**: tar extraction の staging/filter 構造は変えていない。restore の atomic copy は同じ filesystem 内の sibling temporary file 経由にした。

## 8. 未検証の範囲

- 実 Lightning Network ノード、実運用 DB、本番 backup storage、systemd/cron からの自動実行は検証していない。
- REST endpoint 経由の backup 作成は、route がそもそも登録されないことを確認しただけで、認証つき end-to-end backup は検証していない。
- 大容量 archive、zip bomb、権限bit/xattr/ACL、hard link の restore 互換性は検証していない。
- Windows/macOS での atomic replace や SQLite read-only URI は検証していない。
- `BackupManager` の include/exclude pattern 適用下での empty directory 保持は、通常 path の roundtrip を超えて網羅していない。
