# BLNCS 機能地図（FEATURE-MAP）

作成日: 2026-12-14。対象コミットは `2d386c567416f7d74e7524642a1759e87b55ee3f`（`origin/main`）に `FEATURE-MAP.md` だけを足した状態。値は Python 3.12.3、`requirements-dev.txt` を入れた仮想環境で実測したものと、現行コードを grep/読解して確認したものだけを記す。実機の Lightning ノードでは測っていない。

> この地図は「現状どこから何に辿り着けるか」を示すもので、機能が完成していることの保証ではない。実測で失敗した入口は、失敗した事実ごと記す。

## 1. 機能一覧

### 1.1 実行入口

| 機能 | 到達方法 | 識別子 | 備考（実測・上限） |
|---|---|---|---|
| 統合CLI | `python3 blncs_main.py <command>` | `main()`、`blncs_main.py` | 27個の正規コマンド。`--help` と `--version` は exit 0 を実測。バージョンは `BLNCS v2.0.0`。 |
| APIサーバー | `python3 blncs_main.py server --auth-token <admin-token>` または `BLNCS_CLI_TOKEN` | `cmd_server()`、`create_app()` | 実測: `127.0.0.1:8080` で起動し `GET /health` が 200。`server` は `admin` 権限必須。Flask開発サーバー。 |
| Webダッシュボード | `python3 blncs_main.py dashboard --port 8099` → `http://localhost:8099/` | `cmd_dashboard()`、`create_dashboard_app()` | 実測: `/` が 200、22,318 bytes。カード内のデータ取得は認証付きAPIへ進む。 |
| Tkinterダッシュボード | `python3 blncs_gui.py` | `create_dashboard_gui()`、`DashboardGUI` | 実測失敗: `gui_components` から `ModernTable` を import できず起動前に終了。画面到達は未検証。 |
| 高速CLI（代替） | `python3 blncs_fast.py <command>` | `BLNCSCLIOptimized` | `auth create` は実測成功。`start/check/info/invoice/pay/channel/benchmark` は `blncs.utils.simple_logger` 不在で実測失敗。 |
| 個人向けCLI（代替） | `python3 blncs_personal.py <command>` | `cli()` | `--help` は出る。`status/token/tokens` は `blncs.core.personal_auth` 不在で実測失敗。 |
| パッケージCLI | `python3 -m blncs`、またはインストール後の `blncs` | `blncs/__main__.py`、`blncs.cli.main:main` | 実測失敗: `get_system_health` を `blncs.core.health` から import できない。`pyproject.toml` の script は `blncs` だけ。`setup.py` には `blncs-daemon` 等もあるが、その参照先 `blncs/daemon/main.py`、`blncs/monitoring/main.py`、`blncs/setup/main.py` は存在しない。 |
| 旧統合入口 | `python3 blncs_unified.py --mode status` | `blncs_unified.py` | 実測失敗: `NoneType` を await する TypeError。 |
| 本番入口（代替） | `python3 blncs_production_main.py --validate` | `blncs_production_main.py` | 実測失敗: 標準 `logging.Logger` に無い `create_context` / `category` を使う。 |

### 1.2 統合CLIのコマンド

認証が要るコマンドでは、`--auth-token` または環境変数 `BLNCS_CLI_TOKEN` に `SimpleAuth` のAPIキーを渡す。権限判定は `_determine_cli_permission()`、強制は `_enforce_cli_permission()`。

| 機能 | 到達方法 | 識別子 | 備考（実測・上限） |
|---|---|---|---|
| 状態表示 | `python3 blncs_main.py status`（別名 `s`） | `cmd_status()` | 実測 exit 0。CPU/メモリ/ディスク、キャッシュ、設定要約を表示。初回は `data/` と `config/blncs.json.sha256` を作る。 |
| 詳細ヘルス | `... health`（`h`） | `cmd_health()` | 実測 exit 0 だが、この環境では score 40/100。`SimpleConfig.validate_configuration_integrity` と `UnifiedDatabase.disconnect` が無い、API未起動、メモリ高負荷が出た。 |
| システム情報 | `... info`（`i`） | `cmd_info()` | 実測 exit 0。OS、Python、BLNCS、DB、キャッシュ、依存関係を表示。 |
| 内蔵テスト起動 | `... test` | `cmd_test()` | コマンド存在は確認。個別実行結果は未確認。repo全体のテストは「確かめ方」を参照。 |
| 設定表示・変更 | `... config [--get KEY] [--set KEY VALUE] [--template] [--reload] [--watch ...]`（`c`） | `cmd_config()` | 書込み系 (`--set`, `--template`, watch start/stop) は `write` 権限。個別実行は未確認。 |
| キャッシュ操作 | `... cache [--clear] [--stats] [--db-optimize]` | `cmd_cache()` | `--clear` と `--db-optimize` は `write` 権限。個別実行は未確認。 |
| 設定検証 | `... validate [--config PATH]` | `cmd_validate()` | 個別実行は未確認。 |
| 性能情報 | `... performance [--stats] [--system]` | `cmd_performance()` | 個別実行は未確認。 |
| Lightning請求書作成 | `... invoice --amount N [--memo TEXT] [--qr]`（`inv`） | `cmd_invoice()` | `write` 権限。有効トークンで実測したが、`quick_connect` が `simple_client` に無く exit 1。QRでも `blncs.utils.simple_qr` が無い。 |
| Lightning支払い | `... pay --invoice <bolt11>`（`p`） | `cmd_pay()` | `write` 権限。有効トークンで実測したが、`quick_connect` 不在で exit 1。 |
| Lightning残高 | `... balance`（`bal`, `b`） | `cmd_balance()` | 実測 exit 1。`quick_connect` 不在。 |
| Lightning接続確認 | `... connect [--host H] [--port N]`（`conn`） | `cmd_connect()` | 実測: `localhost:10009` 未到達で exit 0のまま失敗メッセージ。コード上はネットワーク到達後に `SimpleLightningClient(host, port)` と2引数で呼ぶが、コンストラクタは `config` 1個だけなので、成功経路はこの呼び出し不整合もあって未検証。 |
| BOLT11デコード | `... decode [invoice]`（`d`） | `cmd_decode()` | 実測 exit 1。`quick_connect` 不在。 |
| 支払い履歴 | `... history [--limit N]`（`hist`） | `cmd_history()` | 既定 `--limit 10`。個別実行は未確認。 |
| DBバックアップ | `... backup [--create] [--list] [--restore --file F] [--cleanup --keep N] [--auto ...]`（`bak`, `bk`） | `cmd_backup()` | 作成・cleanup・auto start/stop は `write`、restore は `admin`。既定保持数は `backup.keep_count` または 7。個別実行は未確認。 |
| QR生成 | `... qr DATA [--output PATH]` | `cmd_qr()` | 実測 exit 1。`blncs.utils.simple_qr` が存在しない。 |
| CLIヘルプ | `... help [topic]` | `cmd_help()` | 個別実行は未確認。 |
| 保守タスク | `... maintenance [--list] [--run TASK_ID ...] [--bundle LEVEL] [--json]` | `cmd_maintenance()`、`maintenance_cmd.py` | `--run` / `--bundle` は `admin`。個別実行は未確認。 |
| ログ操作 | `... logs [--action view,clear,rotate,stats] [--lines N]` | `cmd_logs()` | 既定 `view`、50行。`clear` / `rotate` は `write`。個別実行は未確認。 |
| 診断 | `... diagnose`（`diag`） | `cmd_diagnose()` | 個別実行は未確認。 |
| レポート | `... report [--type summary,logs,performance]`（`rep`） | `cmd_report()` | 個別実行は未確認。 |
| 監視ループ | `... monitor [--interval N]`（`mon`） | `cmd_monitor()` | 既定 5 秒。個別実行は未確認。 |
| 自動化タスク | `... automation <start,stop,status,list,enable,disable> [--task T]`（`auto`） | `cmd_automation()` | 個別実行は未確認。 |
| 監査 | `... audit <check,monitor,report> [--hours N]`（`sec`） | `cmd_audit()` | 既定 `check`、24時間。個別実行は未確認。 |
| Webダッシュボード | `... dashboard [--host H] [--port N] [--open-browser]`（`web`） | `cmd_dashboard()` | 実測起動。既定 `localhost:8080`。 |
| 認証失敗制御 | `... security [--show-auth-limits] [--set-auth-limits MAX WINDOW] [--reset-auth-failures]` | `cmd_security()` | 変更・reset は `admin`。個別実行は未確認。 |

### 1.3 REST API

入口は `blncs.api.unified_rest_api.create_app()`。実測では 41 routes（Flaskの `/static/<path:filename>` を含む）、うちアプリ固有は 40 routesだった。`/health` 以外の一覧にあるAPIは `_auth.require_auth()` 付きで、APIキーは `X-API-Key`、`Authorization: Bearer`、または `api_key` クエリから読む（`_extract_api_key_from_request()`）。

個別応答の実測は、明示がある場合を除き Flask `test_client` によるもの。REST側の `/health` と、別アプリであるdashboard側の `/` だけは実際に起動した開発サーバーへ curl して確認した。

| 機能 | 到達方法 | 識別子/権限 | 備考（実測・上限） |
|---|---|---|---|
| ヘルスチェック | `GET /health` | `health()`、認証なし | 実測 200。例: database/cache/lightning が ok/available。 |
| API情報 | `GET /api/info` | `info()`、read | 認証なし実測 401。認証付き成功は未確認。 |
| キャッシュ統計 | `GET /api/cache/stats` | `cache_stats()`、read | 未確認。 |
| キャッシュ消去 | `POST /api/cache/clear` | `cache_clear()`、write | 未確認。 |
| 設定取得 | `GET /api/config` | `get_config()` / `get_configuration()`、read | 同じパスが2回登録される。実測は先に登録された `get_config` に届き、500: `ConfigManager.get_section` 不在。 |
| Lightningノード情報 | `GET /api/lightning/info` | `lightning_info()`、read | 実測 200（mock）。`BLNCS-Mock-Node`、testnet、active channels 4。 |
| Lightning残高 | `GET /api/lightning/balance` | `lightning_balance()`、read | 実測 200（mock）。total 10,000,000 / confirmed 9,500,000 / unconfirmed 500,000 sats。 |
| Lightning請求書作成 | `POST /api/lightning/invoice` | `create_invoice()`、write | 実測 500。mock内部でInvoiceは作られるが、`InvoiceStatus` と datetime がJSON化できない。 |
| Lightning支払い | `POST /api/lightning/pay` | `pay_invoice()`、write | 2段階。1回目は 428 + `confirmation_token` を実測。2回目は `PaymentStatus` がJSON化できず実測 500。実機支払いは未検証。 |
| チャネル一覧 | `GET /api/lightning/channels` | `lightning_channels()`、read | 実測 200（mock）。 |
| 持続可能性分析 | `GET /api/analytics/sustainability` | `get_sustainability_analytics()`、read | `SimpleLightningClient.get_sustainability_metrics()`。未確認。 |
| 予測分析 | `GET /api/analytics/predictive?horizon=24h` | `get_predictive_analytics()`、read | 既定 horizon `24h`。未確認。 |
| ブロックチェーン相互運用 | `GET /api/analytics/interop` | `get_blockchain_interop_analytics()`、read | 現状は固定で `{"interop_status":"active"}` を返す実装。未確認。 |
| モバイル適合分析 | `GET /api/analytics/mobile` | `get_mobile_compatibility_analytics()`、read | `get_mobile_compatibility_status()`。未確認。 |
| コンプライアンス状態 | `GET /api/compliance/status` | `get_compliance_status()`、read | mock clientの同名メソッド。未確認。 |
| Zero Trust状態 | `GET /api/security/zero-trust` | `get_zero_trust_status()`、read | mock clientの同名メソッド。未確認。 |
| 拡張分析 | `GET /api/analytics/enhanced` | `get_enhanced_analytics()`、read | 未確認。 |
| AI洞察 | `GET /api/ai/insights` | `get_advanced_ai_insights()`、read | 未確認。 |
| エッジ状態 | `GET /api/edge/status` | `get_edge_computing_status()`、read | 未確認。 |
| 量子状態 | `GET /api/quantum/status` | `get_quantum_computing_status()`、read | 未確認。 |
| 高度ブロックチェーン | `GET /api/blockchain/advanced` | `get_advanced_blockchain_integration()`、read | 未確認。 |
| 包括的持続可能性 | `GET /api/sustainability/comprehensive` | `get_comprehensive_sustainability()`、read | 未確認。 |
| 連合学習状態 | `GET /api/ai/federated` | `get_federated_learning_status()`、read | 未確認。 |
| observability状態 | `GET /api/observability/status` | `get_observability_status()`、read | 未確認。 |
| 自動スケーリング状態 | `GET /api/scaling/status` | `get_auto_scaling_status()`、read | 未確認。 |
| コラボレーション状態 | `GET /api/collaboration/status` | `get_collaboration_status()`、read | 未確認。 |
| 高度UX状態 | `GET /api/ux/advanced` | `get_advanced_ux_status()`、read | 未確認。 |
| QA/テスト状態 | `GET /api/qa/testing` | `get_testing_qa_status()`、read | 未確認。 |
| 性能最適化状態 | `GET /api/performance/optimization` | `get_performance_optimization_status()`、read | 未確認。 |
| システムメトリクス | `GET /api/system/metrics` | `get_metrics()`、read | 実測 500。`blncs.core.metrics` が存在しない。 |
| システム最適化 | `POST /api/system/optimize` | `optimize_system()`、write | `fast_startup.PerformanceOptimizer`。未確認。 |
| WebSocket状態 | `GET /api/websocket/status` | `websocket_status()`、read | 未確認。 |
| ログ分析 | `GET /api/logs/analyze` | `analyze_logs()`、read | 未確認。 |
| ログレポート | `GET /api/logs/report` | `generate_log_report()`、read | 未確認。 |
| 設定検証 | `POST /api/config/validate` | `validate_configuration()`、read | writeではなくread権限。未確認。 |
| システム診断 | `GET /api/system/diagnostics` | `system_diagnostics()`、read | 未確認。 |
| リアルタイムメトリクス | `GET /api/metrics/realtime` | `get_realtime_metrics()`、read | `RealtimeMetricsCollector`。未確認。 |
| メトリクス要約 | `GET /api/metrics/summary?hours=1` | `get_metrics_summary()`、read | 既定 1時間。未確認。 |
| メトリクス出力 | `POST /api/metrics/export?path=name.json` | `export_metrics()`、write | 出力はカレントの `exports/` 内 `.json` に制限。未確認。 |

コード上には `GET /api/docs` と `GET /api/docs/openapi.json` もあるが、`create_app()` 内の `return app` より後に定義されているため登録されない。実測は両方 404。同様に `create_backup()` 関数はあるが `@app.route` が無く、バックアップAPIへ到達できない。

### 1.4 Webダッシュボード画面

`create_dashboard_app()` は `/` と `/dashboard` で `blncs/web/dashboard.html` を返す。実測で `/` は 200。HTML内の識別子は以下。

| 機能 | UIでの到達方法 | 識別子 | 備考 |
|---|---|---|---|
| システム状態カード | ダッシュボード先頭の System Status カード | `#system-card`, `#cpu-usage`, `#memory-usage`, `#disk-usage`, `#load-avg` | `/api/metrics/realtime` と `/api/system/diagnostics` を fetch する設計。APIは認証付き。 |
| Lightning状態カード | Lightning Network カード | `#lightning-card`, `#lightning-status-val`, `#node-alias`, `#active-channels`, `#network` | 同上。 |
| 性能カード | Performance カード | `#performance-card`, `#api-response-time`, `#cache-hit-rate`, `#db-query-time`, `#uptime`, `#performance-chart` | 同上。 |
| ヘルスカード | Health カード | `#health-card`, `#overall-health`, `#config-health`, `#db-health`, `#api-health` | 同上。 |
| 活動カード | Recent Activity カード | `#activity-card`, `#last-backup`, `#last-log`, `#active-sessions` | 同上。 |
| アラートカード | Active Alerts カード | `#alerts-card`, `#critical-alerts`, `#warning-alerts`, `#info-alerts` | 同上。 |
| 診断リンク | Full Diagnostics ボタン | `/api/system/diagnostics` へのリンク | ブラウザに認証情報が無いと401になる設計。実際の画面操作は未検証。 |
| ログ分析リンク | Log Analysis ボタン | `/api/logs/analyze` へのリンク | 同上。 |
| 設定リンク | Configuration ボタン | `/api/config` へのリンク | 同上。 |
| 更新 | Refresh ボタン | `refreshData()` | 同上。 |

Tkinter側には `System Overview`、`Lightning Network`、`Performance`、`Security`、`Logs`、`Diagnostics` の6ナビゲーションが `_create_sidebar_sections()` にあるが、現状は import 段階で起動しないため画面到達は未検証。

### 1.5 PythonライブラリとしてのLightning関連入口

これらの識別子は現行コードに存在する。多くはCLI/APIへ配線されていない内部/ライブラリ層なので、直接Pythonから使う場合の入口として扱う。

| 機能 | 入口 | 識別子 | 備考 |
|---|---|---|---|
| Lightningクライアント | `from blncs.lightning.simple_client import SimpleLightningClient` | `SimpleLightningClient`, `get_lightning_client()`, `reset_lightning_client()` | `mock_mode` 既定は True。LNDはREST `_connect_lnd()`、CLNは未実装でmockへ落ちる。 |
| 金額抽出 | `blncs.lightning.bolt11_amount` | `extract_amount_msat()`, `extract_amount_sats()` | BOLT11 HRPから金額を読む。テスト済みの固定invoiceがある。 |
| チャネル管理 | `blncs.lightning.channel_manager` | `ChannelManager`, `create_channel_manager()` | CLI/APIへの直接配線は未確認。 |
| 請求書管理 | `blncs.lightning.invoice_manager` | `InvoiceManager`, `create_invoice_manager()` | 同上。 |
| 支払い管理 | `blncs.lightning.payment_manager` | `PaymentManager`, `get_payment_manager()` | 同上。 |
| HTLC管理 | `blncs.lightning.htlc_manager` | `HTLCManager`, `create_htlc_manager()`, `generate_payment_hash_and_preimage()` | 同上。 |
| ルーティング | `blncs.lightning.routing_manager` | `RoutingManager`, `create_routing_manager()` | 同上。 |
| 流動性管理 | `blncs.lightning.liquidity_manager` | `LiquidityManager`, `ChannelBalancer` | 同上。 |
| マルチパス支払い | `blncs.lightning.multipath_payment_manager` | `MultipathPaymentManager`, `create_mpp_manager()` | 同上。 |
| Watchtower | `blncs.lightning.watchtower` | `LightningWatchtower`, `create_watchtower()` | 同上。 |

## 2. 核の流れ（最初の成功まで）

「操作数」は、ソース取得済み・Python 3.12.3利用可能・依存導入済みという地点から数えた端末操作またはHTTP操作の数。依存導入を含める場合は各表に +1 操作（`pip install -r requirements-dev.txt`）を足す。

| 最初の成功 | 手順（識別子） | 操作数 | 種別・結果 |
|---|---|---:|---|
| ローカル状態を見る | 1. `python3 blncs_main.py status` | 1 | 実測成功（exit 0）。この環境では `Status: WARNING` だったがコマンドは完了。 |
| APIサーバーを起動してhealthを取る | 1. `python3 blncs_fast.py auth create probe --permissions read,write,admin` でキー作成 2. `BLNCS_CLI_TOKEN=<key> python3 blncs_main.py server` 3. `curl http://127.0.0.1:8080/health` | 3 | 実測成功。`GET /health` は 200。`config/auth.json` を使った。 |
| Webダッシュボードを表示する | 1. `python3 blncs_main.py dashboard --port 8099` 2. ブラウザまたはcurlで `/` を開く | 2 | 実測成功。HTTP 200。画面内データの認証付き更新は未検証。 |
| RESTでmock Lightning情報を見る | 1. APIキー作成 2. APIサーバー起動 3. `GET /api/lightning/info` にキー付きでアクセス | 3 | 実測成功（test clientでも同等の200を確認）。mock応答。 |
| RESTで請求書を作る | 1. APIキー作成 2. APIサーバー起動 3. `POST /api/lightning/invoice` | 3 | 成功しないことを実測。500: `InvoiceStatus` がJSON化できない。 |
| RESTで支払う | 1. APIキー作成 2. APIサーバー起動 3. `POST /api/lightning/pay` 4. 返った `confirmation_token` を付けて再POST | 4 | 3操作目の428までは実測成功。4操作目は500: `PaymentStatus` がJSON化できない。実機支払いは未検証。 |
| CLIで請求書を作る | 1. APIキー作成 2. `python3 blncs_main.py invoice --amount 1000 --auth-token <key>` | 2 | 成功しないことを実測。`quick_connect` 不在で exit 1。 |
| Tkinterダッシュボードを開く | 1. `python3 blncs_gui.py` | 1 | 成功しないことを実測。`ModernTable` import error。 |

設計上の流れとしては、実ノード接続は `lightning.host` / `lightning.port` / `macaroon_path` / `tls_cert_path` を設定し、`SimpleLightningClient.connect()` でLND RESTへ接続する形だが、実機が無いため未検証。CLNは `_connect_cln()` が「not implemented, using mock mode」なので実接続ではない。

## 3. 上限と定数

| 項目 | 値 | 識別子 | 備考 |
|---|---:|---|---|
| バージョン | 2.0.0 | `__version__` | `blncs_main.py`、`blncs/__init__.py`、`blncs/version.py` で一致。 |
| Python要件 | `>=3.9`（package metadata）、READMEは3.10以上 | `pyproject.toml`, `README.md` | 看板が2系統ある。実測は Python 3.12.3。 |
| REST支払い上限 | 10,000 sats | `DEFAULT_MAX_PAYMENT_SATS` | `BLNCS_PAY_MAX_AMOUNT_SATS` または `payments.max_amount_sats` で変更。amountless invoiceは拒否。 |
| 支払い確認トークンTTL | 120秒 | `DEFAULT_CONFIRMATION_TTL_SECONDS` | `BLNCS_PAY_CONFIRMATION_TTL_SECONDS` または `payments.confirmation_ttl_seconds` で変更。 |
| 支払い確認トークンTTL上限 | 3,600秒 | `_MAX_CONFIRMATION_TTL_SECONDS` | これより大きい値は切り詰められる。 |
| 請求書金額validator | 1〜21,000,000,000,000 sats | `SecurityValidator.validate_amount()` | API invoice作成時は min 1。 |
| 請求書memo | 1,000文字 | `SecurityValidator.validate_memo()` | 超過分は切り詰め警告。XSS patternは拒否。 |
| BOLT11文字列長 | 10〜2,000文字 | `validate_lightning_invoice()` | 形式は `^ln[a-z0-9]+$`（大小無視）。 |
| CLI/APIキー保存先 | `config/auth.json` | `DEFAULT_STORAGE_PATH` | 生成キーは `blncs_` + `secrets.token_urlsafe(24)`。 |
| APIキーハッシュ反復 | 既定240,000、最低200,000 | `DEFAULT_ITERATIONS` | `SimpleAuth.__init__()` で下限適用。 |
| 認証失敗制限 | 5回 / 3,600秒 | `SimpleAuth._load_failure_config()` | 設定で変更可能。超過時は429。 |
| APIレート制限 | 既定無効。有効時60回 / 60秒 | `api.rate_limiting.*` | 実効 max は `max(requests_per_minute, burst_size, 1)`。`config/development.json` は1000 rpm、burst 50なので実効1000/60秒。 |
| クエリ文字列長 | 4,096 bytes | `security.max_query_length` | 超過時414。 |
| リクエスト処理時間 | 60秒 | `security.request_timeout` | deadline超過は警告ログ。強制中断ではない。 |
| リクエストボディ | 設定時のみ上限。developmentは10MB | `security.max_request_size` | 超過時413。 |
| SimpleCache | 1,000件、TTL 3,600秒 | `SimpleCache(max_size=1000, default_ttl=3600)` | Redis利用時の既定URLは `redis://localhost:6379`。 |
| REST response cache decorator | TTL 30秒、最大50件 | `cache_response(ttl=30, max_size=50)` | decorator定義の値。適用範囲の実測はしていない。 |
| メトリクス収集 | 5秒間隔、3,600秒保持 | `RealtimeMetricsCollector` | deque長は `retention_period / collection_interval`（既定720）。API/DB系列ごと最大1000。 |
| DB接続pool | pool_size 5、max_overflow 10 | `UnifiedDatabase` | 既定DBは `sqlite:///./blncs.db`。 |
| ログ | 100MB、backup 10、daily | `LogConfig` | 実効値は呼び出し側設定で変わる。 |
| routing | 最大10 hop、fee 1%、timeout 30秒 | `RoutingManager` | ライブラリ内部値。 |
| development autopilot | 3 channels、allocation 0.8、100,000〜5,000,000 sats | `config/development.json` | production は 5 channels、0.6、20,000〜16,777,215 sats。 |
| WebSocket設定例 | 50接続、heartbeat 15秒、port 3001 | `config/development.json` | RESTサーバーとは別設定。実測はしていない。 |
| GUI polling | 30秒 | `blncs_gui.py --poll-interval` | Tkinter GUIは現状起動しない。 |
| GUI HTTP | timeout 30秒、retry 3、backoff 0.3 | `NetworkUtils._session_defaults` | 同上。 |
| CLI monitor | 5秒間隔 | `cmd_monitor` parser | 個別実行は未確認。 |
| CLI history | 10件 | `history --limit` 既定 | 個別実行は未確認。 |
| CLI audit | 24時間 | `audit --hours` 既定 | 個別実行は未確認。 |
| バックアップ保持 | 7件 | `backup.keep_count` fallback | `cmd_backup()`。`LightweightBackupManager` は `max_backups = 10` で別系統。 |
| 通貨換算 | 1 BTC = 100,000,000 sats、1 sat = 1,000 msat | `_SATS_PER_BTC`, `_MSAT_PER_SAT` | `blncs_main.py` 内部。 |

## 4. 確かめ方

### 4.1 この地図の実測値を再測する

依存を仮想環境に入れてから実行する。repo外に仮想環境を作るのが安全。

```bash
python3 -m venv /tmp/blncs-featuremap-venv
/tmp/blncs-featuremap-venv/bin/pip install -r requirements-dev.txt
```

CLI:

```bash
/tmp/blncs-featuremap-venv/bin/python blncs_main.py --version
/tmp/blncs-featuremap-venv/bin/python blncs_main.py status
/tmp/blncs-featuremap-venv/bin/python blncs_main.py health
/tmp/blncs-featuremap-venv/bin/python blncs_gui.py --print-config
/tmp/blncs-featuremap-venv/bin/python blncs_fast.py check
```

APIサーバー（生成したキーは表示・共有しない）:

```bash
/tmp/blncs-featuremap-venv/bin/python blncs_fast.py auth create probe --permissions read,write,admin
BLNCS_CLI_TOKEN=<発行されたキー> /tmp/blncs-featuremap-venv/bin/python blncs_main.py server
curl -i http://127.0.0.1:8080/health
```

ルート数と登録状況:

```bash
python3 - <<'PY'
from blncs.api.unified_rest_api import create_app
app = create_app()
print(len(list(app.url_map.iter_rules())))
for rule in sorted(app.url_map.iter_rules(), key=lambda r: str(r)):
    print(sorted(rule.methods - {'HEAD', 'OPTIONS'}), str(rule), rule.endpoint)
PY
```

### 4.2 テスト全走

CIが使っている形に近い全走:

```bash
python3 -m pytest tests/ -v
```

設定ファイルだけに従う全走:

```bash
python3 -m pytest
```

`Makefile` の `make test` は `python -m unittest tests.test_unified_comprehensive -v` へ進むため、pytest全走とは数え方が違う。`run_tests.py` もあるが、`blncs.core.database`、`blncs.core.cache`、`blncs.core.logger`、`PracticalLightningClient` など現行ツリーに無い識別子を参照するため、全量テストの正規入口としては未確認。

### 4.3 識別子を確認するgrep例

```bash
rg -n "def (cmd_status|cmd_server|create_app|create_dashboard_app|main)\b" blncs_main.py blncs/api/unified_rest_api.py
rg -n "@app\\.route" blncs/api/unified_rest_api.py
rg -n "quick_connect|class SimpleLightningClient|def get_lightning_client" blncs_main.py blncs/lightning/simple_client.py
rg -n "ModernTable" blncs/gui/dashboard_gui.py blncs/gui/gui_components.py
rg -n "DEFAULT_MAX_PAYMENT_SATS|DEFAULT_CONFIRMATION_TTL_SECONDS|_MAX_CONFIRMATION_TTL_SECONDS" blncs/api/unified_rest_api.py
```

## 5. 未確認・測れていない項目

- 実機 LND/CLN ノードへの接続、実請求書発行、実支払い。現在の環境はmockのみ。
- Tkinter画面の実表示。起動前importで失敗するため画面操作数は数えられない。
- `cmd_test()`、`config`、`cache`、`validate`、`performance`、`history`、`backup`、`help`、`maintenance`、`logs`、`diagnose`、`report`、`monitor`、`automation`、`audit`、`security` の個別実行結果。
- 認証付きの多くの分析系GETエンドポイントの応答本体。ルート登録と対応メソッドの存在は確認したが、全件実行はしていない。
- WebSocketサーバーの実接続。`config/development.json` 上の port 3001 と、GUI側 `build_ws_url()` の `/ws/dashboard` が実際に結線しているかは未検証。
- `setup.py` のconsole scriptsを実際にpip installした状態での名前解決。ソース内参照先の有無は確認したが、インストール済み環境では測っていない。
