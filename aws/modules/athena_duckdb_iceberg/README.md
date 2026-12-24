# Amazon Athena (DuckDB) × S3 Tables (Iceberg) 分析基盤モジュール

[Amazon Athena powered by DuckDB](https://aws.amazon.com/jp/blogs/news/amazon-athena-duckdb-faster-analytics-queries/)（2026年12月プレビュー発表）に基づき、**低コストかつ安全に大規模分析クエリを捌く**ための Terraform モジュールです。既存の [`aws/modules/athena`](../athena)（WORM / Object Lock 保全目的）は温存し、分析専用の Iceberg 基盤を分離しています。

## アーキテクチャ概要

```mermaid
flowchart LR
    Ingest["Amazon Data Firehose\n(128MB/300s バッファ)"] --> S3T["Amazon S3 Tables (Iceberg)\n自動コンパクション + Snapshot期限切れ"]
    Ingest -.->|"配信失敗"| Err["エラー用 S3 バケット\n(KMS暗号化・30日削除)"]
    S3T --> WG_V3["Athena Engine v3 Workgroup\n($5/TB・BytesScannedCutoff有効)"]
    S3T --> WG_Duck["Athena DuckDB Workgroup\n($0.35/DPU-hour・Managed Results)"]
    Router["query_router.py\n(クエリ分類・事前チェック)"] --> WG_V3
    Router --> WG_Duck
    ADBC["adbc_stream_client.py\n(Apache Arrow ストリーミング)"] --> WG_Duck
    Local["ローカル DuckDB / AIエージェント\n(athena拡張 / ADBC)"] --> WG_Duck
    WG_Duck --> CW["CloudWatch Alarms\n(DPUCount / DPUConsumed / EngineExecutionTime)"]
    CW --> SNS["SNS (KMS暗号化)"]
    Budget["AWS Budgets (Amazon Athena)"] --> SNS
```

## なぜこの構成なのか

1. **原本 WORM と分析 Iceberg の分離**
   - 既存 `aws/modules/athena/s3.tf` の `data_bucket` は Object Lock `COMPLIANCE`（90日）が有効なため、Iceberg のコンパクション・スナップショット削除と衝突します。
   - 本モジュールは **Amazon S3 Tables** を分析専用に分離し、`iceberg_compaction`（64〜512 MB）、`iceberg_snapshot_management`、`iceberg_unreferenced_file_removal` をネイティブで自動実行します。
2. **2系統 Workgroup によるコスト最適化**
   - **Engine v3**: 小〜中規模の定型スキャン向け（`$5/TB`、`bytes_scanned_cutoff_per_query` によるハード上限が有効）。
   - **DuckDB**: 100GB超の大規模集計・複雑 JOIN・ウィンドウ分析・AIエージェントの探索クエリ向け（`$0.35/DPU-hour`、100ms 最低・1ms 単位）。
3. **DuckDB プレビュー制約への明示的対応**
   - **`bytes_scanned_cutoff_per_query` は DuckDB では強制されない**ため未設定にし、代わりに `DPUCount` / `DPUConsumed` / `EngineExecutionTime` の CloudWatch Alarm + AWS Budgets で暴走コストを検知します。
   - 予約語（`duckdb`, `athena-duckdb`, `athenaduckdb`）を `validation` および [`policy/athena_duckdb.rego`](../../../policy/athena_duckdb.rego) で禁止します。
   - プレビュー非対応の設定（`execution_role`, `identity_center_configuration`, `monitoring_configuration`, `customer_content_encryption_configuration`）を排除しています。
   - クエリ結果は `managed_query_results_configuration` を有効化し、結果保存・読込コストを削減します。

## 使い方

```hcl
module "analytics_duckdb" {
  source = "../../modules/athena_duckdb_iceberg"

  project     = "acme"
  environment = "prod"
  region      = "ap-northeast-1" # デフォルト上限 60 DPU

  monthly_budget_usd  = 200
  budget_alert_emails = ["finops@example.com"]
}
```

## 注意事項

- `enable_s3_tables_kms = true`（既定）で KMS CMK 暗号化を有効にしています。書き込み系エンジン（Firehose / EMR / Glue）を連携する際は、同 KMS キーへの `kms:GenerateDataKey` / `kms:Decrypt` 権限付与、および S3 Tables 側の Lake Formation 連携設定を確認してください。
- S3 Tables + Athena の書き込み（DML）はワークグループ側の暗号化設定制約に注意してください（本モジュールの DuckDB Workgroup は `managed_query_results_configuration` のみ利用し、Engine v3 側のみ結果バケット SSE-KMS を設定）。
- ローカル検証・本番振り分け・ADBC ストリーミング取得には以下を利用してください。
  - [`aws/scripts/athena_duckdb/sql_safety.py`](../../scripts/athena_duckdb/sql_safety.py): SQL インジェクション / 複文 / DuckDB ファイル・ネットワーク・シークレット関数遮断、識別子・日付バリデーション、安全なクエリ生成ヘルパー
  - [`aws/scripts/athena_duckdb/query_router.py`](../../scripts/athena_duckdb/query_router.py): Engine v3 / DuckDB 振り分け & 概算コスト比較（既定で fail-closed SQL 検証を有効化）
  - [`aws/scripts/athena_duckdb/adbc_stream_client.py`](../../scripts/athena_duckdb/adbc_stream_client.py): Apache Arrow RecordBatch による省メモリ・ストリーミング取得（`--dry-run` 既定、URI インジェクション・パストラバーサル・ドライバ名検証付き）
  - [`aws/scripts/athena_duckdb/requirements-adbc.txt`](../../scripts/athena_duckdb/requirements-adbc.txt): ADBC 実行時依存パッケージ一覧
  - [`aws/scripts/athena_duckdb/sql/`](../../scripts/athena_duckdb/sql/): ローカル検証 & 本番 Iceberg SQL テンプレート
- Firehose → S3 Tables（[`firehose_iceberg.tf`](firehose_iceberg.tf)）を Lake Formation 管理下で運用する場合は、`firehose_iceberg_role_arn` に対象テーブルの `INSERT` / `SELECT` / `DESCRIBE` 権限を付与してください。不要な場合は `enable_firehose_ingestion = false` で無効化できます。
