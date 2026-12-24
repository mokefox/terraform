variable "project" {
  description = "プロジェクト名 (必須タグ Project にも使用)"
  type        = string
}

variable "environment" {
  description = "環境名 (例: dev, staging, prod / 必須タグ Environment にも使用)"
  type        = string
}

variable "region" {
  description = "AWS リージョン (DuckDB プレビュー対象 かつ 社内ガバナンス既定: ap-northeast-1)"
  type        = string
  default     = "ap-northeast-1"

  validation {
    condition     = contains(["ap-northeast-1", "us-east-1", "us-east-2", "us-west-2", "eu-west-1"], var.region)
    error_message = "region must be one of the Athena DuckDB preview-supported regions: ap-northeast-1, us-east-1, us-east-2, us-west-2, eu-west-1."
  }
}

variable "duckdb_workgroup_name" {
  description = "DuckDB 用 Athena Workgroup 名 (予約語 duckdb / athena-duckdb / athenaduckdb は不可)"
  type        = string
  default     = ""

  validation {
    condition     = var.duckdb_workgroup_name == "" || !contains(["duckdb", "athena-duckdb", "athenaduckdb"], lower(var.duckdb_workgroup_name))
    error_message = "duckdb_workgroup_name cannot be a reserved name: duckdb, athena-duckdb, athenaduckdb."
  }
}

variable "engine_v3_workgroup_name" {
  description = "軽量スキャン用 Athena Engine v3 Workgroup 名"
  type        = string
  default     = ""
}

variable "table_bucket_name" {
  description = "Amazon S3 Tables テーブルバケット名 (空の場合は <project>-<env>-iceberg-tbl)"
  type        = string
  default     = ""
}

variable "namespace" {
  description = "S3 Tables の Iceberg Namespace 名"
  type        = string
  default     = "analytics"
}

variable "table_name" {
  description = "初期作成する Iceberg テーブル名"
  type        = string
  default     = "events_daily"
}

variable "target_file_size_mb" {
  description = "Iceberg 自動コンパクションの目標ファイルサイズ (MB: 64〜512)"
  type        = number
  default     = 128

  validation {
    condition     = var.target_file_size_mb >= 64 && var.target_file_size_mb <= 512
    error_message = "target_file_size_mb must be between 64 and 512."
  }
}

variable "min_snapshots_to_keep" {
  description = "保持する Iceberg スナップショットの最小数"
  type        = number
  default     = 3

  validation {
    condition     = var.min_snapshots_to_keep >= 1
    error_message = "min_snapshots_to_keep must be at least 1."
  }
}

variable "max_snapshot_age_hours" {
  description = "Iceberg スナップショットの最大保持時間 (時間)"
  type        = number
  default     = 168 # 7日

  validation {
    condition     = var.max_snapshot_age_hours >= 1
    error_message = "max_snapshot_age_hours must be at least 1."
  }
}

variable "unreferenced_days" {
  description = "未参照ファイル削除対象となるまでの日数"
  type        = number
  default     = 3

  validation {
    condition     = var.unreferenced_days >= 1
    error_message = "unreferenced_days must be at least 1."
  }
}

variable "non_current_days" {
  description = "削除マーク済みファイルの完全削除までの日数"
  type        = number
  default     = 7

  validation {
    condition     = var.non_current_days >= 1
    error_message = "non_current_days must be at least 1."
  }
}

variable "v3_bytes_scanned_cutoff_bytes" {
  description = "Engine v3 Workgroup の 1クエリあたり最大スキャンバイト数 (DuckDB では非強制のため v3 のみ適用)"
  type        = number
  default     = 10737418240 # 10 GiB
}

variable "duckdb_dpu_count_alarm_threshold" {
  description = "DuckDB Workgroup の DPUCount アラーム閾値 (ap-northeast-1 デフォルト上限は 60 DPU)"
  type        = number
  default     = 16
}

variable "duckdb_dpu_consumed_alarm_threshold" {
  description = "DuckDB Workgroup の DPUConsumed (同時実行中 DPU) アラーム閾値"
  type        = number
  default     = 32
}

variable "duckdb_exec_time_alarm_ms" {
  description = "DuckDB Workgroup の EngineExecutionTime アラーム閾値 (ミリ秒)"
  type        = number
  default     = 60000 # 60 秒
}

variable "v3_data_scanned_alarm_bytes" {
  description = "Engine v3 Workgroup の合計スキャン量アラーム閾値 (バイト/5分)"
  type        = number
  default     = 53687091200 # 50 GiB
}

variable "monthly_budget_usd" {
  description = "Amazon Athena 全体の月間予算上限 (USD)"
  type        = number
  default     = 100
}

variable "budget_alert_emails" {
  description = "コスト・DPU アラート通知先メールアドレス一覧"
  type        = list(string)
  default     = []
}

variable "enable_s3_tables_kms" {
  description = "S3 Tables テーブルバケットの SSE-KMS 暗号化を有効化 (false の場合は AES256)"
  type        = bool
  default     = true
}

variable "results_expiration_days" {
  description = "Engine v3 結果バケットの自動削除日数"
  type        = number
  default     = 30
}

variable "force_destroy" {
  description = "開発環境などでバケット破棄を許可するか"
  type        = bool
  default     = false
}

variable "extra_tags" {
  description = "追加タグ"
  type        = map(string)
  default     = {}
}

variable "enable_firehose_ingestion" {
  description = "Amazon Data Firehose → S3 Tables (Iceberg) 取り込みパイプラインを作成するか"
  type        = bool
  default     = true
}

variable "firehose_buffering_size_mb" {
  description = "Firehose → Iceberg バッファサイズ (MB: 64〜128 推奨、小ファイル乱立防止)"
  type        = number
  default     = 128

  validation {
    condition     = var.firehose_buffering_size_mb >= 1 && var.firehose_buffering_size_mb <= 128
    error_message = "firehose_buffering_size_mb must be between 1 and 128."
  }
}

variable "firehose_buffering_interval_seconds" {
  description = "Firehose → Iceberg バッファ間隔 (秒: 0〜900)"
  type        = number
  default     = 300

  validation {
    condition     = var.firehose_buffering_interval_seconds >= 0 && var.firehose_buffering_interval_seconds <= 900
    error_message = "firehose_buffering_interval_seconds must be between 0 and 900."
  }
}

variable "firehose_log_retention_days" {
  description = "Firehose 配信エラーログ (CloudWatch Logs) の保持日数"
  type        = number
  default     = 30
}
