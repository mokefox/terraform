data "aws_caller_identity" "current" {}

locals {
  name_prefix = "${var.project}-${var.environment}"

  duckdb_workgroup_name    = var.duckdb_workgroup_name != "" ? var.duckdb_workgroup_name : "${local.name_prefix}-analytics-duck-wg"
  engine_v3_workgroup_name = var.engine_v3_workgroup_name != "" ? var.engine_v3_workgroup_name : "${local.name_prefix}-analytics-v3-wg"
  table_bucket_name        = var.table_bucket_name != "" ? var.table_bucket_name : "${local.name_prefix}-iceberg-tbl"

  common_tags = merge(
    {
      Project     = var.project
      Environment = var.environment
      ManagedBy   = "terraform"
      Component   = "athena-duckdb-iceberg"
    },
    var.extra_tags
  )
}

data "aws_iam_policy_document" "analytics_kms_key" {
  statement {
    sid    = "EnableRootAccountPermissions"
    effect = "Allow"
    actions = [
      "kms:*"
    ]
    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"]
    }
    resources = ["*"]
  }

  statement {
    sid    = "AllowAthenaManagedQueryResults"
    effect = "Allow"
    actions = [
      "kms:Decrypt",
      "kms:GenerateDataKey",
      "kms:DescribeKey"
    ]
    principals {
      type        = "Service"
      identifiers = ["encryption.athena.amazonaws.com"]
    }
    resources = ["*"]

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }

  statement {
    sid    = "AllowCloudWatchLogsEncryption"
    effect = "Allow"
    actions = [
      "kms:Encrypt",
      "kms:Decrypt",
      "kms:ReEncrypt*",
      "kms:GenerateDataKey*",
      "kms:DescribeKey"
    ]
    principals {
      type        = "Service"
      identifiers = ["logs.${var.region}.amazonaws.com"]
    }
    resources = ["*"]

    condition {
      test     = "ArnLike"
      variable = "kms:EncryptionContext:aws:logs:arn"
      values   = ["arn:aws:logs:${var.region}:${data.aws_caller_identity.current.account_id}:log-group:/aws/kinesisfirehose/${local.name_prefix}-*"]
    }
  }

  statement {
    sid    = "AllowCloudWatchAndBudgetsToEncryptedSns"
    effect = "Allow"
    actions = [
      "kms:Decrypt",
      "kms:GenerateDataKey*"
    ]
    principals {
      type = "Service"
      identifiers = [
        "cloudwatch.amazonaws.com",
        "budgets.amazonaws.com"
      ]
    }
    resources = ["*"]

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }
}

resource "aws_kms_key" "analytics" {
  description             = "KMS CMK for ${local.name_prefix} Athena DuckDB & S3 Tables Iceberg analytics"
  deletion_window_in_days = 30
  enable_key_rotation     = true
  policy                  = data.aws_iam_policy_document.analytics_kms_key.json

  tags = local.common_tags
}

resource "aws_kms_alias" "analytics" {
  name          = "alias/${local.name_prefix}-analytics-iceberg"
  target_key_id = aws_kms_key.analytics.key_id
}

# Amazon S3 Tables (Iceberg) テーブルバケット
# 注意: 改竄防止用の WORM (Object Lock COMPLIANCE) はコンパクション/スナップショット削除と衝突するため
# 既存の aws/modules/athena 側バケット (原本保全) と分離して運用する。
resource "aws_s3tables_table_bucket" "analytics" {
  name          = local.table_bucket_name
  force_destroy = var.force_destroy

  encryption_configuration {
    sse_algorithm = var.enable_s3_tables_kms ? "aws:kms" : "AES256"
    kms_key_arn   = var.enable_s3_tables_kms ? aws_kms_key.analytics.arn : null
  }

  maintenance_configuration {
    iceberg_unreferenced_file_removal {
      status = "enabled"

      settings {
        unreferenced_days = var.unreferenced_days
        non_current_days  = var.non_current_days
      }
    }
  }
}

resource "aws_s3tables_namespace" "analytics" {
  table_bucket_arn = aws_s3tables_table_bucket.analytics.arn
  namespace        = var.namespace
}

# 分析用 Iceberg テーブル
# 細粒度の hour パーティション乱立を避け、event_date (日次) + 自動コンパクション + 列統計スキップで最適化する。
resource "aws_s3tables_table" "events" {
  name             = var.table_name
  namespace        = aws_s3tables_namespace.analytics.namespace
  table_bucket_arn = aws_s3tables_namespace.analytics.table_bucket_arn
  format           = "ICEBERG"

  maintenance_configuration {
    iceberg_compaction {
      status = "enabled"

      settings {
        target_file_size_mb = var.target_file_size_mb
      }
    }

    iceberg_snapshot_management {
      status = "enabled"

      settings {
        min_snapshots_to_keep  = var.min_snapshots_to_keep
        max_snapshot_age_hours = var.max_snapshot_age_hours
      }
    }
  }

  metadata {
    iceberg {
      schema {
        field {
          name     = "event_id"
          type     = "string"
          required = true
        }
        field {
          name     = "event_ts"
          type     = "timestamp"
          required = true
        }
        field {
          name     = "event_date"
          type     = "date"
          required = true
        }
        field {
          name     = "tenant_id"
          type     = "string"
          required = true
        }
        field {
          name     = "user_id"
          type     = "string"
          required = false
        }
        field {
          name     = "event_type"
          type     = "string"
          required = true
        }
        field {
          name     = "amount"
          type     = "decimal(18,2)"
          required = false
        }
        field {
          name     = "payload_json"
          type     = "string"
          required = false
        }
      }
    }
  }
}

# Engine v3 用クエリ結果バケット (サーバーアクセスログ自己バケット付きで governance.rego 準拠)
#trivy:ignore:AWS-0089 アクセスログ出力先バケット自身へのロギングは無限ループを招くため意図的に無効化
resource "aws_s3_bucket" "v3_access_logs" {
  bucket        = "${local.name_prefix}-athena-v3-access-log"
  force_destroy = var.force_destroy

  tags = local.common_tags
}

resource "aws_s3_bucket_versioning" "v3_access_logs" {
  bucket = aws_s3_bucket.v3_access_logs.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_public_access_block" "v3_access_logs" {
  bucket = aws_s3_bucket.v3_access_logs.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

#trivy:ignore:AWS-0132 S3 サーバーアクセスログ配信先は AWS 仕様上 SSE-KMS 非対応のため SSE-S3 (AES256) を使用
resource "aws_s3_bucket_server_side_encryption_configuration" "v3_access_logs" {
  bucket = aws_s3_bucket.v3_access_logs.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

data "aws_iam_policy_document" "v3_access_logs_tls_only" {
  statement {
    sid     = "DenyInsecureTransport"
    effect  = "Deny"
    actions = ["s3:*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    resources = [
      aws_s3_bucket.v3_access_logs.arn,
      "${aws_s3_bucket.v3_access_logs.arn}/*"
    ]

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "v3_access_logs" {
  bucket = aws_s3_bucket.v3_access_logs.id
  policy = data.aws_iam_policy_document.v3_access_logs_tls_only.json
}

resource "aws_s3_bucket_lifecycle_configuration" "v3_access_logs" {
  bucket = aws_s3_bucket.v3_access_logs.id

  rule {
    id     = "expire-access-logs"
    status = "Enabled"

    expiration {
      days = var.results_expiration_days
    }

    noncurrent_version_expiration {
      noncurrent_days = 7
    }
  }
}

resource "aws_s3_bucket" "v3_results" {
  bucket        = "${local.name_prefix}-athena-v3-results"
  force_destroy = var.force_destroy

  tags = local.common_tags
}

resource "aws_s3_bucket_versioning" "v3_results" {
  bucket = aws_s3_bucket.v3_results.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_logging" "v3_results" {
  bucket = aws_s3_bucket.v3_results.id

  target_bucket = aws_s3_bucket.v3_access_logs.id
  target_prefix = "athena-v3-results/"
}

resource "aws_s3_bucket_public_access_block" "v3_results" {
  bucket = aws_s3_bucket.v3_results.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "v3_results" {
  bucket = aws_s3_bucket.v3_results.id

  rule {
    apply_server_side_encryption_by_default {
      kms_master_key_id = aws_kms_key.analytics.arn
      sse_algorithm     = "aws:kms"
    }
  }
}

data "aws_iam_policy_document" "v3_results_tls_only" {
  statement {
    sid     = "DenyInsecureTransport"
    effect  = "Deny"
    actions = ["s3:*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    resources = [
      aws_s3_bucket.v3_results.arn,
      "${aws_s3_bucket.v3_results.arn}/*"
    ]

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "v3_results" {
  bucket = aws_s3_bucket.v3_results.id
  policy = data.aws_iam_policy_document.v3_results_tls_only.json
}

resource "aws_s3_bucket_lifecycle_configuration" "v3_results" {
  bucket = aws_s3_bucket.v3_results.id

  rule {
    id     = "expire-v3-results"
    status = "Enabled"

    expiration {
      days = var.results_expiration_days
    }

    noncurrent_version_expiration {
      noncurrent_days = 7
    }
  }
}
