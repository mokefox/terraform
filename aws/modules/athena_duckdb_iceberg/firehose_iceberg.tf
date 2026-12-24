# ==============================================================================
# Amazon Data Firehose → Amazon S3 Tables (Iceberg) 取り込みパイプライン
# 小ファイル乱立を抑えるため、既定 buffering_size = 128 MB / buffering_interval = 300 秒で
# バッファリングしたうえで S3 Tables の自動コンパクション (128 MB 目標) と連携する。
#
# 注意:
#   - S3 Tables が Lake Formation で管理されている場合、本ロール
#     (aws_iam_role.firehose_iceberg) にも対象テーブルへの INSERT/SELECT/DESCRIBE 権限を付与すること。
# ==============================================================================

resource "aws_s3_bucket" "firehose_errors" {
  count = var.enable_firehose_ingestion ? 1 : 0

  bucket        = "${local.name_prefix}-firehose-iceberg-err"
  force_destroy = var.force_destroy

  tags = local.common_tags
}

resource "aws_s3_bucket_versioning" "firehose_errors" {
  count = var.enable_firehose_ingestion ? 1 : 0

  bucket = aws_s3_bucket.firehose_errors[0].id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_logging" "firehose_errors" {
  count = var.enable_firehose_ingestion ? 1 : 0

  bucket = aws_s3_bucket.firehose_errors[0].id

  target_bucket = aws_s3_bucket.v3_access_logs.id
  target_prefix = "firehose-iceberg-errors/"
}

resource "aws_s3_bucket_public_access_block" "firehose_errors" {
  count = var.enable_firehose_ingestion ? 1 : 0

  bucket = aws_s3_bucket.firehose_errors[0].id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "firehose_errors" {
  count = var.enable_firehose_ingestion ? 1 : 0

  bucket = aws_s3_bucket.firehose_errors[0].id

  rule {
    apply_server_side_encryption_by_default {
      kms_master_key_id = aws_kms_key.analytics.arn
      sse_algorithm     = "aws:kms"
    }
  }
}

data "aws_iam_policy_document" "firehose_errors_tls_only" {
  count = var.enable_firehose_ingestion ? 1 : 0

  statement {
    sid     = "DenyInsecureTransport"
    effect  = "Deny"
    actions = ["s3:*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    resources = [
      aws_s3_bucket.firehose_errors[0].arn,
      "${aws_s3_bucket.firehose_errors[0].arn}/*"
    ]

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "firehose_errors" {
  count = var.enable_firehose_ingestion ? 1 : 0

  bucket = aws_s3_bucket.firehose_errors[0].id
  policy = data.aws_iam_policy_document.firehose_errors_tls_only[0].json
}

resource "aws_s3_bucket_lifecycle_configuration" "firehose_errors" {
  count = var.enable_firehose_ingestion ? 1 : 0

  bucket = aws_s3_bucket.firehose_errors[0].id

  rule {
    id     = "expire-firehose-errors"
    status = "Enabled"

    expiration {
      days = var.results_expiration_days
    }

    noncurrent_version_expiration {
      noncurrent_days = 7
    }
  }
}

resource "aws_cloudwatch_log_group" "firehose_iceberg" {
  count = var.enable_firehose_ingestion ? 1 : 0

  name              = "/aws/kinesisfirehose/${local.name_prefix}-iceberg-ingest"
  retention_in_days = var.firehose_log_retention_days
  kms_key_id        = aws_kms_key.analytics.arn

  tags = local.common_tags
}

resource "aws_cloudwatch_log_stream" "firehose_iceberg" {
  count = var.enable_firehose_ingestion ? 1 : 0

  name           = "IcebergDelivery"
  log_group_name = aws_cloudwatch_log_group.firehose_iceberg[0].name
}

data "aws_iam_policy_document" "firehose_iceberg_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["firehose.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }
}

resource "aws_iam_role" "firehose_iceberg" {
  count = var.enable_firehose_ingestion ? 1 : 0

  name               = "${local.name_prefix}-firehose-iceberg-role"
  assume_role_policy = data.aws_iam_policy_document.firehose_iceberg_assume.json

  tags = local.common_tags
}

data "aws_iam_policy_document" "firehose_iceberg" {
  count = var.enable_firehose_ingestion ? 1 : 0

  statement {
    sid    = "S3TablesIcebergWriteScoped"
    effect = "Allow"
    actions = [
      "s3tables:GetTable",
      "s3tables:GetTableMetadataLocation",
      "s3tables:GetTableData",
      "s3tables:PutTableData",
      "s3tables:UpdateTableMetadataLocation",
      "s3tables:GetNamespace"
    ]
    resources = [
      aws_s3tables_table_bucket.analytics.arn,
      "${aws_s3tables_table_bucket.analytics.arn}/table/*"
    ]
  }

  statement {
    sid    = "GlueS3TablesCatalogAccess"
    effect = "Allow"
    actions = [
      "glue:GetCatalog",
      "glue:GetDatabase",
      "glue:GetTable",
      "glue:GetTableVersions",
      "glue:UpdateTable"
    ]
    resources = [
      "arn:aws:glue:${var.region}:${data.aws_caller_identity.current.account_id}:catalog",
      "arn:aws:glue:${var.region}:${data.aws_caller_identity.current.account_id}:catalog/s3tablescatalog",
      "arn:aws:glue:${var.region}:${data.aws_caller_identity.current.account_id}:catalog/s3tablescatalog/${aws_s3tables_table_bucket.analytics.name}",
      "arn:aws:glue:${var.region}:${data.aws_caller_identity.current.account_id}:database/s3tablescatalog/${aws_s3tables_table_bucket.analytics.name}*",
      "arn:aws:glue:${var.region}:${data.aws_caller_identity.current.account_id}:table/s3tablescatalog/${aws_s3tables_table_bucket.analytics.name}*"
    ]
  }

  statement {
    sid    = "FirehoseErrorBucketWrite"
    effect = "Allow"
    actions = [
      "s3:AbortMultipartUpload",
      "s3:GetBucketLocation",
      "s3:GetObject",
      "s3:ListBucket",
      "s3:ListBucketMultipartUploads",
      "s3:PutObject"
    ]
    resources = [
      aws_s3_bucket.firehose_errors[0].arn,
      "${aws_s3_bucket.firehose_errors[0].arn}/*"
    ]
  }

  statement {
    sid    = "FirehoseKmsAccess"
    effect = "Allow"
    actions = [
      "kms:GenerateDataKey",
      "kms:Encrypt",
      "kms:Decrypt",
      "kms:DescribeKey"
    ]
    resources = [aws_kms_key.analytics.arn]
  }

  statement {
    sid    = "FirehoseCloudWatchLogs"
    effect = "Allow"
    actions = [
      "logs:PutLogEvents"
    ]
    resources = [
      "${aws_cloudwatch_log_group.firehose_iceberg[0].arn}:*"
    ]
  }
}

resource "aws_iam_policy" "firehose_iceberg" {
  count = var.enable_firehose_ingestion ? 1 : 0

  name        = "${local.name_prefix}-firehose-iceberg-policy"
  description = "Least-privilege policy for Firehose delivery into S3 Tables Iceberg table"
  policy      = data.aws_iam_policy_document.firehose_iceberg[0].json

  tags = local.common_tags
}

resource "aws_iam_role_policy_attachment" "firehose_iceberg" {
  count = var.enable_firehose_ingestion ? 1 : 0

  role       = aws_iam_role.firehose_iceberg[0].name
  policy_arn = aws_iam_policy.firehose_iceberg[0].arn
}

resource "aws_kinesis_firehose_delivery_stream" "iceberg_ingest" {
  count = var.enable_firehose_ingestion ? 1 : 0

  name        = "${local.name_prefix}-iceberg-ingest"
  destination = "iceberg"

  iceberg_configuration {
    role_arn           = aws_iam_role.firehose_iceberg[0].arn
    catalog_arn        = "arn:aws:glue:${var.region}:${data.aws_caller_identity.current.account_id}:catalog/s3tablescatalog/${aws_s3tables_table_bucket.analytics.name}"
    buffering_size     = var.firehose_buffering_size_mb
    buffering_interval = var.firehose_buffering_interval_seconds
    append_only        = true

    destination_table_configuration {
      database_name = aws_s3tables_namespace.analytics.namespace
      table_name    = aws_s3tables_table.events.name
    }

    s3_configuration {
      role_arn            = aws_iam_role.firehose_iceberg[0].arn
      bucket_arn          = aws_s3_bucket.firehose_errors[0].arn
      error_output_prefix = "errors/!{firehose:error-output-type}/year=!{timestamp:yyyy}/month=!{timestamp:MM}/day=!{timestamp:dd}/"
      buffering_size      = 64
      buffering_interval  = 300
      compression_format  = "GZIP"
      kms_key_arn         = aws_kms_key.analytics.arn

      cloudwatch_logging_options {
        enabled         = true
        log_group_name  = aws_cloudwatch_log_group.firehose_iceberg[0].name
        log_stream_name = aws_cloudwatch_log_stream.firehose_iceberg[0].name
      }
    }

    cloudwatch_logging_options {
      enabled         = true
      log_group_name  = aws_cloudwatch_log_group.firehose_iceberg[0].name
      log_stream_name = aws_cloudwatch_log_stream.firehose_iceberg[0].name
    }
  }

  tags = local.common_tags
}

resource "aws_cloudwatch_metric_alarm" "firehose_iceberg_success" {
  count = var.enable_firehose_ingestion ? 1 : 0

  alarm_name          = "${local.name_prefix}-firehose-iceberg-delivery-failure"
  alarm_description   = "Firehose から S3 Tables (Iceberg) への配信成功率が低下しています"
  namespace           = "AWS/Firehose"
  metric_name         = "DeliveryToIceberg.Success"
  statistic           = "Average"
  period              = 300
  evaluation_periods  = 2
  threshold           = 0.99
  comparison_operator = "LessThanThreshold"
  treat_missing_data  = "notBreaching"

  dimensions = {
    DeliveryStreamName = aws_kinesis_firehose_delivery_stream.iceberg_ingest[0].name
  }

  alarm_actions = [aws_sns_topic.cost_alerts.arn]
  ok_actions    = [aws_sns_topic.cost_alerts.arn]

  tags = local.common_tags
}
