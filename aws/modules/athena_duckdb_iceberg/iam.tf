# ==============================================================================
# 最小権限 IAM ポリシー (DuckDB 用 / Engine v3 用)
# ワイルドカード Resource を避け、対象テーブルバケット・Workgroup ARN に厳密スコープする。
# ==============================================================================

data "aws_iam_policy_document" "s3tables_read_common" {
  statement {
    sid    = "S3TablesReadScoped"
    effect = "Allow"
    actions = [
      "s3tables:GetTable",
      "s3tables:GetTableMetadataLocation",
      "s3tables:GetTableData",
      "s3tables:GetNamespace",
      "s3tables:ListTables",
      "s3tables:ListNamespaces"
    ]
    resources = [
      aws_s3tables_table_bucket.analytics.arn,
      "${aws_s3tables_table_bucket.analytics.arn}/table/*"
    ]
  }

  statement {
    sid    = "GlueS3TablesCatalogFederationRead"
    effect = "Allow"
    actions = [
      "glue:GetCatalog",
      "glue:GetDatabase",
      "glue:GetDatabases",
      "glue:GetTable",
      "glue:GetTables",
      "glue:GetPartition",
      "glue:GetPartitions"
    ]
    resources = [
      "arn:aws:glue:${var.region}:${data.aws_caller_identity.current.account_id}:catalog",
      "arn:aws:glue:${var.region}:${data.aws_caller_identity.current.account_id}:catalog/s3tablescatalog",
      "arn:aws:glue:${var.region}:${data.aws_caller_identity.current.account_id}:database/s3tablescatalog/${aws_s3tables_table_bucket.analytics.name}*",
      "arn:aws:glue:${var.region}:${data.aws_caller_identity.current.account_id}:table/s3tablescatalog/${aws_s3tables_table_bucket.analytics.name}*"
    ]
  }

  dynamic "statement" {
    for_each = var.enable_s3_tables_kms ? [1] : []
    content {
      sid    = "AnalyticsKmsDecrypt"
      effect = "Allow"
      actions = [
        "kms:Decrypt",
        "kms:DescribeKey"
      ]
      resources = [aws_kms_key.analytics.arn]
    }
  }
}

data "aws_iam_policy_document" "duckdb_reader" {
  source_policy_documents = [data.aws_iam_policy_document.s3tables_read_common.json]

  statement {
    sid    = "AthenaDuckDBWorkgroupOnly"
    effect = "Allow"
    actions = [
      "athena:StartQueryExecution",
      "athena:StopQueryExecution",
      "athena:GetQueryExecution",
      "athena:GetQueryResults",
      "athena:GetQueryResultsStream",
      "athena:GetWorkGroup"
    ]
    resources = [aws_athena_workgroup.duckdb_analytics.arn]
  }
}

resource "aws_iam_policy" "duckdb_reader" {
  name        = "${local.name_prefix}-athena-duckdb-reader"
  description = "Least-privilege read policy for Athena DuckDB workgroup and S3 Tables Iceberg bucket"
  policy      = data.aws_iam_policy_document.duckdb_reader.json

  tags = local.common_tags
}

data "aws_iam_policy_document" "engine_v3_reader" {
  source_policy_documents = [data.aws_iam_policy_document.s3tables_read_common.json]

  statement {
    sid    = "AthenaEngineV3WorkgroupOnly"
    effect = "Allow"
    actions = [
      "athena:StartQueryExecution",
      "athena:StopQueryExecution",
      "athena:GetQueryExecution",
      "athena:GetQueryResults",
      "athena:GetWorkGroup"
    ]
    resources = [aws_athena_workgroup.engine_v3.arn]
  }

  statement {
    sid    = "AthenaV3ResultsBucketAccess"
    effect = "Allow"
    actions = [
      "s3:GetBucketLocation",
      "s3:GetObject",
      "s3:PutObject",
      "s3:AbortMultipartUpload",
      "s3:ListBucket"
    ]
    resources = [
      aws_s3_bucket.v3_results.arn,
      "${aws_s3_bucket.v3_results.arn}/*"
    ]
  }

  statement {
    sid    = "AthenaV3ResultsKmsEncrypt"
    effect = "Allow"
    actions = [
      "kms:GenerateDataKey",
      "kms:Encrypt",
      "kms:Decrypt",
      "kms:DescribeKey"
    ]
    resources = [aws_kms_key.analytics.arn]
  }
}

resource "aws_iam_policy" "engine_v3_reader" {
  name        = "${local.name_prefix}-athena-v3-reader"
  description = "Least-privilege read policy for Athena Engine v3 workgroup and S3 Tables Iceberg bucket"
  policy      = data.aws_iam_policy_document.engine_v3_reader.json

  tags = local.common_tags
}
