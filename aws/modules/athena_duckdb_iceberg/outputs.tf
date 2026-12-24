output "kms_key_arn" {
  description = "分析基盤用 KMS CMK の ARN"
  value       = aws_kms_key.analytics.arn
}

output "s3tables_table_bucket_arn" {
  description = "Amazon S3 Tables テーブルバケット ARN"
  value       = aws_s3tables_table_bucket.analytics.arn
}

output "s3tables_table_bucket_name" {
  description = "Amazon S3 Tables テーブルバケット名"
  value       = aws_s3tables_table_bucket.analytics.name
}

output "iceberg_namespace" {
  description = "Iceberg Namespace 名"
  value       = aws_s3tables_namespace.analytics.namespace
}

output "iceberg_table_name" {
  description = "Iceberg テーブル名"
  value       = aws_s3tables_table.events.name
}

output "iceberg_table_fqdn" {
  description = "Athena から参照する s3tablescatalog 完全修飾名"
  value       = "\"s3tablescatalog/${aws_s3tables_table_bucket.analytics.name}\".\"${aws_s3tables_namespace.analytics.namespace}\".\"${aws_s3tables_table.events.name}\""
}

output "duckdb_workgroup_name" {
  description = "DuckDB 用 Athena Workgroup 名"
  value       = aws_athena_workgroup.duckdb_analytics.name
}

output "duckdb_workgroup_arn" {
  description = "DuckDB 用 Athena Workgroup ARN"
  value       = aws_athena_workgroup.duckdb_analytics.arn
}

output "engine_v3_workgroup_name" {
  description = "Engine v3 用 Athena Workgroup 名"
  value       = aws_athena_workgroup.engine_v3.name
}

output "engine_v3_workgroup_arn" {
  description = "Engine v3 用 Athena Workgroup ARN"
  value       = aws_athena_workgroup.engine_v3.arn
}

output "cost_alerts_topic_arn" {
  description = "DPU・コストアラート通知用 SNS トピック ARN"
  value       = aws_sns_topic.cost_alerts.arn
}

output "duckdb_reader_policy_arn" {
  description = "DuckDB Workgroup + S3 Tables 最小権限読取ポリシー ARN"
  value       = aws_iam_policy.duckdb_reader.arn
}

output "engine_v3_reader_policy_arn" {
  description = "Engine v3 Workgroup + S3 Tables 最小権限読取ポリシー ARN"
  value       = aws_iam_policy.engine_v3_reader.arn
}

output "firehose_iceberg_stream_arn" {
  description = "Firehose → S3 Tables (Iceberg) 配信ストリーム ARN (無効時は null)"
  value       = var.enable_firehose_ingestion ? aws_kinesis_firehose_delivery_stream.iceberg_ingest[0].arn : null
}

output "firehose_iceberg_role_arn" {
  description = "Firehose 実行 IAM ロール ARN (Lake Formation 権限付与対象 / 無効時は null)"
  value       = var.enable_firehose_ingestion ? aws_iam_role.firehose_iceberg[0].arn : null
}

output "firehose_error_bucket_name" {
  description = "Firehose 配信失敗レコード出力先 S3 バケット名 (無効時は null)"
  value       = var.enable_firehose_ingestion ? aws_s3_bucket.firehose_errors[0].bucket : null
}
