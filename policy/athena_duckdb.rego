package terraform.athena_duckdb

# ==============================================================================
# Amazon Athena (DuckDB) & S3 Tables (Iceberg) ガバナンスポリシー (Rego v0)
# ==============================================================================

reserved_duckdb_workgroup_names := {"duckdb", "athena-duckdb", "athenaduckdb"}

unsupported_duckdb_config_blocks := [
	"customer_content_encryption_configuration",
	"identity_center_configuration",
	"execution_role",
	"monitoring_configuration",
]

duckdb_monitored_metrics := {"DPUCount", "DPUConsumed", "EngineExecutionTime"}

is_duckdb_workgroup(resource) {
	resource.type == "aws_athena_workgroup"
	cfg := resource.change.after.configuration[_]
	ev := cfg.engine_version[_]
	ev.selected_engine_version == "DuckDB"
}

# 1. DuckDB 予約語ワークグループ名の禁止
deny[msg] {
	resource := input.resource_changes[_]
	resource.type == "aws_athena_workgroup"
	name := lower(resource.change.after.name)
	reserved_duckdb_workgroup_names[name]
	msg := sprintf("Athena workgroup '%s' uses reserved DuckDB name '%s'. Choose a different name.", [resource.name, resource.change.after.name])
}

# 2. 全 Athena Workgroup で enforce_workgroup_configuration & CloudWatch メトリクスを必須化
deny[msg] {
	resource := input.resource_changes[_]
	resource.type == "aws_athena_workgroup"
	cfg := resource.change.after.configuration[_]
	cfg.enforce_workgroup_configuration != true
	msg := sprintf("Athena workgroup '%s' must set enforce_workgroup_configuration = true.", [resource.name])
}

deny[msg] {
	resource := input.resource_changes[_]
	resource.type == "aws_athena_workgroup"
	cfg := resource.change.after.configuration[_]
	cfg.publish_cloudwatch_metrics_enabled != true
	msg := sprintf("Athena workgroup '%s' must set publish_cloudwatch_metrics_enabled = true for cost and performance observability.", [resource.name])
}

# 3. DuckDB Workgroup 固有チェック
# 3a. managed_query_results_configuration.enabled = true を推奨・必須化
deny[msg] {
	resource := input.resource_changes[_]
	is_duckdb_workgroup(resource)
	cfg := resource.change.after.configuration[_]
	not cfg.managed_query_results_configuration
	msg := sprintf("DuckDB workgroup '%s' must enable managed_query_results_configuration.", [resource.name])
}

deny[msg] {
	resource := input.resource_changes[_]
	is_duckdb_workgroup(resource)
	cfg := resource.change.after.configuration[_]
	mgr := cfg.managed_query_results_configuration[_]
	mgr.enabled != true
	msg := sprintf("DuckDB workgroup '%s' must set managed_query_results_configuration.enabled = true.", [resource.name])
}

deny[msg] {
	resource := input.resource_changes[_]
	is_duckdb_workgroup(resource)
	cfg := resource.change.after.configuration[_]
	mgr := cfg.managed_query_results_configuration[_]
	not mgr.encryption_configuration
	msg := sprintf("DuckDB workgroup '%s' must configure KMS CMK encryption for managed_query_results_configuration.", [resource.name])
}

deny[msg] {
	resource := input.resource_changes[_]
	is_duckdb_workgroup(resource)
	cfg := resource.change.after.configuration[_]
	mgr := cfg.managed_query_results_configuration[_]
	enc := mgr.encryption_configuration[_]
	not enc.kms_key
	msg := sprintf("DuckDB workgroup '%s' must specify kms_key under managed_query_results_configuration.encryption_configuration.", [resource.name])
}

# 3b. bytes_scanned_cutoff_per_query は DuckDB では強制されないため誤認防止で禁止
deny[msg] {
	resource := input.resource_changes[_]
	is_duckdb_workgroup(resource)
	cfg := resource.change.after.configuration[_]
	cfg.bytes_scanned_cutoff_per_query > 0
	msg := sprintf("DuckDB workgroup '%s' sets bytes_scanned_cutoff_per_query, which is NOT enforced by the DuckDB engine. Remove it and rely on DPU/execution-time CloudWatch alarms and AWS Budgets.", [resource.name])
}

# 3c. DuckDB プレビューで非対応の構成ブロックを遮断
deny[msg] {
	resource := input.resource_changes[_]
	is_duckdb_workgroup(resource)
	cfg := resource.change.after.configuration[_]
	field := unsupported_duckdb_config_blocks[_]
	val := cfg[field]
	val != null
	count(val) > 0
	msg := sprintf("DuckDB workgroup '%s' configures unsupported preview field '%s'.", [resource.name, field])
}

# 3d. DuckDB Workgroup には AWS/Athena DPU または実行時間の CloudWatch Alarm が必須
has_duckdb_alarm(wg_name) {
	alarm := input.resource_changes[_]
	alarm.type == "aws_cloudwatch_metric_alarm"
	after := alarm.change.after
	after.namespace == "AWS/Athena"
	duckdb_monitored_metrics[after.metric_name]
	after.dimensions.WorkGroup == wg_name
}

deny[msg] {
	resource := input.resource_changes[_]
	is_duckdb_workgroup(resource)
	wg_name := resource.change.after.name
	not has_duckdb_alarm(wg_name)
	msg := sprintf("DuckDB workgroup '%s' (%s) must have at least one AWS/Athena CloudWatch alarm monitoring DPUCount, DPUConsumed, or EngineExecutionTime.", [resource.name, wg_name])
}

# 4. S3 Tables バケット: 未参照ファイル削除の有効化必須
deny[msg] {
	resource := input.resource_changes[_]
	resource.type == "aws_s3tables_table_bucket"
	not resource.change.after.maintenance_configuration
	msg := sprintf("S3 Tables bucket '%s' must enable maintenance_configuration.iceberg_unreferenced_file_removal.", [resource.name])
}

deny[msg] {
	resource := input.resource_changes[_]
	resource.type == "aws_s3tables_table_bucket"
	mc := resource.change.after.maintenance_configuration[_]
	ufr := mc.iceberg_unreferenced_file_removal[_]
	ufr.status != "enabled"
	msg := sprintf("S3 Tables bucket '%s' must set iceberg_unreferenced_file_removal.status = 'enabled'.", [resource.name])
}

# 5. S3 Tables Iceberg テーブル: 自動コンパクション (64-512MB) とスナップショット管理を必須化
deny[msg] {
	resource := input.resource_changes[_]
	resource.type == "aws_s3tables_table"
	resource.change.after.format == "ICEBERG"
	not resource.change.after.maintenance_configuration
	msg := sprintf("Iceberg table '%s' must configure maintenance_configuration (iceberg_compaction and iceberg_snapshot_management).", [resource.name])
}

deny[msg] {
	resource := input.resource_changes[_]
	resource.type == "aws_s3tables_table"
	resource.change.after.format == "ICEBERG"
	mc := resource.change.after.maintenance_configuration[_]
	comp := mc.iceberg_compaction[_]
	comp.status != "enabled"
	msg := sprintf("Iceberg table '%s' must set iceberg_compaction.status = 'enabled' to prevent small-file cost bloat.", [resource.name])
}

deny[msg] {
	resource := input.resource_changes[_]
	resource.type == "aws_s3tables_table"
	resource.change.after.format == "ICEBERG"
	mc := resource.change.after.maintenance_configuration[_]
	comp := mc.iceberg_compaction[_]
	size := comp.settings[_].target_file_size_mb
	size < 64
	msg := sprintf("Iceberg table '%s' target_file_size_mb (%v) must be >= 64 MB.", [resource.name, size])
}

deny[msg] {
	resource := input.resource_changes[_]
	resource.type == "aws_s3tables_table"
	resource.change.after.format == "ICEBERG"
	mc := resource.change.after.maintenance_configuration[_]
	comp := mc.iceberg_compaction[_]
	size := comp.settings[_].target_file_size_mb
	size > 512
	msg := sprintf("Iceberg table '%s' target_file_size_mb (%v) must be <= 512 MB.", [resource.name, size])
}

deny[msg] {
	resource := input.resource_changes[_]
	resource.type == "aws_s3tables_table"
	resource.change.after.format == "ICEBERG"
	mc := resource.change.after.maintenance_configuration[_]
	snap := mc.iceberg_snapshot_management[_]
	snap.status != "enabled"
	msg := sprintf("Iceberg table '%s' must set iceberg_snapshot_management.status = 'enabled'.", [resource.name])
}

# 6. Firehose → Iceberg 配信ストリーム: 小ファイル乱立防止 & フォールバック S3 必須化
deny[msg] {
	resource := input.resource_changes[_]
	resource.type == "aws_kinesis_firehose_delivery_stream"
	resource.change.after.destination == "iceberg"
	ic := resource.change.after.iceberg_configuration[_]
	ic.buffering_size < 64
	msg := sprintf("Firehose Iceberg stream '%s' buffering_size (%v MB) must be >= 64 MB to prevent small-file bloat.", [resource.name, ic.buffering_size])
}

deny[msg] {
	resource := input.resource_changes[_]
	resource.type == "aws_kinesis_firehose_delivery_stream"
	resource.change.after.destination == "iceberg"
	ic := resource.change.after.iceberg_configuration[_]
	not ic.s3_configuration
	msg := sprintf("Firehose Iceberg stream '%s' must configure s3_configuration as error/fallback storage.", [resource.name])
}

deny[msg] {
	resource := input.resource_changes[_]
	resource.type == "aws_kinesis_firehose_delivery_stream"
	resource.change.after.destination == "iceberg"
	ic := resource.change.after.iceberg_configuration[_]
	not contains(ic.catalog_arn, ":catalog")
	msg := sprintf("Firehose Iceberg stream '%s' catalog_arn '%s' must point to a Glue / s3tablescatalog ARN.", [resource.name, ic.catalog_arn])
}
