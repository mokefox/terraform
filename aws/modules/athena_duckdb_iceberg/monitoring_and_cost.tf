# ==============================================================================
# DuckDB コスト・暴走クエリ監視 (CloudWatch Alarms + AWS Budgets + SNS)
# DuckDB は bytes_scanned_cutoff_per_query が非強制のため、DPU / 実行時間監視を必須化する。
# ==============================================================================

resource "aws_sns_topic" "cost_alerts" {
  name              = "${local.name_prefix}-athena-duckdb-cost-alerts"
  kms_master_key_id = aws_kms_key.analytics.arn

  tags = local.common_tags
}

resource "aws_sns_topic_subscription" "cost_alert_emails" {
  for_each = toset(var.budget_alert_emails)

  topic_arn = aws_sns_topic.cost_alerts.arn
  protocol  = "email"
  endpoint  = each.value
}

resource "aws_cloudwatch_metric_alarm" "duckdb_dpu_count" {
  alarm_name          = "${local.name_prefix}-duckdb-high-dpu-count"
  alarm_description   = "DuckDB Workgroup の単発クエリ最大 DPUCount が閾値 (${var.duckdb_dpu_count_alarm_threshold}) を超過しました"
  namespace           = "AWS/Athena"
  metric_name         = "DPUCount"
  statistic           = "Maximum"
  period              = 300
  evaluation_periods  = 1
  threshold           = var.duckdb_dpu_count_alarm_threshold
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"

  dimensions = {
    WorkGroup = aws_athena_workgroup.duckdb_analytics.name
  }

  alarm_actions = [aws_sns_topic.cost_alerts.arn]
  ok_actions    = [aws_sns_topic.cost_alerts.arn]

  tags = local.common_tags
}

resource "aws_cloudwatch_metric_alarm" "duckdb_dpu_consumed" {
  alarm_name          = "${local.name_prefix}-duckdb-high-dpu-consumed"
  alarm_description   = "DuckDB Workgroup の同時消費 DPUConsumed が閾値 (${var.duckdb_dpu_consumed_alarm_threshold}) を超過しました"
  namespace           = "AWS/Athena"
  metric_name         = "DPUConsumed"
  statistic           = "Maximum"
  period              = 300
  evaluation_periods  = 2
  threshold           = var.duckdb_dpu_consumed_alarm_threshold
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"

  dimensions = {
    WorkGroup = aws_athena_workgroup.duckdb_analytics.name
  }

  alarm_actions = [aws_sns_topic.cost_alerts.arn]
  ok_actions    = [aws_sns_topic.cost_alerts.arn]

  tags = local.common_tags
}

resource "aws_cloudwatch_metric_alarm" "duckdb_exec_time" {
  alarm_name          = "${local.name_prefix}-duckdb-long-execution-time"
  alarm_description   = "DuckDB Workgroup の EngineExecutionTime が閾値 (${var.duckdb_exec_time_alarm_ms} ms) を超過しました"
  namespace           = "AWS/Athena"
  metric_name         = "EngineExecutionTime"
  statistic           = "Maximum"
  period              = 300
  evaluation_periods  = 1
  threshold           = var.duckdb_exec_time_alarm_ms
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"

  dimensions = {
    WorkGroup = aws_athena_workgroup.duckdb_analytics.name
  }

  alarm_actions = [aws_sns_topic.cost_alerts.arn]

  tags = local.common_tags
}

resource "aws_cloudwatch_metric_alarm" "v3_data_scanned" {
  alarm_name          = "${local.name_prefix}-athena-v3-high-scan-bytes"
  alarm_description   = "Engine v3 Workgroup の5分間合計スキャン量が閾値 (${var.v3_data_scanned_alarm_bytes} bytes) を超過。DuckDB Workgroup へのルーティングを検討してください"
  namespace           = "AWS/Athena"
  metric_name         = "ProcessedBytes"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = var.v3_data_scanned_alarm_bytes
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"

  dimensions = {
    WorkGroup = aws_athena_workgroup.engine_v3.name
  }

  alarm_actions = [aws_sns_topic.cost_alerts.arn]

  tags = local.common_tags
}

resource "aws_budgets_budget" "athena_monthly" {
  name         = "${local.name_prefix}-athena-monthly-budget"
  budget_type  = "COST"
  limit_amount = tostring(var.monthly_budget_usd)
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  cost_filter {
    name   = "Service"
    values = ["Amazon Athena"]
  }

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 80
    threshold_type             = "PERCENTAGE"
    notification_type          = "ACTUAL"
    subscriber_sns_topic_arns  = [aws_sns_topic.cost_alerts.arn]
    subscriber_email_addresses = var.budget_alert_emails
  }

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 100
    threshold_type             = "PERCENTAGE"
    notification_type          = "ACTUAL"
    subscriber_sns_topic_arns  = [aws_sns_topic.cost_alerts.arn]
    subscriber_email_addresses = var.budget_alert_emails
  }

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 110
    threshold_type             = "PERCENTAGE"
    notification_type          = "FORECASTED"
    subscriber_sns_topic_arns  = [aws_sns_topic.cost_alerts.arn]
    subscriber_email_addresses = var.budget_alert_emails
  }

  tags = local.common_tags
}
