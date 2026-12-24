# ==============================================================================
# 2系統 Athena Workgroup 構成
#   1. Engine v3 Workgroup: 軽量/定型スキャン向け ($5/TB 課金, BytesScannedCutoff 有効)
#   2. DuckDB Workgroup   : 大規模集計・複雑 JOIN・探索/AIエージェント向け (DPU-hour 課金)
# ==============================================================================

resource "aws_athena_workgroup" "engine_v3" {
  name        = local.engine_v3_workgroup_name
  description = "Lightweight/predictable scan workgroup (Athena Engine v3 with strict bytes-scanned cutoff)"
  state       = "ENABLED"

  configuration {
    enforce_workgroup_configuration    = true
    bytes_scanned_cutoff_per_query     = var.v3_bytes_scanned_cutoff_bytes
    publish_cloudwatch_metrics_enabled = true

    engine_version {
      selected_engine_version = "Athena engine version 3"
    }

    result_configuration {
      output_location = "s3://${aws_s3_bucket.v3_results.bucket}/results/"

      encryption_configuration {
        encryption_option = "SSE_KMS"
        kms_key_arn       = aws_kms_key.analytics.arn
      }
    }
  }

  tags = merge(local.common_tags, {
    AthenaEngine = "engine-v3"
    CostModel    = "bytes-scanned"
  })
}

# DuckDB Workgroup (プレビュー仕様対応)
# 重要:
#   - bytes_scanned_cutoff_per_query は API で受理されても DuckDB では強制されないため、あえて未設定とする。
#     コスト防御は monitoring_and_cost.tf の CloudWatch Alarm (DPUCount / DPUConsumed / EngineExecutionTime) と
#     AWS Budgets、および aws/scripts/athena_duckdb/query_router.py の振り分けで実施する。
#   - プレビュー制限のため、execution_role / identity_center_configuration / monitoring_configuration /
#     customer_content_encryption_configuration は指定しない。
#trivy:ignore:AWS-0006 Trivy は result_configuration.encryption_configuration のみ検査するため、DuckDB マネージド結果への CMK 暗号化は managed_query_results_configuration.encryption_configuration で担保する
resource "aws_athena_workgroup" "duckdb_analytics" {
  name        = local.duckdb_workgroup_name
  description = "Large-scale analytics & agentic query workgroup powered by DuckDB on Iceberg (S3 Tables)"
  state       = "ENABLED"

  configuration {
    enforce_workgroup_configuration    = true
    publish_cloudwatch_metrics_enabled = true

    engine_version {
      selected_engine_version = "DuckDB"
    }

    # DuckDB エンジンでは Athena マネージドクエリ結果ストレージを利用 (保存・読込コスト無料 + CMK 暗号化)
    managed_query_results_configuration {
      enabled = true

      encryption_configuration {
        kms_key = aws_kms_key.analytics.arn
      }
    }
  }

  tags = merge(local.common_tags, {
    AthenaEngine = "duckdb"
    CostModel    = "dpu-hour"
  })
}
