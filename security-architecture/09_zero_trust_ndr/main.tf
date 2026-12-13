# ==============================================================================
# Layer 9: Zero-Trust NDR (Network Detection and Response) & Auto-Containment
# 対策: 社内サーバー間通信の監視、DNSファイアウォール、パケットミラーリング、
#       および GuardDuty 脅威検知時の自律隔離 (SOAR / Blast Radius 最小化)
# ==============================================================================

terraform {
  required_version = ">= 1.17.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "= 5.100.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "= 2.8.1"
    }
  }
}

# ------------------------------------------------------------------------------
# 1. Amazon GuardDuty (社内NW / VPC Flow Logs / DNS 機械学習脅威検知)
# ------------------------------------------------------------------------------
resource "aws_guardduty_detector" "internal_ndr" {
  enable                       = true
  finding_publishing_frequency = "FIFTEEN_MINUTES"

  datasources {
    s3_logs {
      enable = true
    }
    kubernetes {
      audit_logs {
        enable = true
      }
    }
    malware_protection {
      scan_ec2_instance_with_findings {
        ebs_volumes {
          enable = true
        }
      }
    }
  }

  tags = {
    Name        = "internal-network-guardduty"
    Environment = "production"
    Tier        = "Zero-Trust-NDR"
  }
}

# ------------------------------------------------------------------------------
# 2. Route 53 Resolver DNS Firewall (C2通信・DNSトンネリング・データ持ち出し遮断)
# ------------------------------------------------------------------------------
resource "aws_route53_resolver_firewall_domain_list" "blocked_c2_domains" {
  name = "malicious-c2-and-exfiltration-domains"
  domains = [
    "evil-c2.example.com.",
    "tor-exit.example.org.",
    "*.malware-traffic.net.",
    "*.data-leak-tunnel.org."
  ]

  tags = {
    Tier = "Zero-Trust-DNS"
  }
}

resource "aws_route53_resolver_firewall_rule_group" "dns_firewall_group" {
  name = "internal-server-dns-firewall"

  tags = {
    Tier = "Zero-Trust-DNS"
  }
}

resource "aws_route53_resolver_firewall_rule" "block_c2_rule" {
  name                    = "block-c2-rule"
  action                  = "BLOCK"
  block_response          = "NODATA"
  firewall_domain_list_id = aws_route53_resolver_firewall_domain_list.blocked_c2_domains.id
  firewall_rule_group_id  = aws_route53_resolver_firewall_rule_group.dns_firewall_group.id
  priority                = 100
}

resource "aws_route53_resolver_firewall_rule_group_association" "vpc_dns_firewall_assoc" {
  name                   = "vpc-dns-firewall-assoc"
  firewall_rule_group_id = aws_route53_resolver_firewall_rule_group.dns_firewall_group.id
  priority               = 101
  vpc_id                 = var.vpc_id
}

# ------------------------------------------------------------------------------
# 3. VPC Traffic Mirroring (基幹サーバーの L7 パケットを NDR センサーへ複製)
# ------------------------------------------------------------------------------
resource "aws_ec2_traffic_mirror_filter" "ndr_filter" {
  description = "Filter all suspicious traffic for NDR inspection"

  tags = {
    Name = "ndr-traffic-mirror-filter"
  }
}

resource "aws_ec2_traffic_mirror_filter_rule" "rule_inbound" {
  description              = "Mirror all inbound traffic to NDR"
  traffic_mirror_filter_id = aws_ec2_traffic_mirror_filter.ndr_filter.id
  rule_number              = 100
  rule_action              = "accept"
  traffic_direction        = "ingress"

  destination_cidr_block = "0.0.0.0/0"
  source_cidr_block      = "0.0.0.0/0"
}

resource "aws_ec2_traffic_mirror_filter_rule" "rule_outbound" {
  description              = "Mirror all outbound traffic to NDR"
  traffic_mirror_filter_id = aws_ec2_traffic_mirror_filter.ndr_filter.id
  rule_number              = 100
  rule_action              = "accept"
  traffic_direction        = "egress"

  destination_cidr_block = "0.0.0.0/0"
  source_cidr_block      = "0.0.0.0/0"
}

resource "aws_ec2_traffic_mirror_target" "ndr_sensor_target" {
  description          = "NDR packet inspection appliance ENI target"
  network_interface_id = var.ndr_sensor_eni_id

  tags = {
    Name = "ndr-sensor-target"
  }
}

resource "aws_ec2_traffic_mirror_session" "core_server_session" {
  description              = "Mirror core mission-critical server traffic to NDR"
  network_interface_id     = var.core_server_eni_id
  session_number           = 1
  traffic_mirror_filter_id = aws_ec2_traffic_mirror_filter.ndr_filter.id
  traffic_mirror_target_id = aws_ec2_traffic_mirror_target.ndr_sensor_target.id

  tags = {
    Name = "core-server-traffic-mirror-session"
  }
}

# ------------------------------------------------------------------------------
# 4. Quarantine Security Group (ゼロトラスト自律隔離SG: 被害局所化・全系停止防止)
#    最新ベストプラクティス: インラインルールを完全排除し aws_vpc_security_group_*_rule を使用
# ------------------------------------------------------------------------------
resource "aws_security_group" "quarantine_sg" {
  name        = "zero-trust-quarantine-sg"
  description = "Quarantine SG: completely cuts off all ingress/egress except restricted SOC forensics"
  vpc_id      = var.vpc_id

  tags = {
    Name     = "quarantine-security-group"
    Tier     = "Forensics-Containment"
    Critical = "True"
  }
}

# Ingress: SOCフォレンジック調査用ホストからのSSHのみ限定許可（他は全て物理ドロップ）
resource "aws_vpc_security_group_ingress_rule" "quarantine_soc_ssh" {
  security_group_id = aws_security_group.quarantine_sg.id
  description       = "Allow forensic investigation SSH only from dedicated SOC CIDR"
  from_port         = 22
  to_port           = 22
  ip_protocol       = "tcp"
  cidr_ipv4         = var.forensic_admin_cidr

  tags = {
    Role = "SOC-Forensic-Access-Only"
  }
}

# Egress: ゼロルール（定義なし＝全遮断）。C2ビーコン、内部横展開、データ持ち出しを完全ブロック

# ------------------------------------------------------------------------------
# 5. SOAR 自律隔離 Lambda & EventBridge (GuardDuty High/Critical 検知トリガー)
# ------------------------------------------------------------------------------
data "archive_file" "quarantine_lambda_zip" {
  type        = "zip"
  source_file = "${path.module}/quarantine_lambda.py"
  output_path = "${path.module}/quarantine_lambda_payload.zip"
}

resource "aws_iam_role" "quarantine_lambda_role" {
  name = "zero-trust-quarantine-lambda-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = "sts:AssumeRole"
        Effect = "Allow"
        Principal = {
          Service = "lambda.amazonaws.com"
        }
      }
    ]
  })
}

resource "aws_iam_policy" "quarantine_lambda_policy" {
  name        = "zero-trust-quarantine-lambda-policy"
  description = "Allows Lambda to isolate compromised EC2 instances and log execution"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "logs:CreateLogGroup",
          "logs:CreateLogStream",
          "logs:PutLogEvents"
        ]
        Resource = "arn:aws:logs:*:*:*"
      },
      {
        Effect = "Allow"
        Action = [
          "ec2:DescribeInstances",
          "ec2:DescribeNetworkInterfaces",
          "ec2:ModifyNetworkInterfaceAttribute",
          "ec2:CreateTags"
        ]
        Resource = "*"
      }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "quarantine_lambda_attach" {
  role       = aws_iam_role.quarantine_lambda_role.name
  policy_arn = aws_iam_policy.quarantine_lambda_policy.arn
}

resource "aws_cloudwatch_log_group" "quarantine_lambda_logs" {
  name              = "/aws/lambda/zero-trust-auto-quarantine"
  retention_in_days = 90
  kms_key_id        = var.kms_key_arn
}

resource "aws_lambda_function" "auto_quarantine_function" {
  filename         = data.archive_file.quarantine_lambda_zip.output_path
  function_name    = "zero-trust-auto-quarantine"
  role             = aws_iam_role.quarantine_lambda_role.arn
  handler          = "quarantine_lambda.lambda_handler"
  source_code_hash = data.archive_file.quarantine_lambda_zip.output_base64sha256
  runtime          = "python3.11"
  timeout          = 30

  environment {
    variables = {
      QUARANTINE_SG_ID = aws_security_group.quarantine_sg.id
    }
  }

  depends_on = [
    aws_cloudwatch_log_group.quarantine_lambda_logs,
    aws_iam_role_policy_attachment.quarantine_lambda_attach
  ]
}

# EventBridge: GuardDuty High (7.0+) / Critical (8.0+) イベントフィルタ
resource "aws_cloudwatch_event_rule" "guardduty_critical_findings" {
  name        = "guardduty-critical-internal-threat"
  description = "Capture GuardDuty high/critical severity findings on internal EC2 instances"

  event_pattern = jsonencode({
    source      = ["aws.guardduty"]
    detail-type = ["GuardDuty Finding"]
    detail = {
      severity = [
        7, 7.0, 7.1, 7.2, 7.3, 7.4, 7.5, 7.6, 7.7, 7.8, 7.9,
        8, 8.0, 8.1, 8.2, 8.3, 8.4, 8.5, 8.6, 8.7, 8.8, 8.9
      ]
      service = {
        resourceRole = ["TARGET"]
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "trigger_quarantine" {
  rule      = aws_cloudwatch_event_rule.guardduty_critical_findings.name
  target_id = "TriggerAutoQuarantineLambda"
  arn       = aws_lambda_function.auto_quarantine_function.arn
}

resource "aws_lambda_permission" "allow_eventbridge_to_call_quarantine" {
  statement_id  = "AllowExecutionFromEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.auto_quarantine_function.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.guardduty_critical_findings.arn
}

# ------------------------------------------------------------------------------
# 6. 大量データ持ち出し検知 (CloudWatch Alarm & S3 Request Metrics)
#    対策: アフラック・デンマーク型 (正規アクセスに見える短時間大量データ照会/ダウンロード)
#    重要: S3のBytesDownloadedをCloudWatchで収集するには aws_s3_bucket_metric が必須
# ------------------------------------------------------------------------------
resource "aws_s3_bucket_metric" "sensitive_data_metrics" {
  bucket = aws_s3_bucket.sensitive_data_store.id
  name   = "EntireBucket"
}

resource "aws_cloudwatch_metric_alarm" "high_data_exfiltration_alarm" {
  alarm_name          = "data-exfiltration-bytes-spike"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  metric_name         = "BytesDownloaded"
  namespace           = "AWS/S3"
  period              = 300 # 5分間
  statistic           = "Sum"
  threshold           = 1073741824 # 1GB (短時間での大量データ取得検知)
  alarm_description   = "Trigger alert when abnormal volume of data (>1GB in 5m) is downloaded"

  dimensions = {
    BucketName = aws_s3_bucket.sensitive_data_store.id
    FilterId   = aws_s3_bucket_metric.sensitive_data_metrics.name
  }

  tags = {
    Tier = "Data-Exfiltration-Defense"
  }
}

# ------------------------------------------------------------------------------
# 7. 機密情報専用 KMS CMK & 不要データ自動消去ライフサイクル
#    対策: タイムズカー・KDDI・DMDC型 (解約者・故人のデータや身元確認書類の過剰保持)
# ------------------------------------------------------------------------------
resource "aws_kms_key" "sensitive_data_key" {
  description             = "Dedicated CMK for sensitive PII (driver licenses, financial data)"
  deletion_window_in_days = 30
  enable_key_rotation     = true

  tags = {
    Name = "sensitive-pii-kms-key"
    Tier = "Data-Protection"
  }
}

resource "aws_s3_bucket" "sensitive_data_store" {
  bucket_prefix = "hardened-sensitive-pii-store-"
  force_destroy = true

  tags = {
    Name = "sensitive-pii-store"
    Tier = "Data-Protection"
  }
}

# 最新ベストプラクティス: ACL無効化 (BucketOwnerEnforced)
resource "aws_s3_bucket_ownership_controls" "sensitive_ownership" {
  bucket = aws_s3_bucket.sensitive_data_store.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "sensitive_encryption" {
  bucket = aws_s3_bucket.sensitive_data_store.id

  rule {
    apply_server_side_encryption_by_default {
      kms_master_key_id = aws_kms_key.sensitive_data_key.arn
      sse_algorithm     = "aws:kms"
    }
  }
}

resource "aws_s3_bucket_public_access_block" "sensitive_pab" {
  bucket                  = aws_s3_bucket.sensitive_data_store.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_lifecycle_configuration" "pii_retention_lifecycle" {
  bucket = aws_s3_bucket.sensitive_data_store.id

  rule {
    id     = "auto-delete-expired-pii"
    status = "Enabled"

    # 退会・解約後の不要データ、本人確認完了後の生画像の一時保管期限(90日)で自動消去
    filter {
      prefix = "temporary-verification/"
    }

    expiration {
      days = 90
    }
  }
}
