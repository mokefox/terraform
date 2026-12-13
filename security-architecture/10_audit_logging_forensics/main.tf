# ==============================================================================
# Layer 10: Audit Logging, Tamper-Proof Preservation (WORM) & Forensic Analytics
# 対策: 証跡改竄防止 (S3 Object Lock COMPLIANCE), CloudTrail Log Validation,
#       S3 データイベント監査 (大量照会特定), Athena UEBA / フォレンジック調査基盤
# ==============================================================================

terraform {
  required_version = ">= 1.17.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "= 5.100.0"
    }
  }
}

data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

# ------------------------------------------------------------------------------
# 1. 監査ログ専用 KMS CMK (自動ローテーション & 分離ポリシー)
# ------------------------------------------------------------------------------
resource "aws_kms_key" "audit_log_key" {
  description             = "Dedicated CMK for Tamper-Proof Audit Logs and CloudTrail"
  deletion_window_in_days = 30
  enable_key_rotation     = true

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "EnableRootPermissions"
        Effect = "Allow"
        Principal = {
          AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"
        }
        Action   = "kms:*"
        Resource = "*"
      },
      {
        Sid    = "AllowCloudTrailToEncryptLogs"
        Effect = "Allow"
        Principal = {
          Service = "cloudtrail.amazonaws.com"
        }
        Action = [
          "kms:GenerateDataKey*",
          "kms:DescribeKey"
        ]
        Resource = "*"
        Condition = {
          StringLike = {
            "kms:EncryptionContext:aws:cloudtrail:arn" = "arn:aws:cloudtrail:*:${data.aws_caller_identity.current.account_id}:trail/*"
          }
        }
      },
      {
        Sid    = "AllowForensicAnalystsToDecrypt"
        Effect = "Allow"
        Principal = {
          AWS = var.forensic_analyst_role_arn
        }
        Action = [
          "kms:Decrypt",
          "kms:DescribeKey"
        ]
        Resource = "*"
      }
    ]
  })

  tags = {
    Name = "audit-log-preservation-kms-key"
    Tier = "Security-Compliance-WORM"
  }
}

# ------------------------------------------------------------------------------
# 2. 改竄不可 (WORM) S3 監査ログ保管庫 (Object Lock COMPLIANCE モード)
# ------------------------------------------------------------------------------
resource "aws_s3_bucket" "audit_log_vault" {
  bucket_prefix       = "tamper-proof-audit-vault-"
  object_lock_enabled = true
  force_destroy       = false # 法的証跡のため誤破棄を抑止

  tags = {
    Name       = "tamper-proof-audit-vault"
    Tier       = "Forensic-WORM"
    Compliance = "SEC-17a-4 / CIS-AWS"
  }
}

# 最新ベストプラクティス: ACL無効化 (BucketOwnerEnforced)
resource "aws_s3_bucket_ownership_controls" "vault_ownership" {
  bucket = aws_s3_bucket.audit_log_vault.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_versioning" "vault_versioning" {
  bucket = aws_s3_bucket.audit_log_vault.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_object_lock_configuration" "vault_lock" {
  bucket = aws_s3_bucket.audit_log_vault.id

  rule {
    default_retention {
      mode  = "COMPLIANCE" # root アカウントを含め一切の削除・上書きを禁止
      years = var.log_retention_years
    }
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "vault_encryption" {
  bucket = aws_s3_bucket.audit_log_vault.id

  rule {
    apply_server_side_encryption_by_default {
      kms_master_key_id = aws_kms_key.audit_log_key.arn
      sse_algorithm     = "aws:kms"
    }
  }
}

resource "aws_s3_bucket_public_access_block" "vault_pab" {
  bucket                  = aws_s3_bucket.audit_log_vault.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_policy" "vault_strict_policy" {
  bucket = aws_s3_bucket.audit_log_vault.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      # (a) 通信暗号化の強制 (HTTPS only)
      {
        Sid       = "EnforceTLSRequestsOnly"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource = [
          aws_s3_bucket.audit_log_vault.arn,
          "${aws_s3_bucket.audit_log_vault.arn}/*"
        ]
        Condition = {
          Bool = {
            "aws:SecureTransport" = "false"
          }
        }
      },
      # (b) CloudTrail からのログ書き込み許可 (Confused Deputy 対策 SourceArn 指定)
      {
        Sid    = "AWSCloudTrailAclCheck"
        Effect = "Allow"
        Principal = {
          Service = "cloudtrail.amazonaws.com"
        }
        Action   = "s3:GetBucketAcl"
        Resource = aws_s3_bucket.audit_log_vault.arn
      },
      {
        Sid    = "AWSCloudTrailWrite"
        Effect = "Allow"
        Principal = {
          Service = "cloudtrail.amazonaws.com"
        }
        Action   = "s3:PutObject"
        Resource = "${aws_s3_bucket.audit_log_vault.arn}/AWSLogs/${data.aws_caller_identity.current.account_id}/*"
        Condition = {
          StringEquals = {
            "aws:SourceArn" = "arn:aws:cloudtrail:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:trail/enterprise-audit-trail"
          }
        }
      },
      # (c) ログ削除・改竄の完全拒否 (Deny Delete to All)
      {
        Sid       = "DenyAllDeletes"
        Effect    = "Deny"
        Principal = "*"
        Action = [
          "s3:DeleteObject",
          "s3:DeleteObjectVersion"
        ]
        Resource = "${aws_s3_bucket.audit_log_vault.arn}/*"
      }
    ]
  })
}

# ------------------------------------------------------------------------------
# 3. AWS CloudTrail (全リージョン管理イベント + S3 データイベント監査)
# ------------------------------------------------------------------------------
resource "aws_cloudtrail" "main_audit_trail" {
  name                          = "enterprise-audit-trail"
  s3_bucket_name                = aws_s3_bucket.audit_log_vault.id
  include_global_service_events = true
  is_multi_region_trail         = true
  enable_log_file_validation    = true # SHA-256 ダイジェストファイルによる改竄検証
  kms_key_id                    = aws_kms_key.audit_log_key.arn

  # 管理イベント (全API読み書き)
  advanced_event_selector {
    name = "Log All Management Events"

    field_selector {
      field  = "eventCategory"
      equals = ["Management"]
    }
  }

  # S3 データイベント (GetObject, PutObject などの機密データ照会履歴を全量記録)
  # 対策: アフラック・デジタル庁事案のような正規権限による大量ダウンロードを追跡
  advanced_event_selector {
    name = "Log All S3 Data Events"

    field_selector {
      field  = "eventCategory"
      equals = ["Data"]
    }
    field_selector {
      field  = "resources.type"
      equals = ["AWS::S3::Object"]
    }
  }

  depends_on = [
    aws_s3_bucket_policy.vault_strict_policy
  ]

  tags = {
    Name = "enterprise-audit-trail"
    Tier = "Security-Audit"
  }
}

# ------------------------------------------------------------------------------
# 4. Amazon Athena フォレンジック・UEBA 調査基盤
# ------------------------------------------------------------------------------
resource "aws_s3_bucket" "athena_results" {
  bucket_prefix = "athena-forensic-results-"
  force_destroy = true

  tags = {
    Name = "athena-forensic-query-results"
    Tier = "Forensics"
  }
}

resource "aws_s3_bucket_ownership_controls" "athena_ownership" {
  bucket = aws_s3_bucket.athena_results.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "athena_results_encryption" {
  bucket = aws_s3_bucket.athena_results.id

  rule {
    apply_server_side_encryption_by_default {
      kms_master_key_id = aws_kms_key.audit_log_key.arn
      sse_algorithm     = "aws:kms"
    }
  }
}

resource "aws_s3_bucket_public_access_block" "athena_results_pab" {
  bucket                  = aws_s3_bucket.athena_results.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_athena_workgroup" "forensic_workgroup" {
  name        = "secops-forensic-analytics"
  description = "Dedicated Athena workgroup for CSIRT security incident investigations and UEBA queries"
  state       = "ENABLED"

  configuration {
    enforce_workgroup_configuration    = true
    publish_cloudwatch_metrics_enabled = true

    result_configuration {
      output_location = "s3://${aws_s3_bucket.athena_results.id}/forensic-queries/"

      encryption_configuration {
        encryption_option = "SSE_KMS"
        kms_key_arn       = aws_kms_key.audit_log_key.arn
      }
    }
  }

  tags = {
    Tier = "SecOps-Forensics"
  }
}

resource "aws_glue_catalog_database" "forensic_catalog" {
  name        = "security_forensic_db"
  description = "Glue database cataloging enterprise audit logs for forensic queries"
}
