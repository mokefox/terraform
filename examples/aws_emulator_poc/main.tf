terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "= 6.49.0"
    }
  }
}

provider "aws" {
  region                      = var.aws_region
  skip_credentials_validation = true
  skip_metadata_api_check     = true
  skip_requesting_account_id  = true
  s3_use_path_style           = true
  insecure                    = true

  # AWS Provider reads AWS_ENDPOINT_URL automatically when set.
  # If emulator_endpoint is explicitly specified, configure individual service endpoints:
  dynamic "endpoints" {
    for_each = var.emulator_endpoint != "" ? [1] : []
    content {
      s3       = var.emulator_endpoint
      dynamodb = var.emulator_endpoint
      sqs      = var.emulator_endpoint
      iam      = var.emulator_endpoint
      ssm      = var.emulator_endpoint
      sts      = var.emulator_endpoint
    }
  }
}

# -----------------------------------------------------------------------------
# 1. Amazon S3 (Bucket + Object)
# -----------------------------------------------------------------------------
# Local AWS Emulator PoC: KMS / PublicAccessBlock APIs are outside the emulator PoC scope.
# trivy:ignore:AWS-0086
# trivy:ignore:AWS-0087
# trivy:ignore:AWS-0091
# trivy:ignore:AWS-0093
# trivy:ignore:AWS-0132
resource "aws_s3_bucket" "poc_bucket" {
  bucket        = "${var.project_name}-${var.environment}-bucket"
  force_destroy = true

  tags = {
    Environment = var.environment
    ManagedBy   = "Terraform-AWSEmulator"
  }
}

resource "aws_s3_bucket_versioning" "poc_bucket_versioning" {
  bucket = aws_s3_bucket.poc_bucket.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_object" "sample_object" {
  bucket = aws_s3_bucket.poc_bucket.id
  key    = "manifests/healthcheck.json"
  content = jsonencode({
    status    = "healthy"
    emulator  = "aws-emulator"
    timestamp = "2026-11-14T00:00:00Z"
  })
  content_type = "application/json"
}

# -----------------------------------------------------------------------------
# 2. Amazon DynamoDB Table
# -----------------------------------------------------------------------------
resource "aws_dynamodb_table" "poc_table" {
  name         = "${var.project_name}-${var.environment}-table"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "PK"
  range_key    = "SK"

  attribute {
    name = "PK"
    type = "S"
  }

  attribute {
    name = "SK"
    type = "S"
  }

  tags = {
    Environment = var.environment
    ManagedBy   = "Terraform-AWSEmulator"
  }
}

# -----------------------------------------------------------------------------
# 3. Amazon SQS Queue
# -----------------------------------------------------------------------------
# trivy:ignore:AWS-0096
resource "aws_sqs_queue" "poc_queue" {
  name                      = "${var.project_name}-${var.environment}-queue"
  delay_seconds             = 0
  max_message_size          = 262144
  message_retention_seconds = 86400
  receive_wait_time_seconds = 10

  tags = {
    Environment = var.environment
    ManagedBy   = "Terraform-AWSEmulator"
  }
}

# -----------------------------------------------------------------------------
# 4. AWS Systems Manager (SSM) Parameter
# -----------------------------------------------------------------------------
resource "aws_ssm_parameter" "poc_parameter" {
  # AWS SSM forbids parameter names prefixed with 'aws' or 'ssm' (case-insensitive).
  name  = "/poc/${var.project_name}/${var.environment}/api_endpoint"
  type  = "String"
  value = var.emulator_endpoint

  tags = {
    Environment = var.environment
    ManagedBy   = "Terraform-AWSEmulator"
  }
}

# -----------------------------------------------------------------------------
# 5. AWS IAM Role and Policy
# -----------------------------------------------------------------------------
resource "aws_iam_role" "poc_role" {
  name = "${var.project_name}-${var.environment}-role"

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

  tags = {
    Environment = var.environment
    ManagedBy   = "Terraform-AWSEmulator"
  }
}

resource "aws_iam_role_policy" "poc_role_policy" {
  name = "${var.project_name}-${var.environment}-policy"
  role = aws_iam_role.poc_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "s3:GetObject",
          "s3:PutObject"
        ]
        Resource = "${aws_s3_bucket.poc_bucket.arn}/*"
      }
    ]
  })
}
