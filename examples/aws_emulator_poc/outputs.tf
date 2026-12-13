output "s3_bucket_name" {
  description = "Name of the created S3 bucket"
  value       = aws_s3_bucket.poc_bucket.id
}

output "s3_bucket_arn" {
  description = "ARN of the created S3 bucket"
  value       = aws_s3_bucket.poc_bucket.arn
}

output "dynamodb_table_name" {
  description = "Name of the DynamoDB table"
  value       = aws_dynamodb_table.poc_table.name
}

output "dynamodb_table_arn" {
  description = "ARN of the DynamoDB table"
  value       = aws_dynamodb_table.poc_table.arn
}

output "sqs_queue_url" {
  description = "URL of the SQS Queue"
  value       = aws_sqs_queue.poc_queue.url
}

output "sqs_queue_arn" {
  description = "ARN of the SQS Queue"
  value       = aws_sqs_queue.poc_queue.arn
}

output "ssm_parameter_name" {
  description = "Name of the SSM parameter"
  value       = aws_ssm_parameter.poc_parameter.name
}

output "iam_role_arn" {
  description = "ARN of the IAM role"
  value       = aws_iam_role.poc_role.arn
}
