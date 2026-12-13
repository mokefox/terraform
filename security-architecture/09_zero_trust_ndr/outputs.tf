# ==============================================================================
# Outputs: Zero-Trust NDR & Isolation
# ==============================================================================

output "guardduty_detector_id" {
  description = "GuardDuty Detector ID for internal network monitoring"
  value       = aws_guardduty_detector.internal_ndr.id
}

output "quarantine_security_group_id" {
  description = "Quarantine Security Group ID used for instant automated server isolation"
  value       = aws_security_group.quarantine_sg.id
}

output "dns_firewall_rule_group_id" {
  description = "Route 53 Resolver DNS Firewall Rule Group ID blocking C2 domains"
  value       = aws_route53_resolver_firewall_rule_group.dns_firewall_group.id
}

output "traffic_mirror_session_id" {
  description = "VPC Traffic Mirroring Session ID for Core Server NDR Inspection"
  value       = aws_ec2_traffic_mirror_session.core_server_session.id
}

output "quarantine_lambda_arn" {
  description = "Lambda Function ARN responsible for automated blast radius containment"
  value       = aws_lambda_function.auto_quarantine_function.arn
}
