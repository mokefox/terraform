"""
Zero-Trust Incident Response: Automated EC2 / ENI Quarantine Lambda
Triggered by Amazon GuardDuty High/Critical findings via Amazon EventBridge.
Isolates compromised internal servers instantly to prevent lateral movement (blast radius reduction).
"""

import json
import logging
import os
try:
    import boto3
except ImportError:
    boto3 = None
from typing import Dict, Any, List

logger = logging.getLogger()
logger.setLevel(logging.INFO)

QUARANTINE_SG_ID = os.environ.get("QUARANTINE_SG_ID", "")


def isolate_instance(ec2_client, instance_id: str, quarantine_sg_id: str) -> Dict[str, Any]:
    """
    Replaces the security groups of the compromised EC2 instance's primary ENI with the quarantine SG.
    Saves the original security group IDs into an instance tag for post-incident forensic restoration.
    """
    logger.info(f"[QUARANTINE] Starting containment for instance: {instance_id}")

    # 1. Describe instance to get network interfaces and existing security groups
    response = ec2_client.describe_instances(InstanceIds=[instance_id])
    reservations = response.get("Reservations", [])
    if not reservations or not reservations[0].get("Instances"):
        raise ValueError(f"Instance {instance_id} not found")

    instance = reservations[0]["Instances"][0]
    network_interfaces = instance.get("NetworkInterfaces", [])

    results = []
    for eni in network_interfaces:
        eni_id = eni["NetworkInterfaceId"]
        original_sgs = [sg["GroupId"] for sg in eni.get("Groups", [])]
        logger.warning(
            f"[QUARANTINE] ENI {eni_id} on {instance_id} has original SGs: {original_sgs}"
        )

        # Record original SGs as tags for forensics & rollback
        ec2_client.create_tags(
            Resources=[instance_id],
            Tags=[
                {
                    "Key": f"SecurityIncident:OriginalSGs:{eni_id}",
                    "Value": ",".join(original_sgs),
                },
                {
                    "Key": "SecurityIncident:Status",
                    "Value": "QUARANTINED",
                },
            ],
        )

        # Replace security groups with Quarantine SG
        ec2_client.modify_network_interface_attribute(
            NetworkInterfaceId=eni_id,
            Groups=[quarantine_sg_id],
        )
        logger.info(
            f"[QUARANTINE SUCCESS] ENI {eni_id} isolated with SG {quarantine_sg_id}"
        )
        results.append({"eni_id": eni_id, "original_sgs": original_sgs, "status": "ISOLATED"})

    return {
        "instance_id": instance_id,
        "action": "QUARANTINE_APPLIED",
        "quarantine_sg": quarantine_sg_id,
        "details": results,
    }


def lambda_handler(event: Dict[str, Any], context: Any) -> Dict[str, Any]:
    """
    Handles EventBridge event from Amazon GuardDuty.
    """
    logger.info(f"Received security event: {json.dumps(event)}")

    detail = event.get("detail", {})
    finding_type = detail.get("type", "UnknownFinding")
    severity = detail.get("severity", 0)

    # Filter out low severity events if triggered directly
    if severity < 7.0:
        logger.info(f"Finding severity {severity} is below threshold 7.0 (HIGH/CRITICAL). Skipping.")
        return {"status": "SKIPPED", "reason": "Low severity"}

    resource = detail.get("resource", {})
    resource_type = resource.get("resourceType", "")

    if not QUARANTINE_SG_ID:
        raise ValueError("QUARANTINE_SG_ID environment variable is not configured")

    ec2_client = boto3.client("ec2")

    if resource_type == "Instance":
        instance_details = resource.get("instanceDetails", {})
        instance_id = instance_details.get("instanceId")
        if not instance_id:
            logger.error("No instanceId found in GuardDuty finding")
            return {"status": "ERROR", "reason": "Missing instanceId"}

        logger.critical(
            f"🚨 CRITICAL THREAT DETECTED: {finding_type} (Severity: {severity}) on {instance_id}. Executing auto-containment!"
        )
        result = isolate_instance(ec2_client, instance_id, QUARANTINE_SG_ID)
        return {"status": "SUCCESS", "result": result}

    logger.info(f"Resource type {resource_type} does not support automatic SG quarantine.")
    return {"status": "SKIPPED", "resourceType": resource_type}
