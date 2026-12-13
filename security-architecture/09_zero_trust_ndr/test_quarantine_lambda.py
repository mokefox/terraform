import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))

import unittest
from unittest.mock import MagicMock
from quarantine_lambda import isolate_instance, lambda_handler


class TestQuarantineLambda(unittest.TestCase):
    def test_isolate_instance_success(self):
        mock_ec2 = MagicMock()
        mock_ec2.describe_instances.return_value = {
            "Reservations": [
                {
                    "Instances": [
                        {
                            "InstanceId": "i-0123456789abcdef0",
                            "NetworkInterfaces": [
                                {
                                    "NetworkInterfaceId": "eni-11112222333344445",
                                    "Groups": [{"GroupId": "sg-original-1"}, {"GroupId": "sg-original-2"}],
                                }
                            ],
                        }
                    ]
                }
            ]
        }

        result = isolate_instance(mock_ec2, "i-0123456789abcdef0", "sg-quarantine-999")

        self.assertEqual(result["action"], "QUARANTINE_APPLIED")
        self.assertEqual(result["quarantine_sg"], "sg-quarantine-999")

        # Verify tags created to save original SGs
        mock_ec2.create_tags.assert_called_once_with(
            Resources=["i-0123456789abcdef0"],
            Tags=[
                {
                    "Key": "SecurityIncident:OriginalSGs:eni-11112222333344445",
                    "Value": "sg-original-1,sg-original-2",
                },
                {
                    "Key": "SecurityIncident:Status",
                    "Value": "QUARANTINED",
                },
            ],
        )

        # Verify ENI security group was replaced with quarantine SG
        mock_ec2.modify_network_interface_attribute.assert_called_once_with(
            NetworkInterfaceId="eni-11112222333344445",
            Groups=["sg-quarantine-999"],
        )

    def test_lambda_handler_skip_low_severity(self):
        event = {
            "detail": {
                "type": "Recon:EC2/PortProbeUnprotectedPort",
                "severity": 2.0,
            }
        }
        res = lambda_handler(event, None)
        self.assertEqual(res["status"], "SKIPPED")


if __name__ == "__main__":
    unittest.main()
