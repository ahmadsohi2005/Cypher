import json
import unittest

from app.services.log_analyzer import parse_and_analyze_logs


class LogTriageMetadataTests(unittest.TestCase):
    def test_failed_ssh_login_has_explanation_and_attack_mapping(self):
        result = parse_and_analyze_logs(
            "Failed password for analyst from 203.0.113.10 port 22 ssh2"
        )

        event = result["flagged_events"][0]
        self.assertEqual(event["mitre"]["id"], "T1110")
        self.assertIn("unsuccessful SSH authentication", event["reason"])
        self.assertEqual(event["asset"], "203.0.113.10")
        self.assertEqual(event["direction"], "source_only")

    def test_network_event_attributes_host_and_direction(self):
        record = {
            "source_ip": "192.0.2.10",
            "destination_ip": "192.0.2.20",
            "host": {"name": "edge-01"},
            "message": "DROP",
        }

        result = parse_and_analyze_logs(json.dumps(record))
        event = result["flagged_events"][0]

        self.assertEqual(event["asset"], "edge-01")
        self.assertEqual(event["direction"], "source_to_destination")

    def test_unmapped_detection_does_not_claim_attack_technique(self):
        record = {
            "source_ip": "192.0.2.10",
            "destination_ip": "192.0.2.20",
            "message": "DROP",
        }

        result = parse_and_analyze_logs(json.dumps(record))

        self.assertIsNone(result["flagged_events"][0]["mitre"])


if __name__ == "__main__":
    unittest.main()
