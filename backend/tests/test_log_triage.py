import json
import unittest

from app.services.log_analyzer import parse_and_analyze_logs


class LogTriageMetadataTests(unittest.TestCase):
    def test_web_attack_sample_detects_sql_injection_with_spaces_in_request_target(self):
        result = parse_and_analyze_logs(
            """192.168.1.105 - - [19/Aug/2026:10:14:22 +0000] "GET /index.php?id=1' UNION SELECT null, username, password FROM users-- HTTP/1.1" 200 4522 "-" "Mozilla/5.0"
10.0.0.45 - - [19/Aug/2026:10:14:25 +0000] "GET /../../etc/passwd HTTP/1.1" 404 231 "-" "sqlmap/1.6.4"
192.168.1.105 - - [19/Aug/2026:10:15:01 +0000] "GET /search?q=<script>alert('XSS')</script> HTTP/1.1" 200 1200 "-" "Mozilla/5.0"
172.16.0.22 - - [19/Aug/2026:10:15:10 +0000] "GET /.env HTTP/1.1" 404 162 "-" "Nikto/2.1.6"
203.0.113.22 - - [19/Aug/2026:10:15:30 +0000] "GET /search?q=1%20UNION%20SELECT HTTP/1.1" 404 231 "-" "Mozilla/5.0"
192.168.1.50 - - [19/Aug/2026:10:16:00 +0000] "GET /dashboard HTTP/1.1" 200 8921 "-" "Mozilla/5.0"""
        )

        threats = {event["threat"] for event in result["flagged_events"]}
        self.assertIn("SQL Injection (SQLi)", threats)
        self.assertIn("Path Traversal / LFI", threats)
        self.assertIn("Cross-Site Scripting (XSS)", threats)
        self.assertIn("Sensitive File Probing", threats)
        self.assertIn("Automated Scanner Activity", threats)
        self.assertEqual(
            sum(event["threat"] == "SQL Injection (SQLi)" for event in result["flagged_events"]),
            2,
        )

    def test_combined_apache_logs_count_http_status_and_detect_encoded_payloads(self):
        result = parse_and_analyze_logs(
            """203.0.113.10 - - [23/Dec/2026:12:34:56 +0000] "GET /search?q=1%20UNION%20SELECT HTTP/1.1" 404 123 "-" "Mozilla/5.0"
192.0.2.20 - - [23/Dec/2026:12:35:01 +0000] "GET /index.html HTTP/1.1" 200 512 "https://example.test/" "Mozilla/5.0\""""
        )

        self.assertEqual(result["summary"]["total_lines"], 2)
        self.assertEqual(result["summary"]["http_status_codes"], {"404": 1, "200": 1})
        self.assertEqual(result["summary"]["threat_distribution"]["SQL Injection (SQLi)"], 1)
        self.assertEqual(result["flagged_events"][0]["source_ip"], "203.0.113.10")

    def test_key_value_application_logs_extract_fields_and_correlate_failed_auth(self):
        result = parse_and_analyze_logs(
            """timestamp=2026-12-23T12:00:00Z level=ERROR service=auth-api event=login_failed username=alice src_ip=203.0.113.44 status=401 message="authentication failure"
timestamp=2026-12-23T12:00:01Z level=ERROR service=auth-api event=login_failed username=admin src_ip=203.0.113.44 status=401 message="authentication failure"
timestamp=2026-12-23T12:00:02Z level=ERROR service=auth-api event=login_failed username=root src_ip=203.0.113.44 status=401 message=authentication_failure"""
        )

        self.assertEqual(result["summary"]["http_status_codes"], {"401": 3})
        self.assertEqual(result["summary"]["brute_force_alerts"][0]["failed_attempts"], 3)
        self.assertEqual(result["summary"]["threat_distribution"]["Application Authentication Failure"], 3)
        self.assertEqual(result["summary"]["threat_distribution"]["Application Error"], 3)
        event = result["flagged_events"][0]
        self.assertEqual(event["source_ip"], "203.0.113.44")
        self.assertEqual(event["user"], "alice")
        self.assertEqual(event["timestamp"], "2026-12-23T12:00:00Z")

        plain_text_result = parse_and_analyze_logs(
            "2026-12-23 12:01:00 ERROR com.example.Api - database connection failed"
        )
        self.assertEqual(
            plain_text_result["summary"]["threat_distribution"]["Application Error"],
            1,
        )

    def test_key_value_firewall_event_supports_action_blocked(self):
        result = parse_and_analyze_logs(
            "timestamp=2026-12-23T12:00:00Z action=blocked src_ip=198.51.100.10 dst_ip=192.0.2.5"
        )

        event = result["flagged_events"][0]
        self.assertEqual(event["threat"], "Firewall Traffic Blocked")
        self.assertEqual(event["source_ip"], "198.51.100.10")
        self.assertEqual(event["destination_ip"], "192.0.2.5")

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

    def test_apache_request_with_spaces_keeps_source_ip_and_http_status(self):
        result = parse_and_analyze_logs(
            """192.168.1.105 - - [19/Aug/2026:10:14:22 +0000] "GET /index.php?id=1' UNION SELECT null, username, password FROM users-- HTTP/1.1" 200 4522 "-" "Mozilla/5.0"
10.0.0.45 - - [19/Aug/2026:10:14:25 +0000] "GET /../../etc/passwd HTTP/1.1" 404 231 "-" "sqlmap/1.6.4\""""
        )

        self.assertEqual(result["summary"]["http_status_codes"], {"200": 1, "404": 1})
        self.assertEqual(
            {item["ip"]: item["count"] for item in result["summary"]["top_source_ips"]},
            {"192.168.1.105": 1, "10.0.0.45": 1},
        )
        sqli = next(
            event
            for event in result["flagged_events"]
            if event["threat"] == "SQL Injection (SQLi)"
        )
        self.assertEqual(sqli["source_ip"], "192.168.1.105")
        self.assertEqual(sqli["asset"], "192.168.1.105")

    def test_utf16_without_bom_is_decoded_before_analysis(self):
        from app.api.log_router import _decode_text_upload

        line = "Failed password for root from 203.0.113.10 port 22 ssh2\n"
        for encoding in ("utf-16-le", "utf-16-be"):
            with self.subTest(encoding=encoding):
                decoded = _decode_text_upload(line.encode(encoding))
                self.assertEqual(decoded.strip(), line.strip())
                result = parse_and_analyze_logs(decoded)
                self.assertEqual(
                    result["summary"]["threat_distribution"]["SSH Failed Login"], 1
                )


class LogRouterUploadTests(unittest.TestCase):
    def setUp(self):
        import base64

        from fastapi.testclient import TestClient

        from app.core.auth import get_current_user
        from app.main import app

        self.base64 = base64
        self.get_current_user = get_current_user
        self.app = app
        self.previous_override = app.dependency_overrides.get(get_current_user)
        app.dependency_overrides[get_current_user] = lambda: {
            "sub": "test-user",
            "email": "test@example.com",
        }
        self.client = TestClient(app)

    def tearDown(self):
        if self.previous_override is None:
            self.app.dependency_overrides.pop(self.get_current_user, None)
        else:
            self.app.dependency_overrides[self.get_current_user] = self.previous_override

    def test_base64_json_upload_analyzes_traversal_payload(self):
        sample = (
            '192.168.1.105 - - [19/Aug/2026:10:14:22 +0000] '
            '"GET /index.php?id=1\' UNION SELECT null, username, password FROM users-- HTTP/1.1" '
            '200 4522 "-" "Mozilla/5.0"\n'
            '10.0.0.45 - - [19/Aug/2026:10:14:25 +0000] '
            '"GET /../../etc/passwd HTTP/1.1" 404 231 "-" "sqlmap/1.6.4"\n'
        )
        response = self.client.post(
            "/api/logs/analyze-base64",
            json={
                "filename": "web-attacks.log",
                "content_base64": self.base64.b64encode(sample.encode("utf-8")).decode("ascii"),
            },
        )
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["summary"]["total_lines"], 2)
        self.assertEqual(body["summary"]["http_status_codes"], {"200": 1, "404": 1})
        self.assertIn("Path Traversal / LFI", body["summary"]["threat_distribution"])

    def test_base64_json_upload_rejects_invalid_encoding(self):
        response = self.client.post(
            "/api/logs/analyze-base64",
            json={"filename": "logs.txt", "content_base64": "!!!not-base64!!!"},
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["detail"], "Invalid base64 log content.")

    def test_multipart_upload_endpoint_still_works(self):
        sample = '192.168.1.10 - - [15/Jan/2025:10:23:45 +0000] "GET /index.html HTTP/1.1" 200 2326 "-" "Mozilla/5.0"\n'
        response = self.client.post(
            "/api/logs/analyze",
            files={"upload": ("access.log", sample.encode("utf-8"))},
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["summary"]["total_lines"], 1)


if __name__ == "__main__":
    unittest.main()
