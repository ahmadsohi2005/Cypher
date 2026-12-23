import io
import socket
import ssl
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import AsyncMock, patch

from PIL import Image
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from fastapi import HTTPException

from app.api.scanner_router import run_advanced_url_scan, scan_url, URLScanRequest
from app.services import scanner_utils, url_analyzer


class _FakeResponse:
    def __init__(self, status_code, content_type, content):
        self.status_code = status_code
        self.headers = {"content-type": content_type}
        self.content = content


class _FakeAsyncClient:
    def __init__(self, responses):
        self.responses = iter(responses)
        self.request_count = 0

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        return None

    async def get(self, _url):
        self.request_count += 1
        return next(self.responses)


class ScannerServiceTests(unittest.IsolatedAsyncioTestCase):
    async def test_missing_api_keys_return_actionable_status_without_requests(self):
        client = AsyncMock()
        with (
            patch.object(scanner_utils, "VT_API_KEY", "put_your_virustotal_key_here"),
            patch.object(scanner_utils, "OTX_API_KEY", "put_your_alienvault_key_here"),
        ):
            virustotal = await scanner_utils.fetch_virustotal(client, "https://example.test")
            alienvault = await scanner_utils.fetch_alienvault(client, "https://example.test")

        self.assertEqual(virustotal["status"], "not_configured")
        self.assertEqual(alienvault["status"], "not_configured")
        client.get.assert_not_awaited()

    async def test_cloud_screenshot_retries_placeholder_until_valid_image(self):
        image_buffer = io.BytesIO()
        Image.effect_noise((128, 72), 100).convert("RGB").save(image_buffer, format="PNG")
        client = _FakeAsyncClient(
            [
                _FakeResponse(200, "text/html", b"<html>Screenshot is processing</html>"),
                _FakeResponse(200, "image/png", image_buffer.getvalue()),
            ]
        )

        with (
            patch.object(
                url_analyzer,
                "validate_public_target",
                return_value=("https://example.test", ["93.184.216.34"]),
            ),
            patch.object(url_analyzer.httpx, "AsyncClient", return_value=client),
            patch.object(url_analyzer.asyncio, "sleep", new_callable=AsyncMock),
        ):
            result = await url_analyzer.fetch_cloud_screenshot("https://example.test")

        self.assertEqual(result["status"], "success")
        self.assertTrue(result["image_data"].startswith("data:image/png;base64,"))
        self.assertEqual(client.request_count, 2)

    async def test_advanced_scan_keeps_ssl_result_when_screenshot_raises(self):
        ssl_result = {"status": "success", "issuer": "Test CA"}
        with (
            patch.object(
                url_analyzer,
                "validate_public_target",
                return_value=("https://example.test", ["93.184.216.34"]),
            ),
            patch.object(
                url_analyzer,
                "async_ssl_inspect",
                new=AsyncMock(return_value=ssl_result),
            ),
            patch.object(
                url_analyzer,
                "async_capture_screenshot",
                new=AsyncMock(side_effect=RuntimeError("capture failed")),
            ),
        ):
            result = await run_advanced_url_scan(URLScanRequest(url="https://example.test"))

        self.assertEqual(result["ssl"], ssl_result)
        self.assertEqual(result["visual_capture"]["status"], "failed")

    def test_normalize_http_url_accepts_case_insensitive_scheme_and_rejects_credentials(self):
        self.assertEqual(
            url_analyzer.normalize_http_url("HTTPS://Example.test/path#section"),
            "https://Example.test/path",
        )
        with self.assertRaisesRegex(ValueError, "embedded credentials"):
            url_analyzer.normalize_http_url("https://user:password@example.test")

    def test_validate_public_target_rejects_private_dns_answers(self):
        private_answer = [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("127.0.0.1", 80),
            )
        ]
        with patch.object(url_analyzer.socket, "getaddrinfo", return_value=private_answer):
            with self.assertRaisesRegex(ValueError, "Only public internet targets"):
                url_analyzer.validate_public_target("http://example.test")

    def test_ssl_inspection_rejects_private_targets_before_connecting(self):
        result = url_analyzer.sync_ssl_inspect("https://127.0.0.1")
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["error"], "Only public internet targets can be scanned.")

    def test_validate_public_target_rejects_mixed_public_and_private_dns_answers(self):
        mixed_answers = [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("93.184.216.34", 80),
            ),
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("10.0.0.5", 80),
            ),
        ]
        with patch.object(url_analyzer.socket, "getaddrinfo", return_value=mixed_answers):
            with self.assertRaisesRegex(ValueError, "Only public internet targets"):
                url_analyzer.validate_public_target("http://example.test")

    def test_validate_public_target_accepts_public_dns_answers(self):
        public_answer = [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("93.184.216.34", 80),
            )
        ]
        with patch.object(url_analyzer.socket, "getaddrinfo", return_value=public_answer):
            normalized_url, addresses = url_analyzer.validate_public_target(
                "HTTP://Example.test/path"
            )

        self.assertEqual(normalized_url, "http://Example.test/path")
        self.assertEqual(addresses, ["93.184.216.34"])

    def test_typosquatting_uses_domain_tokens_and_subdomains(self):
        self.assertEqual(
            url_analyzer.check_typosquatting("https://notgoogle.com")["status"],
            "safe",
        )
        result = url_analyzer.check_typosquatting("https://google.evil.com")
        self.assertEqual(result["status"], "malicious")
        self.assertEqual(result["flagged_brand"], "google")

    async def test_url_scan_rejects_private_target_before_external_services(self):
        with (
            patch.object(
                url_analyzer,
                "validate_public_target",
                side_effect=ValueError("Only public internet targets can be scanned."),
            ),
            patch.object(scanner_utils, "async_scan_url_combined", new_callable=AsyncMock) as scan,
        ):
            with self.assertRaises(HTTPException) as raised:
                await scan_url(URLScanRequest(url="http://127.0.0.1"))

        self.assertEqual(raised.exception.status_code, 422)
        scan.assert_not_awaited()

    async def test_advanced_scan_rejects_private_target_before_scan_tasks(self):
        with (
            patch.object(
                url_analyzer,
                "validate_public_target",
                side_effect=ValueError("Only public internet targets can be scanned."),
            ),
            patch.object(
                url_analyzer,
                "async_ssl_inspect",
                new_callable=AsyncMock,
            ) as ssl_inspect,
            patch.object(
                url_analyzer,
                "async_capture_screenshot",
                new_callable=AsyncMock,
            ) as screenshot,
        ):
            with self.assertRaises(HTTPException) as raised:
                await run_advanced_url_scan(URLScanRequest(url="http://127.0.0.1"))

        self.assertEqual(raised.exception.status_code, 422)
        ssl_inspect.assert_not_awaited()
        screenshot.assert_not_awaited()

    async def test_screenshot_fallback_rejects_private_target(self):
        with patch.object(
            url_analyzer,
            "fetch_cloud_screenshot",
            new_callable=AsyncMock,
        ) as screenshot:
            result = await url_analyzer.async_capture_screenshot("http://127.0.0.1")

        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["error"], "Only public internet targets can be scanned.")
        screenshot.assert_not_awaited()

    def test_invalid_ssl_port_returns_validation_error_without_network_access(self):
        result = url_analyzer.sync_ssl_inspect("https://example.test:not-a-port")
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["error"], "Invalid target hostname or port.")

    def test_self_signed_certificate_still_returns_inspection_details(self):
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name(
            [
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Cypher QA"),
                x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1"),
            ]
        )
        certificate = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(private_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=1))
            .not_valid_after(datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(days=30))
            .sign(private_key, hashes.SHA256())
        )
        private_key_pem = private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            certificate_path = Path(temp_dir) / "certificate.pem"
            private_key_path = Path(temp_dir) / "private-key.pem"
            certificate_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
            private_key_path.write_bytes(private_key_pem)

            server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_context.load_cert_chain(certificate_path, private_key_path)
            listener = socket.socket()
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(0.5)
            port = listener.getsockname()[1]
            stop_server = threading.Event()

            def serve_tls():
                while not stop_server.is_set():
                    try:
                        connection, _ = listener.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    try:
                        with server_context.wrap_socket(connection, server_side=True):
                            pass
                    except (OSError, ssl.SSLError):
                        pass

            server_thread = threading.Thread(target=serve_tls, daemon=True)
            server_thread.start()
            try:
                result = url_analyzer.sync_ssl_inspect(
                    f"https://127.0.0.1:{port}",
                    ["127.0.0.1"],
                )
            finally:
                stop_server.set()
                listener.close()
                server_thread.join(timeout=2)

        self.assertEqual(result["status"], "success")
        self.assertFalse(result["trusted"])
        self.assertTrue(result["certificate_valid"])
        self.assertEqual(result["issuer"], "Cypher QA")
        self.assertEqual(result["port"], port)


if __name__ == "__main__":
    unittest.main()
