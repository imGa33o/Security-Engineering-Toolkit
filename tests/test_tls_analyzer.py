"""Offline unit tests for TLS Security Analyzer."""

import importlib.util
import socket
import ssl
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch


ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = ROOT / "network-security" / "tls_analyzer.py"

spec = importlib.util.spec_from_file_location(
    "tls_analyzer", MODULE_PATH
)
tls_analyzer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tls_analyzer)


class TestTLSAnalyzer(unittest.TestCase):

    @patch.object(tls_analyzer.ssl, "create_default_context")
    @patch.object(tls_analyzer.socket, "create_connection")
    def test_successful_tls_connection(
        self, mock_connection, mock_context
    ):
        expiry = (
            datetime.now(timezone.utc) + timedelta(days=30)
        ).strftime("%b %d %H:%M:%S %Y GMT")

        certificate = {
            "subject": ((("commonName", "example.com"),),),
            "issuer": ((("commonName", "Test CA"),),),
            "notAfter": expiry,
        }

        tls_socket = MagicMock()
        tls_socket.getpeercert.return_value = certificate
        tls_socket.cipher.return_value = (
            "TLS_AES_256_GCM_SHA384", "TLSv1.3", 256
        )
        tls_socket.version.return_value = "TLSv1.3"

        mock_context.return_value.wrap_socket.return_value.__enter__.return_value = tls_socket

        result = tls_analyzer.analyze_tls("example.com")

        self.assertEqual(result["hostname"], "example.com")
        self.assertEqual(result["tls_version"], "TLSv1.3")
        self.assertEqual(
            result["cipher_suite"], "TLS_AES_256_GCM_SHA384"
        )
        self.assertEqual(
            result["certificate_validation"], "passed"
        )
        self.assertIsInstance(result["days_until_expiry"], int)

        mock_connection.assert_called_once_with(
            ("example.com", 443), timeout=5
        )

    @patch.object(tls_analyzer.socket, "create_connection")
    def test_connection_timeout(self, mock_connection):
        mock_connection.side_effect = socket.timeout(
            "Connection timed out"
        )

        with self.assertRaises(socket.timeout):
            tls_analyzer.analyze_tls("example.com")

    @patch.object(tls_analyzer.ssl, "create_default_context")
    @patch.object(tls_analyzer.socket, "create_connection")
    def test_certificate_without_expiry(
        self, mock_connection, mock_context
    ):
        tls_socket = MagicMock()
        tls_socket.getpeercert.return_value = {
            "subject": (),
            "issuer": (),
        }
        tls_socket.cipher.return_value = (
            "TLS_AES_128_GCM_SHA256", "TLSv1.3", 128
        )
        tls_socket.version.return_value = "TLSv1.3"

        mock_context.return_value.wrap_socket.return_value.__enter__.return_value = tls_socket

        result = tls_analyzer.analyze_tls("example.com")

        self.assertIsNone(result["certificate_expiry"])
        self.assertIsNone(result["days_until_expiry"])

    def test_default_arguments(self):
        self.assertTrue(callable(tls_analyzer.analyze_tls))

    @patch.object(tls_analyzer.socket, "create_connection")
    def test_dns_resolution_failure(self, mock_connection):
        mock_connection.side_effect = socket.gaierror(
            "Name or service not known"
        )

        with self.assertRaises(socket.gaierror):
            tls_analyzer.analyze_tls("invalid.example")


if __name__ == "__main__":
    unittest.main()
