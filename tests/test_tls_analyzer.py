"""Offline unit tests for TLS Security Analyzer."""

import contextlib
import importlib.util
import io
import json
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

def verification_error(code, message):
    error = ssl.SSLCertVerificationError(1, message)
    error.verify_code = code
    error.verify_message = message
    return error


class TestTLSErrorClassification(unittest.TestCase):

    def test_expired_certificate(self):
        error = verification_error(10, "certificate has expired")

        self.assertEqual(
            tls_analyzer.classify_tls_error(error),
            ("certificate_expired", 2),
        )

    def test_hostname_mismatch(self):
        error = verification_error(62, "Hostname mismatch")

        self.assertEqual(
            tls_analyzer.classify_tls_error(error),
            ("hostname_mismatch", 3),
        )

    def test_untrusted_certificate(self):
        for code in (18, 19, 20, 21):
            with self.subTest(verify_code=code):
                error = verification_error(code, "untrusted")

                self.assertEqual(
                    tls_analyzer.classify_tls_error(error),
                    ("untrusted_certificate", 4),
                )

    def test_unknown_verification_code(self):
        error = verification_error(999, "unknown")

        self.assertEqual(
            tls_analyzer.classify_tls_error(error),
            ("certificate_validation_failed", 1),
        )

    def test_generic_tls_error(self):
        self.assertEqual(
            tls_analyzer.classify_tls_error(ssl.SSLError("handshake")),
            ("tls_error", 1),
        )

    def test_network_errors(self):
        for error in (
            socket.timeout("timed out"),
            socket.gaierror("dns"),
            ConnectionRefusedError("refused"),
        ):
            with self.subTest(error=type(error).__name__):
                self.assertEqual(
                    tls_analyzer.classify_tls_error(error),
                    ("network_error", 5),
                )


class TestTLSCommandLine(unittest.TestCase):

    def run_main(self, side_effect):
        output = io.StringIO()

        with patch.object(
            tls_analyzer, "analyze_tls", side_effect=side_effect
        ), patch(
            "sys.argv", ["tls_analyzer.py", "example.com"]
        ), contextlib.redirect_stdout(output):
            with self.assertRaises(SystemExit) as raised:
                tls_analyzer.main()

        return raised.exception.code, json.loads(output.getvalue())

    def test_expired_certificate_report(self):
        code, report = self.run_main(
            verification_error(10, "certificate has expired")
        )

        self.assertEqual(code, 2)
        self.assertEqual(report["error_type"], "certificate_expired")
        self.assertEqual(report["certificate_validation"], "failed")

    def test_network_error_does_not_claim_validation_failure(self):
        code, report = self.run_main(socket.timeout("timed out"))

        self.assertEqual(code, 5)
        self.assertEqual(report["error_type"], "network_error")
        self.assertEqual(
            report["certificate_validation"], "not_performed"
        )




if __name__ == "__main__":
    unittest.main()
