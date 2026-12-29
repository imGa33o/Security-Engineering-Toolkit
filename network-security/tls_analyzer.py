#!/usr/bin/env python3
"""Inspect the negotiated TLS configuration of an HTTPS server."""

import argparse
import json
import socket
import ssl
from datetime import datetime, timezone


# Exit codes
EXIT_OK = 0
EXIT_GENERIC_ERROR = 1
EXIT_CERTIFICATE_EXPIRED = 2
EXIT_HOSTNAME_MISMATCH = 3
EXIT_UNTRUSTED_CERTIFICATE = 4
EXIT_NETWORK_ERROR = 5

# OpenSSL X509_V_ERR_* verification codes
VERIFY_CERT_HAS_EXPIRED = 10
VERIFY_HOSTNAME_MISMATCH = 62
VERIFY_UNTRUSTED_CODES = {
    18,  # DEPTH_ZERO_SELF_SIGNED_CERT
    19,  # SELF_SIGNED_CERT_IN_CHAIN
    20,  # UNABLE_TO_GET_ISSUER_CERT_LOCALLY
    21,  # UNABLE_TO_VERIFY_LEAF_SIGNATURE
}


def classify_tls_error(error):
    """Map an exception to an (error_type, exit_code) pair."""

    if isinstance(error, ssl.SSLCertVerificationError):
        code = getattr(error, "verify_code", None)

        if code == VERIFY_CERT_HAS_EXPIRED:
            return "certificate_expired", EXIT_CERTIFICATE_EXPIRED

        if code == VERIFY_HOSTNAME_MISMATCH:
            return "hostname_mismatch", EXIT_HOSTNAME_MISMATCH

        if code in VERIFY_UNTRUSTED_CODES:
            return "untrusted_certificate", EXIT_UNTRUSTED_CERTIFICATE

        return "certificate_validation_failed", EXIT_GENERIC_ERROR

    if isinstance(error, ssl.SSLError):
        return "tls_error", EXIT_GENERIC_ERROR

    if isinstance(error, (socket.timeout, socket.gaierror,
                          ConnectionError)):
        return "network_error", EXIT_NETWORK_ERROR

    return "error", EXIT_GENERIC_ERROR


def analyze_tls(hostname, port=443, timeout=5):
    """Connect to a server and inspect its TLS configuration."""

    context = ssl.create_default_context()

    with socket.create_connection(
        (hostname, port),
        timeout=timeout
    ) as connection:

        with context.wrap_socket(
            connection,
            server_hostname=hostname
        ) as secure_connection:

            certificate = secure_connection.getpeercert()

            cipher = secure_connection.cipher()

            expiry = certificate.get("notAfter")

            expiry_date = (
                datetime.fromtimestamp(
                    ssl.cert_time_to_seconds(expiry),
                    tz=timezone.utc
                )
                if expiry else None
            )

            days_remaining = (
                (expiry_date - datetime.now(timezone.utc)).days
                if expiry_date else None
            )

            return {
                "hostname": hostname,
                "port": port,
                "tls_version": secure_connection.version(),
                "cipher_suite": cipher[0] if cipher else None,
                "certificate_subject": certificate.get("subject"),
                "certificate_issuer": certificate.get("issuer"),
                "certificate_expiry": (
                    expiry_date.isoformat()
                    if expiry_date else None
                ),
                "days_until_expiry": days_remaining,
                "certificate_validation": "passed",
            }


def main():
    parser = argparse.ArgumentParser(
        description="Analyze HTTPS TLS security configuration"
    )

    parser.add_argument(
        "hostname",
        help="Target hostname"
    )

    parser.add_argument(
        "--port",
        type=int,
        default=443,
        help="TLS port (default: 443)"
    )

    parser.add_argument(
        "--timeout",
        type=float,
        default=5,
        help="Connection timeout in seconds"
    )

    args = parser.parse_args()

    try:
        report = analyze_tls(
            args.hostname,
            args.port,
            args.timeout
        )

        print(json.dumps(report, indent=4))

    except (OSError, ValueError) as error:

        error_type, exit_code = classify_tls_error(error)

        print(
            json.dumps({
                "hostname": args.hostname,
                "port": args.port,
                "error_type": error_type,
                "error": str(error),
                "certificate_validation": (
                    "failed"
                    if isinstance(error, ssl.SSLError)
                    else "not_performed"
                ),
            }, indent=4)
        )

        raise SystemExit(exit_code)


if __name__ == "__main__":
    main()
