#!/usr/bin/env python3
"""Inspect the negotiated TLS configuration of an HTTPS server."""

import argparse
import json
import socket
import ssl
from datetime import datetime, timezone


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

    except (
        ssl.SSLError,
        socket.error,
        ValueError
    ) as error:

        print(
            json.dumps({
                "hostname": args.hostname,
                "error": str(error),
                "certificate_validation": "failed",
            }, indent=4)
        )

        raise SystemExit(1)


if __name__ == "__main__":
    main()
