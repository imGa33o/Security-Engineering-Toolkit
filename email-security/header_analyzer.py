#!/usr/bin/env python3
"""
Email Security Header Analyzer

Offline analysis of email headers and authentication results.

Features:
- Sender and recipient extraction
- Message-ID extraction
- SPF, DKIM and DMARC result extraction
- Authentication anomaly detection
- JSON output

No external dependencies.
"""

import argparse
import json
import re
from email import policy
from email.parser import BytesParser
from pathlib import Path


AUTH_PATTERN = re.compile(
    r"\b(spf|dkim|dmarc)\s*=\s*"
    r"(pass|fail|softfail|neutral|none|temperror|permerror|"
    r"policy|bestguesspass)\b",
    re.IGNORECASE,
)


def extract_authentication_results(message):
    """Extract authentication results from email headers."""

    results = {
        "spf": [],
        "dkim": [],
        "dmarc": [],
    }

    headers = message.get_all("Authentication-Results", [])

    for header in headers:
        header_value = str(header)

        for mechanism, result in AUTH_PATTERN.findall(header_value):
            mechanism = mechanism.lower()
            result = result.lower()

            results[mechanism].append(result)

    return results


def detect_anomalies(authentication):
    """Identify potentially suspicious authentication results."""

    anomalies = []

    for mechanism, results in authentication.items():

        if not results:
            anomalies.append(
                f"No {mechanism.upper()} authentication result found"
            )
            continue

        if "fail" in results:
            anomalies.append(
                f"{mechanism.upper()} authentication failure detected"
            )

        if "temperror" in results:
            anomalies.append(
                f"{mechanism.upper()} temporary authentication error"
            )

        if "permerror" in results:
            anomalies.append(
                f"{mechanism.upper()} permanent authentication error"
            )

    return anomalies


def analyze_email(file_path):
    """Parse an EML file and produce a structured report."""

    with open(file_path, "rb") as email_file:
        message = BytesParser(
            policy=policy.default
        ).parse(email_file, headersonly=True)

    authentication = extract_authentication_results(message)

    report = {
        "from": str(message.get("From", "")),
        "to": str(message.get("To", "")),
        "subject": str(message.get("Subject", "")),
        "message_id": str(message.get("Message-ID", "")),
        "authentication": authentication,
        "anomalies": detect_anomalies(authentication),
    }

    return report


def main():

    parser = argparse.ArgumentParser(
        description="Analyze email security headers"
    )

    parser.add_argument(
        "email_file",
        help="Path to the EML file"
    )

    parser.add_argument(
        "--json",
        action="store_true",
        help="Output results in JSON format"
    )

    args = parser.parse_args()

    file_path = Path(args.email_file)

    if not file_path.is_file():
        parser.error("Email file does not exist")

    report = analyze_email(file_path)

    if args.json:
        print(json.dumps(report, indent=4))
        return

    print("\nEmail Security Header Analyzer")
    print("=" * 40)

    print(f"From: {report['from']}")
    print(f"To: {report['to']}")
    print(f"Subject: {report['subject']}")
    print(f"Message-ID: {report['message_id']}")

    print("\nAuthentication Results")

    for mechanism, results in report["authentication"].items():
        print(
            f"{mechanism.upper()}: "
            f"{', '.join(results) if results else 'Not found'}"
        )

    print("\nPotential Anomalies")

    if report["anomalies"]:
        for anomaly in report["anomalies"]:
            print(f"- {anomaly}")
    else:
        print("No authentication anomalies identified")

    print("\nNote: Results are extracted from email headers.")
    print("They are not independently verified.\n")


if __name__ == "__main__":
    main()
