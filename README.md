# Security Engineering Toolkit

Open-source cybersecurity tools for security analysis,
troubleshooting, and automation.

## Overview

Security Engineering Toolkit is a collection of lightweight
utilities designed to help security engineers investigate
technical issues and improve security operations.

The project focuses on practical security engineering,
reproducible analysis, and reusable automation.

## Available Tools

### Email Security Header Analyzer

A Python utility for offline analysis of email headers.

Features:

- Extract sender, recipient, subject, and Message-ID
- Parse SPF authentication results
- Parse DKIM authentication results
- Parse DMARC authentication results
- Identify authentication failures and errors
- Export structured JSON reports
- Operate without external Python dependencies

### TLS Security Analyzer

A lightweight Python utility for inspecting HTTPS TLS connections.

Features:

- TLS protocol version identification
- Negotiated cipher suite inspection
- Certificate subject and issuer extraction
- Certificate expiration monitoring
- Certificate chain and hostname validation
- Structured JSON reporting

Usage:

    python network-security/tls_analyzer.py example.com

Custom port:

    python network-security/tls_analyzer.py example.com --port 8443

The analyzer uses Python's standard SSL library and requires
no additional dependencies.

It validates the certificate using the system trust store
and hostname verification.

Limitations:

- Only the negotiated TLS configuration is inspected.
- It does not enumerate all supported protocols or cipher suites.
- It is not a vulnerability scanner.
- It does not replace a comprehensive TLS security assessment.

## Requirements

- Python 3.10 or newer
- No external dependencies

## Installation

Clone the repository:

    git clone https://github.com/imGa33o/Security-Engineering-Toolkit.git

Navigate to the project directory:

    cd Security-Engineering-Toolkit

## Usage

Analyze the included synthetic email:

    python email-security/header_analyzer.py examples/sample_email.eml

Generate a JSON report:

    python email-security/header_analyzer.py examples/sample_email.eml --json

## Testing

Run the automated test suite:

    python -m unittest discover -s tests -v

The test suite covers authentication result extraction,
failure detection, missing results, and sample email analysis.

## Security Considerations

The analyzer reads authentication results from email headers.

Important limitations:

- Authentication-Results headers are not independently verified.
- Header values may be forged or inserted by untrusted systems.
- SPF, DKIM, and DMARC results depend on the evaluating server.
- Authentication failures do not automatically indicate phishing.
- Authentication success does not guarantee message safety.

Do not upload confidential production emails or sensitive
infrastructure information to public repositories.

## Roadmap

Planned improvements include:

- Authentication server identification
- SPF and DKIM alignment analysis
- DMARC policy interpretation
- SMTP routing analysis
- TLS configuration inspection
- Reusable Microsoft Defender XDR KQL queries
- Security troubleshooting documentation

## Contributing

Contributions, bug reports, and improvement suggestions
are welcome through GitHub Issues and Pull Requests.

## License

MIT License

## Disclaimer

This project is intended for educational, research,
and defensive security engineering purposes.

It is not a replacement for enterprise email security
gateways or professional security assessments.
