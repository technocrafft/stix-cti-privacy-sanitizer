# Privacy-Preserving STIX 2.1 Cyber Threat Intelligence (CTI) Sanitizer

A lightweight Python prototype demonstrating automated redaction, pseudonymization, and STIX 2.1 standardization for multi-agency law enforcement and national security Cyber Threat Intelligence (CTI) sharing.

## Overview & Motivation

Law enforcement, border security, and counter-narcotics units frequently encounter cyber-enabled threats such as darknet trafficking infrastructure, command-and-control (C2) servers, and encrypted communication networks. While rapid cross-agency threat sharing is essential for proactive defense, intelligence exchange often stalls due to the risk of leaking sensitive operational sources, internal network topologies, or personally identifiable information (PII).
This prototype addresses the trade-off between intelligence utility and operational confidentiality by:

1. Ingesting raw internal threat alerts containing confidential operational notes.
2. Pseudonymizing internal case identifiers using salted SHA-256 hashing (CASE-ANON-*) to preserve cross-case correlation without exposing raw tracking numbers.
3. Redacting officer email addresses, internal sensor IP subnets (10.x.x.x / 192.168.x.x), and operational source tags.
4. Packaging actionable Indicators of Compromise (IoCs) into standardized OASIS STIX 2.1 JSON bundles with downgraded Traffic Light Protocol markings (TLP:GREEN) for safe external sharing.

System Pipeline

Show Code
Download diagram SVG

Project Structure

• sanitizer.py – Core CTISanitizer class handling PII redaction, cryptographic case pseudonymization, and STIX 2.1 object serialization.
• benchmark.py – Evaluation script that ingests live malicious C2 indicators (via Abuse.ch Feodo Tracker), injects simulated confidential law enforcement metadata, and benchmarks latency, throughput, and redaction accuracy.
• sanitized_bundle.json – Sample output demonstrating a valid STIX 2.1 JSON bundle ready for automated exchange.

Quickstart & Usage

Prerequisites

• Python 3.9+
• stix2 and requests libraries

Installation & Execution

```bash
git clone https://github.com/technocrafft/stix-cti-privacy-sanitizer.git
cd stix-cti-privacy-sanitizer
python3 -m venv .venv
source .venv/bin/activate
pip install stix2 requests
```

Run the core sanitizer:

```bash
python sanitizer.py
```

Run the live feed benchmark:

```bash
python benchmark.py
```

Empirical Benchmark Results

Evaluated on 100 live botnet C2 indicators injected with simulated confidential taskforce metadata:

Metric Result
Indicators Processed   : 100 live IoCs
Total Execution Time   : 127.57 ms
Avg Latency / Indicator: 1.2757 ms
Throughput             : 784 indicators/sec
PII Redaction Accuracy : 100.00% (0 leaks detected)

Future Research Directions

This prototype serves as an initial proof-of-concept for postgraduate research into Privacy-Preserving CTI Sharing Architectures, with planned extensions including:
• Named Entity Recognition (NER) using lightweight NLP models to detect unstructured operational identifiers beyond regex patterns.
• Direct integration with MISP (Malware Information Sharing Platform) and TAXII 2.1 servers.
• Differential privacy mechanisms to prevent metadata inference across repeated threat feed queries.
