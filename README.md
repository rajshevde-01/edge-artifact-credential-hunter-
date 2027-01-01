# EACH: Edge Artifact & Credential Hunter

## Overview
EACH is a production-grade forensic triage tool designed to identify indicators of compromise (IoCs) associated with high-impact edge appliance vulnerabilities. It specifically targets post-exploitation artifacts from Zyxel and ManageEngine products.

## Features
- **Credential Audit**: Scans syslog and authentication logs for the 'zyfuser' account or unauthorized 'debug' access (CVE-2020-29583).
- **Webroot Integrity**: Monitors ManageEngine webapps directories for suspicious `.jsp`, `.war`, or `.sh` uploads (CVE-2019-8394, CVE-2020-10189).
- **KEV Correlation**: Maps findings directly to CISA Known Exploited Vulnerabilities catalog.
- **Flexible Reporting**: Generates structured JSON reports for SIEM ingestion or human-readable Markdown summaries.

## Setup
1. Clone the repository.
2. Install dependencies: `pip install -r requirements.txt`.
3. Configure `config.yaml` with your log paths and webroot locations.
4. Run the scanner: `python src/cli.py audit --config config.yaml`.

## CLI Usage
```bash
# Perform a full audit
python src/cli.py audit --path /var/log/syslog --webroot /opt/ManageEngine/ServiceDesk/webapps

# Run using a config file
python src/cli.py audit --config config.example.yaml
```