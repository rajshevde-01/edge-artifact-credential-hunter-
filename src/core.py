import os
import re
from datetime import datetime

class ForensicEngine:
    def __init__(self, config):
        self.config = config
        self.suspicious_ext = config.get('thresholds', {}).get('suspicious_extensions', ['.jsp', '.war'])
        self.malicious_users = config.get('thresholds', {}).get('known_malicious_users', ['zyfuser'])

    def scan_logs(self, log_path):
        findings = []
        if not os.path.exists(log_path):
            return findings

        with open(log_path, 'r') as f:
            for line in f:
                # Detect Zyxel Hardcoded Credential usage (CVE-2020-29583)
                for user in self.malicious_users:
                    if user in line.lower():
                        findings.append({
                            "type": "Credential Abuse",
                            "severity": "CRITICAL",
                            "cve": "CVE-2020-29583",
                            "detail": f"Detected login attempt with restricted account: {user}",
                            "evidence": line.strip(),
                            "source": log_path
                        })
        return findings

    def scan_webroot(self, webroot_path):
        findings = []
        if not os.path.exists(webroot_path):
            return findings

        for root, dirs, files in os.walk(webroot_path):
            for file in files:
                if any(file.endswith(ext) for ext in self.suspicious_ext):
                    full_path = os.path.join(root, file)
                    stat = os.stat(full_path)
                    findings.append({
                        "type": "Unauthorized File Upload",
                        "severity": "HIGH",
                        "cve": "CVE-2019-8394 / CVE-2020-10189",
                        "detail": f"Suspicious file found in webroot: {file}",
                        "evidence": f"Path: {full_path} | Size: {stat.st_size} bytes",
                        "source": webroot_path
                    })
        return findings