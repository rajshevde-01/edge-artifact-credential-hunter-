def generate_markdown_report(findings, output_path):
    with open(output_path, 'w') as f:
        f.write("# EACH Forensic Audit Report\n\n")
        f.write(f"Generated at: {None}\n\n")
        f.write("| Severity | Type | CVE | Detail | Source |\n")
        f.write("|----------|------|-----|--------|--------|\n")
        for item in findings:
            f.write(f"| {item['severity']} | {item['type']} | {item['cve']} | {item['detail']} | {item['source']} |\n")
        
        f.write("\n## Evidence Log\n")
        for item in findings:
            f.write(f"### {item['type']} ({item['cve']})\n")
            f.write(f"- **Evidence:** `{item['evidence']}`\n")