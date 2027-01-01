#!/usr/bin/env python3
import click
import yaml
import json
from rich.console import Console
from src.core import ForensicEngine
from src.reporter import generate_markdown_report

console = Console()

@click.group()
def main():
    """EACH: Edge Artifact & Credential Hunter CLI"""
    pass

@main.command()
@click.option('--config', type=click.Path(exists=True), help='Path to config.yaml')
@click.option('--path', type=click.Path(exists=True), help='Direct path to log file')
@click.option('--webroot', type=click.Path(exists=True), help='Direct path to webroot')
def audit(config, path, webroot):
    """Run forensic audit on logs and webroots"""
    settings = {}
    if config:
        with open(config, 'r') as f:
            settings = yaml.safe_load(f)
    
    engine = ForensicEngine(settings)
    
    console.print("[bold blue]Starting Forensic Audit...[/bold blue]")
    
    findings = []
    if path:
        findings.extend(engine.scan_logs(path))
    if webroot:
        findings.extend(engine.scan_webroot(webroot))
    
    if not path and not webroot and settings:
        for source in settings.get('log_sources', []):
            findings.extend(engine.scan_logs(source['path']))
        for root in settings.get('webroots', []):
            findings.extend(engine.scan_webroot(root['path']))

    if findings:
        console.print(f"[bold red]Found {len(findings)} suspicious artifacts![/bold red]")
        report_file = "audit_report.md"
        generate_markdown_report(findings, report_file)
        console.print(f"Report saved to {report_file}")
    else:
        console.print("[bold green]No immediate indicators found.[/bold green]")

if __name__ == '__main__':
    main()