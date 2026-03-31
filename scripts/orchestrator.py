#!/usr/bin/env python3
"""
IceSpider Orchestrator - AI-Enhanced OSINT Scan Automation

Automates SpiderFoot scans with Ollama AI-powered analysis and reporting.
Can be run inside the Docker container or externally against the SpiderFoot API.

Usage:
    python orchestrator.py --target example.com --name "Full Scan" --ai-report
    python orchestrator.py --target 192.168.1.0/24 --usecase investigate
    python orchestrator.py --scan-id <existing-id> --ai-report
"""

import argparse
import json
import os
import sqlite3
import sys
import time
from datetime import datetime
from pathlib import Path

try:
    import requests
except ImportError:
    print("Error: 'requests' package required. Install with: pip install requests")
    sys.exit(1)


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

SF_URL = os.environ.get("SF_URL", "http://localhost:5001")
OLLAMA_HOST = os.environ.get("OLLAMA_HOST", "http://10.10.0.210:11434")
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "llama3:8b")
DB_PATH = os.environ.get("SPIDERFOOT_DB", "/var/lib/spiderfoot/spiderfoot.db")


# ---------------------------------------------------------------------------
# SpiderFoot API Client
# ---------------------------------------------------------------------------

class SpiderFootClient:
    """Simple client for SpiderFoot REST API."""

    def __init__(self, base_url=SF_URL):
        self.base_url = base_url.rstrip('/')

    def start_scan(self, target, name, usecase="all", modules=None):
        """Start a new scan. Returns scan ID."""
        data = {
            "scanname": name,
            "scantarget": target,
            "usecase": usecase if usecase != "all" else "",
            "modulelist": ",".join(modules) if modules else "",
            "typelist": "",
        }
        resp = requests.post(f"{self.base_url}/startscan", data=data, timeout=30)
        resp.raise_for_status()
        # SpiderFoot returns the scan ID as a JSON array
        result = resp.json()
        if isinstance(result, list) and result:
            return result[0]
        return result

    def get_scan_status(self, scan_id):
        """Get scan status. Returns status string."""
        resp = requests.get(
            f"{self.base_url}/scaninfo",
            params={"id": scan_id},
            timeout=15
        )
        data = resp.json()
        if data and isinstance(data, list) and data[0]:
            return data[0][5]  # Status field
        return "UNKNOWN"

    def wait_for_scan(self, scan_id, poll_interval=30, timeout=7200):
        """Wait for scan to complete. Returns final status."""
        start = time.time()
        while time.time() - start < timeout:
            status = self.get_scan_status(scan_id)
            print(f"  Scan status: {status} ({int(time.time() - start)}s elapsed)")
            if status in ("FINISHED", "ABORTED", "ERROR-FAILED"):
                return status
            time.sleep(poll_interval)
        return "TIMEOUT"

    def get_results_json(self, scan_id):
        """Export scan results as JSON."""
        resp = requests.get(
            f"{self.base_url}/scanexportjsonmulti",
            params={"ids": scan_id},
            timeout=60
        )
        return resp.json()

    def get_correlations(self, scan_id):
        """Get correlation results."""
        resp = requests.get(
            f"{self.base_url}/scancorrelations",
            params={"id": scan_id},
            timeout=30
        )
        return resp.json()


# ---------------------------------------------------------------------------
# Ollama AI Client
# ---------------------------------------------------------------------------

class OllamaClient:
    """Client for Ollama LLM API."""

    def __init__(self, host=OLLAMA_HOST, model=OLLAMA_MODEL):
        self.host = host.rstrip('/')
        self.model = model

    def check_connection(self):
        """Verify Ollama is reachable and model is available."""
        try:
            resp = requests.get(f"{self.host}/api/tags", timeout=10)
            models = [m['name'] for m in resp.json().get('models', [])]
            if self.model in models or any(self.model in m for m in models):
                return True, models
            return False, models
        except Exception as e:
            return False, str(e)

    def generate(self, prompt, temperature=0.3, timeout=180):
        """Generate text from Ollama."""
        resp = requests.post(
            f"{self.host}/api/generate",
            json={
                "model": self.model,
                "prompt": prompt,
                "stream": False,
                "options": {
                    "temperature": temperature,
                    "num_ctx": 8192,
                }
            },
            timeout=timeout
        )
        return resp.json().get('response', '')


# ---------------------------------------------------------------------------
# AI Report Generator
# ---------------------------------------------------------------------------

def generate_ai_report(scan_results, correlations, target, ollama):
    """Generate a comprehensive AI-powered OSINT report."""

    # Categorize findings
    categories = {}
    for result in scan_results:
        event_type = result.get('type', 'UNKNOWN')
        categories.setdefault(event_type, []).append(result.get('data', '')[:300])

    # Build statistics
    stats = {
        'total_findings': len(scan_results),
        'unique_types': len(categories),
        'malicious': sum(1 for r in scan_results if 'MALICIOUS' in r.get('type', '')),
        'vulnerabilities': sum(1 for r in scan_results if 'VULNERABILITY' in r.get('type', '')),
        'breaches': sum(1 for r in scan_results if 'COMPROMISED' in r.get('type', '')),
        'domains': len(categories.get('DOMAIN_NAME', [])),
        'ips': len(categories.get('IP_ADDRESS', [])),
        'emails': len(categories.get('EMAILADDR', [])),
        'open_ports': len(categories.get('TCP_PORT_OPEN', [])),
    }

    # Build correlation summary
    corr_summary = []
    if correlations:
        for c in correlations[:20]:
            if isinstance(c, (list, tuple)) and len(c) >= 4:
                corr_summary.append({
                    'title': c[0] if isinstance(c[0], str) else str(c[0]),
                    'risk': c[1] if len(c) > 1 else 'UNKNOWN',
                })

    # Build the prompt
    prompt = f"""You are a senior cybersecurity analyst. Create a comprehensive OSINT Intelligence Report.

# Target: {target}
# Scan Date: {datetime.now().strftime('%Y-%m-%d %H:%M UTC')}

## Scan Statistics
{json.dumps(stats, indent=2)}

## Correlation Rules Triggered ({len(corr_summary)} rules)
{json.dumps(corr_summary, indent=2) if corr_summary else 'No correlation rules triggered.'}

## Key Findings by Category

"""
    # Add top findings per category (prioritize threats)
    priority_types = [
        'MALICIOUS_IPADDR', 'MALICIOUS_INTERNET_NAME', 'VULNERABILITY_CVE_CRITICAL',
        'VULNERABILITY_CVE_HIGH', 'EMAILADDR_COMPROMISED', 'PASSWORD_COMPROMISED',
        'SSL_CERTIFICATE_EXPIRED', 'DARKNET_MENTION_URL', 'TCP_PORT_OPEN',
        'DOMAIN_NAME', 'IP_ADDRESS', 'EMAILADDR', 'SOFTWARE_USED',
        'SOCIAL_MEDIA', 'WEBSERVER_BANNER',
    ]

    for event_type in priority_types:
        items = categories.get(event_type, [])
        if items:
            prompt += f"\n### {event_type} ({len(items)} found)\n"
            for item in items[:10]:
                prompt += f"- {item}\n"

    prompt += """

## Report Requirements

Generate a professional OSINT Intelligence Report in Markdown with:

1. **Executive Summary** - 3-4 sentences for senior leadership
2. **Risk Assessment** - Overall risk rating (CRITICAL/HIGH/MEDIUM/LOW) with justification
3. **Target Profile** - What we know about the target's infrastructure and digital footprint
4. **Threat Analysis** - Active threats, malicious indicators, and their implications
5. **Vulnerability Assessment** - Identified weaknesses and their exploitability
6. **Data Exposure Analysis** - Breach data, leaked credentials, dark web presence
7. **Attack Surface Map** - Entry points, exposed services, potential attack vectors
8. **Correlation Insights** - Patterns and connections between findings
9. **Recommendations** - Prioritized remediation (Immediate / Short-term / Long-term)
10. **IOC Summary Table** - Key indicators of compromise in table format

Be specific, reference actual findings from the data. Keep language professional."""

    print("\n  Generating AI report (this may take a few minutes)...")
    report = ollama.generate(prompt, temperature=0.3, timeout=300)
    return report


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="IceSpider Orchestrator - AI-Enhanced OSINT Automation"
    )
    parser.add_argument("--target", help="Scan target (domain, IP, email, etc.)")
    parser.add_argument("--name", help="Scan name", default="IceSpider Scan")
    parser.add_argument("--usecase", choices=["all", "passive", "footprint", "investigate"],
                        default="all", help="Scan use case")
    parser.add_argument("--scan-id", help="Use existing scan ID instead of starting new scan")
    parser.add_argument("--ai-report", action="store_true", help="Generate AI-powered report")
    parser.add_argument("--output", help="Output report file path")
    parser.add_argument("--sf-url", default=SF_URL, help="SpiderFoot URL")
    parser.add_argument("--ollama-host", default=OLLAMA_HOST, help="Ollama API host")
    parser.add_argument("--ollama-model", default=OLLAMA_MODEL, help="Ollama model name")
    parser.add_argument("--no-wait", action="store_true", help="Don't wait for scan completion")

    args = parser.parse_args()

    if not args.target and not args.scan_id:
        parser.error("Either --target or --scan-id is required")

    sf = SpiderFootClient(args.sf_url)
    ollama = OllamaClient(args.ollama_host, args.ollama_model)

    # Check Ollama connectivity if AI report requested
    if args.ai_report:
        print(f"Checking Ollama at {args.ollama_host}...")
        ok, info = ollama.check_connection()
        if ok:
            print(f"  Ollama connected. Available models: {info}")
        else:
            print(f"  WARNING: Ollama not available: {info}")
            print("  AI report will be skipped.")
            args.ai_report = False

    scan_id = args.scan_id

    # Start new scan if no existing scan ID
    if not scan_id:
        print(f"\nStarting scan: '{args.name}' -> {args.target}")
        print(f"  Use case: {args.usecase}")
        scan_id = sf.start_scan(args.target, args.name, args.usecase)
        print(f"  Scan ID: {scan_id}")

        if not args.no_wait:
            print("\nWaiting for scan to complete...")
            final_status = sf.wait_for_scan(scan_id)
            print(f"  Final status: {final_status}")
            if final_status != "FINISHED":
                print(f"  WARNING: Scan ended with status: {final_status}")

    # Get results
    print(f"\nFetching results for scan {scan_id}...")
    results = sf.get_results_json(scan_id)
    print(f"  Total findings: {len(results)}")

    correlations = []
    try:
        correlations = sf.get_correlations(scan_id)
        print(f"  Correlations: {len(correlations)}")
    except Exception:
        print("  Could not fetch correlations.")

    # Generate AI report
    if args.ai_report and results:
        target = args.target or "Unknown"
        report = generate_ai_report(results, correlations, target, ollama)

        if report:
            header = "=" * 70
            full_report = (
                f"{header}\n"
                f"ICESPIDER AI INTELLIGENCE REPORT\n"
                f"Target: {target}\n"
                f"Date: {datetime.now().strftime('%Y-%m-%d %H:%M UTC')}\n"
                f"Model: {args.ollama_model}\n"
                f"Findings: {len(results)}\n"
                f"{header}\n\n"
                f"{report}\n\n"
                f"{header}\n"
                f"Generated by IceSpider Orchestrator\n"
                f"{header}\n"
            )

            # Save to file
            output_path = args.output or f"icespider_report_{target.replace('.', '_')}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
            with open(output_path, 'w') as f:
                f.write(full_report)
            print(f"\n  Report saved to: {output_path}")

            # Also print summary
            print(f"\n{'=' * 50}")
            print("REPORT PREVIEW (first 2000 chars):")
            print(f"{'=' * 50}")
            print(full_report[:2000])
            if len(full_report) > 2000:
                print(f"\n... ({len(full_report) - 2000} more characters in full report)")

    print("\nDone.")


if __name__ == "__main__":
    main()
