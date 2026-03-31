# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_ollama_summarizer
# Purpose:      Generate AI-powered executive summaries of OSINT scan results
#               using Ollama LLM for comprehensive threat reporting.
#
# Author:       IceSpider Project
#
# Created:      2024-01-01
# Licence:      MIT
# -------------------------------------------------------------------------------

import json
import os

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_ollama_summarizer(SpiderFootPlugin):

    meta = {
        'name': "Ollama AI Scan Summarizer",
        'summary': "Collect scan findings and generate AI-powered executive summaries "
                   "with risk assessment, attack surface analysis, and recommendations.",
        'flags': ["slow"],
        'useCases': ["Investigate", "Passive", "Footprint"],
        'categories': ["Content Analysis"],
        'dataSource': {
            'website': "https://ollama.ai/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'description': "Aggregates all OSINT findings from a scan and uses a local "
                           "Ollama LLM to generate comprehensive executive summaries, "
                           "risk scores, attack surface maps, and prioritized "
                           "remediation recommendations.",
        }
    }

    opts = {
        'ollama_host': '',
        'ollama_model': '',
        'max_findings_per_category': 30,
        'request_timeout': 180,
    }

    optdescs = {
        'ollama_host': 'Ollama API endpoint. Leave empty to use OLLAMA_HOST env var.',
        'ollama_model': 'Ollama model name. Leave empty to use OLLAMA_MODEL env var.',
        'max_findings_per_category': 'Max findings per category to include in summary.',
        'request_timeout': 'Timeout in seconds for Ollama API requests.',
    }

    results = None
    errorState = False
    collected = None

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False
        self.collected = {
            'domains': [],
            'ips': [],
            'emails': [],
            'malicious': [],
            'vulns': [],
            'breaches': [],
            'ports': [],
            'software': [],
            'social': [],
            'ssl_issues': [],
            'dns': [],
            'geo': [],
            'darknet': [],
        }

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

        if not self.opts.get('ollama_host'):
            self.opts['ollama_host'] = os.environ.get('OLLAMA_HOST', 'http://10.10.0.210:11434')
        if not self.opts.get('ollama_model'):
            self.opts['ollama_model'] = os.environ.get('OLLAMA_MODEL', 'llama3:8b')

    def watchedEvents(self):
        return [
            # Infrastructure
            "DOMAIN_NAME", "INTERNET_NAME", "IP_ADDRESS", "IPV6_ADDRESS",
            "TCP_PORT_OPEN", "UDP_PORT_OPEN", "NETBLOCK_OWNER",
            # People & Identity
            "EMAILADDR", "EMAILADDR_GENERIC", "HUMAN_NAME", "PHONE_NUMBER", "USERNAME",
            # Threats
            "MALICIOUS_IPADDR", "MALICIOUS_INTERNET_NAME", "MALICIOUS_EMAILADDR",
            "MALICIOUS_COHOST", "MALICIOUS_AFFILIATE_INTERNET_NAME",
            "BLACKLISTED_IPADDR", "BLACKLISTED_INTERNET_NAME",
            # Vulnerabilities
            "VULNERABILITY_CVE_CRITICAL", "VULNERABILITY_CVE_HIGH",
            "VULNERABILITY_CVE_MEDIUM", "VULNERABILITY_CVE_LOW",
            "VULNERABILITY_GENERAL", "VULNERABILITY_DISCLOSURE",
            # Breaches
            "EMAILADDR_COMPROMISED", "PASSWORD_COMPROMISED",
            "ACCOUNT_EXTERNAL_OWNED_COMPROMISED",
            # SSL/TLS
            "SSL_CERTIFICATE_EXPIRED", "SSL_CERTIFICATE_EXPIRING",
            "SSL_CERTIFICATE_MISMATCH", "SSL_CERTIFICATE_ISSUED",
            # Software & Tech
            "SOFTWARE_USED", "WEBSERVER_BANNER", "OPERATING_SYSTEM",
            # Social & Web
            "SOCIAL_MEDIA", "ACCOUNT_EXTERNAL_OWNED",
            # Geo
            "GEOINFO", "COUNTRY_NAME", "PHYSICAL_ADDRESS",
            # DNS
            "DNS_TEXT", "DNS_SPF", "PROVIDER_DNS", "PROVIDER_MAIL",
            # Dark web
            "DARKNET_MENTION_URL",
        ]

    def producedEvents(self):
        return ["RAW_RIR_DATA"]

    def _add_to_category(self, category, data):
        """Add data to a category, respecting the max limit."""
        max_items = self.opts['max_findings_per_category']
        if len(self.collected[category]) < max_items:
            self.collected[category].append(data[:500])

    def handleEvent(self, event):
        eventName = event.eventType
        eventData = event.data

        if self.errorState:
            return

        dataHash = self.sf.hashstring(eventData)
        if dataHash in self.results:
            return
        self.results[dataHash] = True

        # Categorize findings
        if eventName in ("DOMAIN_NAME", "INTERNET_NAME"):
            self._add_to_category('domains', eventData)
        elif eventName in ("IP_ADDRESS", "IPV6_ADDRESS"):
            self._add_to_category('ips', eventData)
        elif eventName.startswith("EMAILADDR"):
            if "COMPROMISED" in eventName:
                self._add_to_category('breaches', f"Email breach: {eventData}")
            else:
                self._add_to_category('emails', eventData)
        elif "MALICIOUS" in eventName or "BLACKLISTED" in eventName:
            self._add_to_category('malicious', f"{eventName}: {eventData}")
        elif "VULNERABILITY" in eventName:
            self._add_to_category('vulns', f"{eventName}: {eventData}")
        elif "COMPROMISED" in eventName:
            self._add_to_category('breaches', f"{eventName}: {eventData}")
        elif eventName in ("TCP_PORT_OPEN", "UDP_PORT_OPEN"):
            self._add_to_category('ports', eventData)
        elif eventName in ("SOFTWARE_USED", "WEBSERVER_BANNER", "OPERATING_SYSTEM"):
            self._add_to_category('software', f"{eventName}: {eventData}")
        elif eventName in ("SOCIAL_MEDIA", "ACCOUNT_EXTERNAL_OWNED"):
            self._add_to_category('social', eventData)
        elif "SSL_CERTIFICATE" in eventName and eventName != "SSL_CERTIFICATE_ISSUED":
            self._add_to_category('ssl_issues', f"{eventName}: {eventData}")
        elif eventName in ("DNS_TEXT", "DNS_SPF", "PROVIDER_DNS", "PROVIDER_MAIL"):
            self._add_to_category('dns', f"{eventName}: {eventData}")
        elif eventName in ("GEOINFO", "COUNTRY_NAME", "PHYSICAL_ADDRESS"):
            self._add_to_category('geo', eventData)
        elif "DARKNET" in eventName:
            self._add_to_category('darknet', eventData)

    def finished(self):
        """Generate the AI summary when the scan completes."""
        # Count total findings
        total = sum(len(v) for v in self.collected.values())
        if total == 0:
            self.info("No findings to summarize.")
            return

        self.info(f"Generating AI summary for {total} findings...")

        # Build summary data
        summary_data = {}
        for category, items in self.collected.items():
            if items:
                summary_data[category] = {
                    'count': len(items),
                    'samples': items[:15],
                }

        prompt = f"""You are a senior cybersecurity analyst creating an executive OSINT assessment report.

## Scan Findings Summary

Total findings collected: {total}

### Categories:
"""
        for cat, data in summary_data.items():
            prompt += f"\n**{cat.replace('_', ' ').title()}** ({data['count']} found):\n"
            for item in data['samples']:
                prompt += f"  - {item}\n"

        prompt += """

## Your Task

Generate a professional OSINT Executive Summary Report with these sections:

### 1. Executive Summary
2-3 paragraph overview of the target's security posture and key risks.

### 2. Risk Rating
Overall risk score (CRITICAL/HIGH/MEDIUM/LOW) with justification.

### 3. Attack Surface Assessment
- External footprint size and exposure
- Key entry points identified
- Infrastructure complexity

### 4. Critical Findings (Top 5)
Table format: Finding | Severity | Impact | Recommended Action

### 5. Threat Landscape
- Active threats detected
- Breach exposure
- Dark web presence

### 6. Recommendations
Prioritized list of remediation actions (immediate, short-term, long-term).

### 7. Intelligence Gaps
What additional investigation is recommended.

Be specific, reference actual findings, and keep the language professional but accessible."""

        host = self.opts['ollama_host'].rstrip('/')
        url = f"{host}/api/generate"

        payload = json.dumps({
            "model": self.opts['ollama_model'],
            "prompt": prompt,
            "stream": False,
            "options": {
                "temperature": float(os.environ.get('OLLAMA_TEMPERATURE', '0.3')),
                "num_ctx": int(os.environ.get('OLLAMA_CTX_SIZE', '8192')),
            }
        })

        res = self.sf.fetchUrl(
            url,
            timeout=self.opts['request_timeout'],
            useragent="IceSpider-OSINT",
            postData=payload,
        )

        if res.get('content') is None:
            self.error("Failed to get summary from Ollama")
            return

        try:
            response = json.loads(res['content']).get('response', '')
        except (json.JSONDecodeError, KeyError) as e:
            self.error(f"Error parsing Ollama summary response: {e}")
            return

        if response:
            header = "=" * 70
            report = (
                f"{header}\n"
                f"ICESPIDER AI EXECUTIVE OSINT REPORT\n"
                f"Model: {self.opts['ollama_model']}\n"
                f"Total Findings Analyzed: {total}\n"
                f"{header}\n\n"
                f"{response}\n"
                f"\n{header}\n"
                f"Report generated by IceSpider AI (Ollama {self.opts['ollama_model']})\n"
                f"{header}"
            )

            # We need a source event - use ROOT if nothing else
            evt = SpiderFootEvent("RAW_RIR_DATA", report, self.__name__)
            self.notifyListeners(evt)

# End of sfp_ollama_summarizer class
