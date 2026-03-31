# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_cve_enrich
# Purpose:      Enrich CVE findings with detailed vulnerability information from
#               the NIST National Vulnerability Database (NVD) API.
#
# Author:       IceSpider Project
#
# Created:      2024-01-01
# Licence:      MIT
# -------------------------------------------------------------------------------

import json
import re
import time

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_cve_enrich(SpiderFootPlugin):

    meta = {
        'name': "CVE Enrichment (NVD)",
        'summary': "Enrich CVE identifiers found during scans with detailed vulnerability "
                   "data from the NIST National Vulnerability Database including CVSS "
                   "scores, descriptions, affected products, and references.",
        'flags': [],
        'useCases': ["Investigate", "Passive"],
        'categories': ["Reputation Systems"],
        'dataSource': {
            'website': "https://nvd.nist.gov/",
            'model': "FREE_NOAUTH_LIMITED",
            'references': [
                "https://nvd.nist.gov/developers/vulnerabilities"
            ],
            'description': "The NVD is the U.S. government repository of standards-based "
                           "vulnerability management data. This module enriches CVE "
                           "identifiers with CVSS scores, detailed descriptions, affected "
                           "products (CPE), exploit availability, and remediation guidance.",
        }
    }

    opts = {
        'nvd_api_key': '',
        'max_cves_per_scan': 50,
    }

    optdescs = {
        'nvd_api_key': "NVD API key (optional, increases rate limit from 5 to 50 req/30s). "
                       "Get one at https://nvd.nist.gov/developers/request-an-api-key",
        'max_cves_per_scan': "Maximum number of CVEs to enrich per scan.",
    }

    results = None
    errorState = False
    cve_count = 0

    CVE_PATTERN = re.compile(r'CVE-\d{4}-\d{4,}', re.IGNORECASE)

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False
        self.cve_count = 0

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return [
            "VULNERABILITY_CVE_CRITICAL",
            "VULNERABILITY_CVE_HIGH",
            "VULNERABILITY_CVE_MEDIUM",
            "VULNERABILITY_CVE_LOW",
            "VULNERABILITY_GENERAL",
            "RAW_RIR_DATA",
        ]

    def producedEvents(self):
        return ["RAW_RIR_DATA"]

    def _extract_cves(self, text):
        """Extract CVE identifiers from text."""
        return list(set(self.CVE_PATTERN.findall(text.upper())))

    def queryCVE(self, cve_id):
        """Query NVD API for CVE details."""
        url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"

        headers = {}
        if self.opts.get('nvd_api_key'):
            headers['apiKey'] = self.opts['nvd_api_key']

        res = self.sf.fetchUrl(
            url,
            timeout=15,
            useragent="IceSpider-OSINT",
            headers=headers,
        )

        # Rate limiting: 5 req/30s without key, 50 req/30s with key
        delay = 0.6 if self.opts.get('nvd_api_key') else 6.5
        time.sleep(delay)

        if res['content'] is None:
            return None

        try:
            data = json.loads(res['content'])
            vulns = data.get('vulnerabilities', [])
            if vulns:
                return vulns[0].get('cve', {})
        except (json.JSONDecodeError, KeyError, IndexError) as e:
            self.error(f"Error parsing NVD response for {cve_id}: {e}")

        return None

    def _format_cve_report(self, cve_id, cve_data):
        """Format CVE data into a readable report."""
        descriptions = cve_data.get('descriptions', [])
        desc_en = next(
            (d['value'] for d in descriptions if d.get('lang') == 'en'),
            'No description available'
        )

        # Extract CVSS scores
        metrics = cve_data.get('metrics', {})
        cvss_info = "N/A"

        for version in ['cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2']:
            metric_list = metrics.get(version, [])
            if metric_list:
                cvss = metric_list[0].get('cvssData', {})
                score = cvss.get('baseScore', 'N/A')
                severity = cvss.get('baseSeverity', metric_list[0].get('baseSeverity', 'N/A'))
                vector = cvss.get('vectorString', '')
                exploitability = metric_list[0].get('exploitabilityScore', 'N/A')
                impact = metric_list[0].get('impactScore', 'N/A')
                cvss_info = (
                    f"Score: {score} ({severity})\n"
                    f"    Vector: {vector}\n"
                    f"    Exploitability: {exploitability}, Impact: {impact}"
                )
                break

        # Affected products (CPE)
        configurations = cve_data.get('configurations', [])
        affected = []
        for config in configurations[:3]:
            for node in config.get('nodes', [])[:5]:
                for match in node.get('cpeMatch', [])[:5]:
                    if match.get('vulnerable', False):
                        cpe = match.get('criteria', '')
                        # Parse CPE string: cpe:2.3:a:vendor:product:version:...
                        parts = cpe.split(':')
                        if len(parts) >= 6:
                            affected.append(f"{parts[3]}:{parts[4]} {parts[5]}")

        # References
        references = cve_data.get('references', [])
        ref_urls = [ref.get('url', '') for ref in references[:5]]

        # Weaknesses (CWE)
        weaknesses = cve_data.get('weaknesses', [])
        cwes = []
        for w in weaknesses:
            for desc in w.get('description', []):
                if desc.get('lang') == 'en':
                    cwes.append(desc.get('value', ''))

        report = (
            f"{'=' * 60}\n"
            f"CVE ENRICHMENT: {cve_id}\n"
            f"{'=' * 60}\n"
            f"\n"
            f"Description:\n    {desc_en}\n"
            f"\n"
            f"CVSS: {cvss_info}\n"
            f"\n"
            f"Weaknesses: {', '.join(cwes) if cwes else 'N/A'}\n"
            f"\n"
            f"Affected Products:\n"
        )

        for prod in affected[:10]:
            report += f"    - {prod}\n"
        if not affected:
            report += "    N/A\n"

        report += f"\nReferences:\n"
        for url in ref_urls:
            report += f"    - {url}\n"
        if not ref_urls:
            report += "    N/A\n"

        published = cve_data.get('published', 'N/A')
        modified = cve_data.get('lastModified', 'N/A')
        report += (
            f"\nPublished: {published}\n"
            f"Last Modified: {modified}\n"
            f"{'=' * 60}"
        )

        return report

    def handleEvent(self, event):
        eventName = event.eventType
        eventData = event.data

        if self.errorState:
            return

        # Skip our own output
        if event.module == self.__name__:
            return

        # Extract CVE IDs from the event data
        cve_ids = self._extract_cves(eventData)
        if not cve_ids:
            return

        for cve_id in cve_ids:
            if self.cve_count >= self.opts['max_cves_per_scan']:
                self.info("CVE enrichment limit reached.")
                return

            if cve_id in self.results:
                continue
            self.results[cve_id] = True

            cve_data = self.queryCVE(cve_id)
            if not cve_data:
                continue

            self.cve_count += 1

            report = self._format_cve_report(cve_id, cve_data)
            evt = SpiderFootEvent("RAW_RIR_DATA", report, self.__name__, event)
            self.notifyListeners(evt)

            if self.checkForStop():
                return

# End of sfp_cve_enrich class
