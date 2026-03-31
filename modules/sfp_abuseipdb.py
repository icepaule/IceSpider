# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_abuseipdb
# Purpose:      Query AbuseIPDB for IP address reputation, abuse reports,
#               and threat intelligence.
#
# Author:       IceSpider Project
#
# Created:      2024-01-01
# Licence:      MIT
# -------------------------------------------------------------------------------

import json
import time

from netaddr import IPNetwork

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_abuseipdb(SpiderFootPlugin):

    meta = {
        'name': "AbuseIPDB",
        'summary': "Check IP addresses against AbuseIPDB for abuse reports, "
                   "confidence scores, and threat categorization.",
        'flags': ["apikey"],
        'useCases': ["Investigate", "Passive"],
        'categories': ["Reputation Systems"],
        'dataSource': {
            'website': "https://www.abuseipdb.com/",
            'model': "FREE_AUTH_LIMITED",
            'references': [
                "https://docs.abuseipdb.com/"
            ],
            'apiKeyInstructions': [
                "Visit https://www.abuseipdb.com/",
                "Register a free account",
                "Go to https://www.abuseipdb.com/account/api",
                "Your API key is listed on that page"
            ],
            'favIcon': "https://www.abuseipdb.com/favicon.ico",
            'logo': "https://www.abuseipdb.com/img/abuseipdb.png",
            'description': "AbuseIPDB is a project dedicated to helping combat the "
                           "spread of hackers, spammers, and abusive activity on the "
                           "internet. Provides IP reputation data, abuse confidence "
                           "scores, and categorized reports from a global community.",
        }
    }

    opts = {
        'api_key': '',
        'abuse_threshold': 25,
        'max_age_days': 90,
        'checkaffiliates': True,
        'checkcohosts': True,
        'netblocklookup': False,
        'maxnetblock': 24,
        'subnetlookup': False,
        'maxsubnet': 24,
    }

    optdescs = {
        'api_key': "AbuseIPDB API key.",
        'abuse_threshold': "Minimum abuse confidence score (0-100) to flag as malicious.",
        'max_age_days': "Maximum age of reports to consider (days).",
        'checkaffiliates': "Check affiliates?",
        'checkcohosts': "Check co-hosted sites?",
        'netblocklookup': "Look up all IPs on owned netblocks?",
        'maxnetblock': "Max netblock size to scan (CIDR value).",
        'subnetlookup': "Look up all IPs on subnets?",
        'maxsubnet': "Max subnet size to scan (CIDR value).",
    }

    results = None
    errorState = False

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return [
            "IP_ADDRESS",
            "IPV6_ADDRESS",
            "AFFILIATE_IPADDR",
            "AFFILIATE_IPV6_ADDRESS",
            "NETBLOCK_OWNER",
            "NETBLOCK_MEMBER",
            "CO_HOSTED_SITE",
        ]

    def producedEvents(self):
        return [
            "MALICIOUS_IPADDR",
            "MALICIOUS_AFFILIATE_IPADDR",
            "MALICIOUS_COHOST",
            "MALICIOUS_NETBLOCK",
            "MALICIOUS_SUBNET",
            "RAW_RIR_DATA",
            "GEOINFO",
        ]

    def queryIP(self, ip):
        """Query AbuseIPDB CHECK endpoint for an IP address."""
        api_key = self.opts.get('api_key', '')
        if not api_key:
            self.error("AbuseIPDB API key not configured.")
            self.errorState = True
            return None

        headers = {
            'Key': api_key,
            'Accept': 'application/json',
        }

        url = (
            f"https://api.abuseipdb.com/api/v2/check"
            f"?ipAddress={ip}"
            f"&maxAgeInDays={self.opts['max_age_days']}"
            f"&verbose"
        )

        res = self.sf.fetchUrl(
            url,
            timeout=self.opts['_fetchtimeout'],
            useragent="IceSpider-OSINT",
            headers=headers,
        )

        # Rate limiting: free tier allows 1000 checks/day
        time.sleep(1)

        if res['code'] == '429':
            self.error("AbuseIPDB rate limit reached.")
            self.errorState = True
            return None

        if res['content'] is None:
            self.info(f"No AbuseIPDB info for {ip}")
            return None

        try:
            return json.loads(res['content'])
        except Exception as e:
            self.error(f"Error parsing AbuseIPDB response: {e}")
            return None

    def handleEvent(self, event):
        eventName = event.eventType
        eventData = event.data

        if self.errorState:
            return

        if not self.opts.get('api_key'):
            self.error("AbuseIPDB API key not set.")
            self.errorState = True
            return

        # Handle netblocks
        if eventName == 'NETBLOCK_OWNER':
            if not self.opts['netblocklookup']:
                return
            net_size = IPNetwork(eventData).prefixlen
            if net_size < self.opts['maxnetblock']:
                self.debug(f"Network {eventData} too large, skipping.")
                return

        if eventName == 'NETBLOCK_MEMBER':
            if not self.opts['subnetlookup']:
                return
            net_size = IPNetwork(eventData).prefixlen
            if net_size < self.opts['maxsubnet']:
                return

        # Build query list
        qrylist = []
        if eventName.startswith("NETBLOCK_"):
            for ipaddr in IPNetwork(eventData):
                qrylist.append(str(ipaddr))
                self.results[str(ipaddr)] = True
        elif eventName == "CO_HOSTED_SITE":
            # Resolve co-hosted site to IP first
            qrylist.append(eventData)
        else:
            qrylist.append(eventData)

        for addr in qrylist:
            if addr in self.results:
                continue
            self.results[addr] = True

            rec = self.queryIP(addr)
            if rec is None:
                continue

            data = rec.get('data', {})
            if not data:
                continue

            # Emit raw data
            evt = SpiderFootEvent("RAW_RIR_DATA", json.dumps(data, indent=2), self.__name__, event)
            self.notifyListeners(evt)

            # Emit geo info
            country = data.get('countryCode', '')
            isp = data.get('isp', '')
            usage = data.get('usageType', '')
            if country:
                geo = f"{addr} - Country: {country}, ISP: {isp}, Usage: {usage}"
                evt = SpiderFootEvent("GEOINFO", geo, self.__name__, event)
                self.notifyListeners(evt)

            # Check abuse score
            abuse_score = data.get('abuseConfidenceScore', 0)
            total_reports = data.get('totalReports', 0)

            if abuse_score >= self.opts['abuse_threshold']:
                categories = data.get('reports', [])
                cat_summary = ""
                if categories:
                    cat_ids = set()
                    for report in categories[:10]:
                        cat_ids.update(report.get('categories', []))
                    cat_names = {
                        3: "Fraud", 4: "DDoS", 5: "FTP Brute-Force",
                        6: "Ping of Death", 7: "Phishing", 8: "Fraud VoIP",
                        9: "Open Proxy", 10: "Web Spam", 11: "Email Spam",
                        14: "Port Scan", 15: "Hacking", 16: "SQL Injection",
                        17: "Spoofing", 18: "Brute-Force", 19: "Bad Web Bot",
                        20: "Exploited Host", 21: "Web App Attack",
                        22: "SSH", 23: "IoT Targeted",
                    }
                    cat_summary = ", ".join(
                        cat_names.get(c, f"Cat-{c}") for c in sorted(cat_ids)
                    )

                desc = (
                    f"AbuseIPDB [{addr}]: Abuse Score: {abuse_score}%, "
                    f"Reports: {total_reports}, "
                    f"Categories: {cat_summary or 'N/A'}, "
                    f"Country: {country}, ISP: {isp}"
                )

                # Determine the right malicious event type
                if eventName in ("IP_ADDRESS", "IPV6_ADDRESS"):
                    evt = SpiderFootEvent("MALICIOUS_IPADDR", desc, self.__name__, event)
                elif eventName.startswith("AFFILIATE_"):
                    evt = SpiderFootEvent("MALICIOUS_AFFILIATE_IPADDR", desc, self.__name__, event)
                elif eventName == "CO_HOSTED_SITE":
                    evt = SpiderFootEvent("MALICIOUS_COHOST", desc, self.__name__, event)
                elif eventName == "NETBLOCK_OWNER":
                    evt = SpiderFootEvent("MALICIOUS_NETBLOCK", desc, self.__name__, event)
                elif eventName == "NETBLOCK_MEMBER":
                    evt = SpiderFootEvent("MALICIOUS_SUBNET", desc, self.__name__, event)
                else:
                    continue

                self.notifyListeners(evt)

            if self.checkForStop():
                return

# End of sfp_abuseipdb class
