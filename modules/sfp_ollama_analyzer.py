# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_ollama_analyzer
# Purpose:      Analyze malicious indicators and vulnerabilities using Ollama LLM
#               for automated threat assessment and risk scoring.
#
# Author:       IceSpider Project
#
# Created:      2024-01-01
# Licence:      MIT
# -------------------------------------------------------------------------------

import json
import os
import time

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_ollama_analyzer(SpiderFootPlugin):

    meta = {
        'name': "Ollama AI Threat Analyzer",
        'summary': "Analyze malicious indicators, vulnerabilities, and security findings "
                   "using a local Ollama LLM for automated threat assessment.",
        'flags': ["slow"],
        'useCases': ["Investigate"],
        'categories': ["Content Analysis"],
        'dataSource': {
            'website': "https://ollama.ai/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'description': "Uses a locally hosted Ollama LLM to provide AI-powered threat "
                           "analysis of OSINT findings including malicious indicators, "
                           "vulnerabilities, exposed credentials, and security misconfigurations. "
                           "Produces structured threat assessments with risk ratings and "
                           "recommended actions.",
        }
    }

    opts = {
        'ollama_host': '',
        'ollama_model': '',
        'analyze_malicious': True,
        'analyze_vulns': True,
        'analyze_breaches': True,
        'max_context_length': 3000,
        'batch_size': 5,
        'request_timeout': 120,
    }

    optdescs = {
        'ollama_host': 'Ollama API endpoint (e.g. http://10.10.0.210:11434). '
                       'Leave empty to use OLLAMA_HOST environment variable.',
        'ollama_model': 'Ollama model name (e.g. llama3:8b). '
                        'Leave empty to use OLLAMA_MODEL environment variable.',
        'analyze_malicious': 'Analyze malicious IP/domain indicators?',
        'analyze_vulns': 'Analyze vulnerability findings?',
        'analyze_breaches': 'Analyze breach/credential exposure findings?',
        'max_context_length': 'Maximum text length to send to LLM per finding.',
        'batch_size': 'Number of findings to batch before sending to LLM.',
        'request_timeout': 'Timeout in seconds for Ollama API requests.',
    }

    results = None
    errorState = False
    batch_buffer = []

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.batch_buffer = []
        self.errorState = False

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

        # Resolve Ollama settings from env if not configured
        if not self.opts.get('ollama_host'):
            self.opts['ollama_host'] = os.environ.get('OLLAMA_HOST', 'http://10.10.0.210:11434')
        if not self.opts.get('ollama_model'):
            self.opts['ollama_model'] = os.environ.get('OLLAMA_MODEL', 'llama3:8b')

    def watchedEvents(self):
        events = []
        if self.opts.get('analyze_malicious', True):
            events.extend([
                "MALICIOUS_IPADDR",
                "MALICIOUS_INTERNET_NAME",
                "MALICIOUS_AFFILIATE_INTERNET_NAME",
                "MALICIOUS_AFFILIATE_IPADDR",
                "MALICIOUS_COHOST",
                "MALICIOUS_EMAILADDR",
                "MALICIOUS_NETBLOCK",
                "MALICIOUS_SUBNET",
                "BLACKLISTED_IPADDR",
                "BLACKLISTED_INTERNET_NAME",
            ])
        if self.opts.get('analyze_vulns', True):
            events.extend([
                "VULNERABILITY_CVE_CRITICAL",
                "VULNERABILITY_CVE_HIGH",
                "VULNERABILITY_CVE_MEDIUM",
                "VULNERABILITY_GENERAL",
                "VULNERABILITY_DISCLOSURE",
            ])
        if self.opts.get('analyze_breaches', True):
            events.extend([
                "EMAILADDR_COMPROMISED",
                "PASSWORD_COMPROMISED",
                "HASH_COMPROMISED",
                "ACCOUNT_EXTERNAL_OWNED_COMPROMISED",
            ])
        return events

    def producedEvents(self):
        return ["RAW_RIR_DATA"]

    def _get_ollama_host(self):
        return self.opts['ollama_host'].rstrip('/')

    def queryOllama(self, prompt):
        """Send a prompt to Ollama and return the response text."""
        host = self._get_ollama_host()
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
            self.error(f"Empty response from Ollama at {host}")
            return None

        try:
            data = json.loads(res['content'])
            return data.get('response', '')
        except (json.JSONDecodeError, KeyError) as e:
            self.error(f"Error parsing Ollama response: {e}")
            return None

    def _categorize_event(self, eventType):
        """Return a human-readable category for the event type."""
        if 'MALICIOUS' in eventType or 'BLACKLISTED' in eventType:
            return 'Malicious Indicator'
        elif 'VULNERABILITY' in eventType:
            return 'Vulnerability'
        elif 'COMPROMISED' in eventType:
            return 'Credential/Data Exposure'
        return 'Security Finding'

    def _build_analysis_prompt(self, findings):
        """Build an analysis prompt for a batch of findings."""
        findings_text = ""
        for i, (eventType, eventData, source) in enumerate(findings, 1):
            category = self._categorize_event(eventType)
            truncated = eventData[:self.opts['max_context_length']]
            findings_text += f"\n### Finding {i}\n"
            findings_text += f"- Category: {category}\n"
            findings_text += f"- Type: {eventType}\n"
            findings_text += f"- Source Module: {source}\n"
            findings_text += f"- Data: {truncated}\n"

        prompt = f"""You are a cybersecurity OSINT analyst. Analyze the following security findings and provide a structured threat assessment.

{findings_text}

For each finding provide:
1. **Threat Level**: CRITICAL / HIGH / MEDIUM / LOW / INFO
2. **Assessment**: What this finding means (2-3 sentences)
3. **Impact**: Potential business/security impact
4. **Action**: Recommended immediate action (1-2 sentences)
5. **MITRE ATT&CK**: Most relevant technique ID if applicable

Keep each assessment concise and actionable. Focus on real-world implications."""

        return prompt

    def _process_batch(self, source_event):
        """Process accumulated findings as a batch."""
        if not self.batch_buffer:
            return

        findings = self.batch_buffer[:self.opts['batch_size']]
        self.batch_buffer = self.batch_buffer[self.opts['batch_size']:]

        prompt = self._build_analysis_prompt(
            [(f[0], f[1], f[2]) for f in findings]
        )

        analysis = self.queryOllama(prompt)

        if analysis:
            header = "=" * 60
            output = (
                f"{header}\n"
                f"ICESPIDER AI THREAT ANALYSIS\n"
                f"Model: {self.opts['ollama_model']}\n"
                f"Findings analyzed: {len(findings)}\n"
                f"{header}\n\n"
                f"{analysis}\n"
                f"\n{header}"
            )
            evt = SpiderFootEvent(
                "RAW_RIR_DATA",
                output,
                self.__name__,
                source_event
            )
            self.notifyListeners(evt)

    def handleEvent(self, event):
        eventName = event.eventType
        eventData = event.data

        if self.errorState:
            return

        # Deduplicate
        dataHash = self.sf.hashstring(eventData)
        if dataHash in self.results:
            return
        self.results[dataHash] = True

        # Add to batch buffer
        self.batch_buffer.append((eventName, eventData, event.module))

        # Process when batch is full
        if len(self.batch_buffer) >= self.opts['batch_size']:
            self._process_batch(event)

        if self.checkForStop():
            return

    def finished(self):
        """Process any remaining findings in the buffer."""
        if self.batch_buffer:
            # Create a minimal event for source linking
            self._process_batch(self.batch_buffer[-1] if self.batch_buffer else None)

# End of sfp_ollama_analyzer class
