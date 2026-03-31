# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_ollama_entities
# Purpose:      Extract structured entities from unstructured web content and
#               raw data using Ollama LLM for enhanced intelligence gathering.
#
# Author:       IceSpider Project
#
# Created:      2024-01-01
# Licence:      MIT
# -------------------------------------------------------------------------------

import json
import os
import re

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_ollama_entities(SpiderFootPlugin):

    meta = {
        'name': "Ollama AI Entity Extractor",
        'summary': "Extract structured entities (organizations, technologies, locations, "
                   "credentials, infrastructure details) from unstructured content using AI.",
        'flags': ["slow"],
        'useCases': ["Footprint", "Investigate"],
        'categories': ["Content Analysis"],
        'dataSource': {
            'website': "https://ollama.ai/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'description': "Uses a local Ollama LLM to intelligently extract structured "
                           "entities from unstructured web content, raw API responses, "
                           "dark web mentions, and other text data that traditional "
                           "regex-based extraction might miss.",
        }
    }

    opts = {
        'ollama_host': '',
        'ollama_model': '',
        'min_content_length': 200,
        'max_content_length': 4000,
        'request_timeout': 90,
        'process_web_content': True,
        'process_raw_data': True,
        'process_darknet': True,
    }

    optdescs = {
        'ollama_host': 'Ollama API endpoint. Leave empty to use OLLAMA_HOST env var.',
        'ollama_model': 'Ollama model name. Leave empty to use OLLAMA_MODEL env var.',
        'min_content_length': 'Minimum content length to process (skip very short texts).',
        'max_content_length': 'Maximum content length to send to LLM.',
        'request_timeout': 'Timeout in seconds for Ollama API requests.',
        'process_web_content': 'Process TARGET_WEB_CONTENT events?',
        'process_raw_data': 'Process RAW_RIR_DATA events?',
        'process_darknet': 'Process DARKNET_MENTION_CONTENT events?',
    }

    results = None
    errorState = False

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

        if not self.opts.get('ollama_host'):
            self.opts['ollama_host'] = os.environ.get('OLLAMA_HOST', 'http://10.10.0.210:11434')
        if not self.opts.get('ollama_model'):
            self.opts['ollama_model'] = os.environ.get('OLLAMA_MODEL', 'llama3:8b')

    def watchedEvents(self):
        events = []
        if self.opts.get('process_web_content', True):
            events.append("TARGET_WEB_CONTENT")
        if self.opts.get('process_raw_data', True):
            events.append("RAW_RIR_DATA")
        if self.opts.get('process_darknet', True):
            events.extend(["DARKNET_MENTION_CONTENT", "LEAKSITE_CONTENT"])
        return events

    def producedEvents(self):
        return [
            "RAW_RIR_DATA",
            "COMPANY_NAME",
            "HUMAN_NAME",
            "EMAILADDR",
            "PHONE_NUMBER",
            "PHYSICAL_ADDRESS",
            "SOFTWARE_USED",
            "GEOINFO",
        ]

    def _extract_entities(self, content, content_type):
        """Use Ollama to extract entities from unstructured text."""
        host = self.opts['ollama_host'].rstrip('/')
        url = f"{host}/api/generate"

        prompt = f"""Extract structured intelligence entities from the following {content_type} text.
Return ONLY a valid JSON object with these fields (use empty arrays if nothing found):

{{
  "organizations": ["company/org names found"],
  "people": ["person names found"],
  "emails": ["email addresses found"],
  "phones": ["phone numbers found"],
  "addresses": ["physical addresses found"],
  "technologies": ["software, frameworks, services mentioned"],
  "ip_addresses": ["IP addresses found"],
  "domains": ["domain names found"],
  "credentials": ["any exposed credentials, API keys, tokens (redact partially)"],
  "locations": ["geographic locations, countries, cities"],
  "key_insights": ["2-3 notable intelligence observations from the text"]
}}

Text to analyze:
{content}

Return ONLY the JSON object, no other text."""

        payload = json.dumps({
            "model": self.opts['ollama_model'],
            "prompt": prompt,
            "stream": False,
            "format": "json",
            "options": {
                "temperature": 0.1,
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
            return None

        try:
            data = json.loads(res['content'])
            response_text = data.get('response', '{}')
            return json.loads(response_text)
        except (json.JSONDecodeError, KeyError):
            # Try to extract JSON from the response
            try:
                response_text = json.loads(res['content']).get('response', '')
                match = re.search(r'\{[\s\S]*\}', response_text)
                if match:
                    return json.loads(match.group())
            except Exception:
                pass
            return None

    def handleEvent(self, event):
        eventName = event.eventType
        eventData = event.data

        if self.errorState:
            return

        # Skip short content
        if len(eventData) < self.opts['min_content_length']:
            return

        # Skip our own output to avoid loops
        if event.module == self.__name__:
            return

        # Deduplicate by content hash
        dataHash = self.sf.hashstring(eventData[:1000])
        if dataHash in self.results:
            return
        self.results[dataHash] = True

        # Truncate content
        content = eventData[:self.opts['max_content_length']]

        # Determine content type for the prompt
        content_type = {
            "TARGET_WEB_CONTENT": "web page",
            "RAW_RIR_DATA": "API/registry",
            "DARKNET_MENTION_CONTENT": "dark web",
            "LEAKSITE_CONTENT": "leak site",
        }.get(eventName, "text")

        entities = self._extract_entities(content, content_type)

        if not entities:
            return

        # Emit discovered entities as proper SpiderFoot events
        for org in entities.get('organizations', []):
            if org and len(org) > 2:
                evt = SpiderFootEvent("COMPANY_NAME", org, self.__name__, event)
                self.notifyListeners(evt)

        for person in entities.get('people', []):
            if person and len(person) > 2:
                evt = SpiderFootEvent("HUMAN_NAME", person, self.__name__, event)
                self.notifyListeners(evt)

        for email in entities.get('emails', []):
            if email and '@' in email and '.' in email:
                evt = SpiderFootEvent("EMAILADDR", email, self.__name__, event)
                self.notifyListeners(evt)

        for phone in entities.get('phones', []):
            if phone and len(phone) > 5:
                evt = SpiderFootEvent("PHONE_NUMBER", phone, self.__name__, event)
                self.notifyListeners(evt)

        for addr in entities.get('addresses', []):
            if addr and len(addr) > 10:
                evt = SpiderFootEvent("PHYSICAL_ADDRESS", addr, self.__name__, event)
                self.notifyListeners(evt)

        for tech in entities.get('technologies', []):
            if tech and len(tech) > 1:
                evt = SpiderFootEvent("SOFTWARE_USED", tech, self.__name__, event)
                self.notifyListeners(evt)

        for loc in entities.get('locations', []):
            if loc and len(loc) > 2:
                evt = SpiderFootEvent("GEOINFO", loc, self.__name__, event)
                self.notifyListeners(evt)

        # Emit key insights as raw data
        insights = entities.get('key_insights', [])
        if insights:
            insight_text = (
                f"AI Entity Extraction Insights ({content_type} content):\n"
                + "\n".join(f"  - {i}" for i in insights)
            )
            evt = SpiderFootEvent("RAW_RIR_DATA", insight_text, self.__name__, event)
            self.notifyListeners(evt)

        if self.checkForStop():
            return

# End of sfp_ollama_entities class
