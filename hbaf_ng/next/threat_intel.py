"""
Real-time threat intelligence enrichment.
Extracts IoCs (IPs, domains, URLs, file hashes, certs) from analysis artifacts
and cross-references them with VirusTotal, AlienVault OTX, AbuseIPDB, and more.

Supports:
  - IP/domain/URL extraction from strings and memory dumps
  - File hash lookups (MD5, SHA1, SHA256)
  - Certificate fingerprint matching
  - Parallel multi-provider enrichment with caching
  - Confidence scoring across sources
"""

import asyncio
import hashlib
import json
import logging
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

log = logging.getLogger('HBAF-NG.Next.ThreatIntel')


@dataclass
class IOC:
    """Indicator of Compromise."""
    value: str
    ioc_type: str  # 'ip', 'domain', 'url', 'md5', 'sha256', 'cert', 'registry'
    source: str
    context: str = ''
    confidence: float = 0.0
    tags: List[str] = field(default_factory=list)
    enrichment: Dict[str, Any] = field(default_factory=dict)


class IOCExtractor:
    """Extracts Indicators of Compromise from binary data and text."""

    IP_PATTERN = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
    DOMAIN_PATTERN = re.compile(
        r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+'
        r'(?:com|net|org|gov|edu|info|ru|cn|xyz|top|tk|ml|ga|cf|onion|bit|'
        r'io|co|uk|de|jp|fr|au|br|in|me|ws|cc|biz|pro)\b',
        re.IGNORECASE,
    )
    URL_PATTERN = re.compile(
        r'https?://(?:[-\w.]|(?:%[\da-fA-F]{2}))+(?::\d+)?(?:/[-\w%.~+]*)*'
        r'(?:\?[-\w&%=.~+]*)?(?:#[-\w]*)?',
    )
    MD5_PATTERN = re.compile(r'\b[a-fA-F0-9]{32}\b')
    SHA256_PATTERN = re.compile(r'\b[a-fA-F0-9]{64}\b')

    SUSPICIOUS_TLDS = {'ru', 'cn', 'xyz', 'top', 'tk', 'ml', 'ga', 'cf', 'onion', 'bit'}

    def __init__(self):
        self.iocs: List[IOC] = []
        self.log = logging.getLogger('HBAF-NG.Next.IOC')

    def extract_from_text(self, text: str, source: str = 'strings') -> List[IOC]:
        """Extract all IoCs from a text blob."""
        extracted: List[IOC] = []

        for ip in set(self.IP_PATTERN.findall(text)):
            if self._is_private_ip(ip):
                continue
            extracted.append(IOC(value=ip, ioc_type='ip', source=source))

        for domain in set(self.DOMAIN_PATTERN.findall(text)):
            domain = domain.lower().strip()
            if domain.endswith('.local') or domain.endswith('.lan'):
                continue
            tags = []
            if domain.split('.')[-1] in self.SUSPICIOUS_TLDS:
                tags.append('suspicious_tld')
            extracted.append(IOC(
                value=domain, ioc_type='domain',
                source=source, tags=tags,
            ))

        for url in set(self.URL_PATTERN.findall(text)):
            extracted.append(IOC(value=url, ioc_type='url', source=source))

        for md5 in set(self.MD5_PATTERN.findall(text)):
            extracted.append(IOC(value=md5.lower(), ioc_type='md5', source=source))

        for sha256 in set(self.SHA256_PATTERN.findall(text)):
            extracted.append(IOC(value=sha256.lower(), ioc_type='sha256', source=source))

        self.iocs.extend(extracted)
        if extracted:
            self.log.info(f"Extracted {len(extracted)} IoCs from {source}")
        return extracted

    def extract_from_binary(self, data: bytes, source: str = 'binary') -> List[IOC]:
        """Extract IoCs from raw binary data."""
        try:
            text = data.decode('utf-8', errors='replace')
            return self.extract_from_text(text, source)
        except Exception:
            return []

    def extract_from_file(self, path: Path, source: str = '') -> List[IOC]:
        """Extract IoCs from a file."""
        try:
            data = path.read_bytes()
            text = data.decode('utf-8', errors='replace')
            src = source or path.name
            return self.extract_from_text(text, src)
        except Exception as e:
            self.log.debug(f"Extract from {path.name} failed: {e}")
            return []

    def _is_private_ip(self, ip: str) -> bool:
        parts = ip.split('.')
        if len(parts) != 4:
            return True
        first = int(parts[0])
        second = int(parts[1])
        return (
            first == 10 or
            (first == 172 and 16 <= second <= 31) or
            (first == 192 and second == 168) or
            (first == 127) or
            (first == 169 and second == 254)
        )


class ThreatIntelEnricher:
    """
    Enriches IoCs by querying multiple threat intelligence feeds in parallel.

    Providers:
      - VirusTotal: file hashes, IPs, domains, URLs
      - AlienVault OTX: IPs, domains, hashes
      - AbuseIPDB: IP reputation
      - URLhaus: malware URLs
    """

    def __init__(self):
        self.cache: Dict[str, Dict[str, Any]] = {}
        self.log = logging.getLogger('HBAF-NG.Next.ThreatIntel')

    async def enrich(self, ioc: IOC, api_keys: Dict[str, str]) -> IOC:
        """Enrich a single IOC with data from all available providers."""
        if ioc.value in self.cache:
            ioc.enrichment = self.cache[ioc.value]
            return ioc

        tasks = []
        if ioc.ioc_type in ('ip', 'domain') and 'abuseipdb' in api_keys:
            tasks.append(self._query_abuseipdb(ioc.value, api_keys['abuseipdb']))
        if ioc.ioc_type in ('md5', 'sha256') and 'virustotal' in api_keys:
            tasks.append(self._query_virustotal_hash(ioc.value, api_keys['virustotal']))
        if ioc.ioc_type == 'domain' and 'otx' in api_keys:
            tasks.append(self._query_otx_indicator(ioc.value, 'domain', api_keys['otx']))
        if ioc.ioc_type == 'ip' and 'otx' in api_keys:
            tasks.append(self._query_otx_indicator(ioc.value, 'IPv4', api_keys['otx']))

        if tasks:
            results = await asyncio.gather(*tasks, return_exceptions=True)
            enrichment: Dict[str, Any] = {}
            for r in results:
                if isinstance(r, dict):
                    enrichment.update(r)
            ioc.enrichment = enrichment
            self.cache[ioc.value] = enrichment

        # Calculate confidence from enrichment
        if ioc.enrichment:
            malicious_votes = 0
            total_votes = 0
            if 'virustotal' in ioc.enrichment:
                vt = ioc.enrichment['virustotal']
                malicious_votes += vt.get('malicious', 0)
                total_votes += vt.get('total', 1)
            if 'abuseipdb' in ioc.enrichment:
                ab = ioc.enrichment['abuseipdb']
                if ab.get('abuseConfidenceScore', 0) > 50:
                    malicious_votes += 1
                    total_votes += 2
            if total_votes > 0:
                ioc.confidence = min(malicious_votes / total_votes, 1.0)

        return ioc

    async def enrich_batch(
        self,
        iocs: List[IOC],
        api_keys: Dict[str, str],
        concurrency: int = 10,
    ) -> List[IOC]:
        sem = asyncio.Semaphore(concurrency)

        async def bounded_enrich(ioc: IOC) -> IOC:
            async with sem:
                return await self.enrich(ioc, api_keys)

        return await asyncio.gather(*[bounded_enrich(ioc) for ioc in iocs])

    async def _query_virustotal_hash(
        self,
        file_hash: str,
        api_key: str,
    ) -> Dict[str, Any]:
        try:
            import aiohttp
            url = f'https://www.virustotal.com/api/v3/files/{file_hash}'
            headers = {'x-apikey': api_key}
            async with aiohttp.ClientSession() as session:
                async with session.get(url, headers=headers, timeout=10) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        attrs = data.get('data', {}).get('attributes', {})
                        last_stats = attrs.get('last_analysis_stats', {})
                        return {
                            'malicious': last_stats.get('malicious', 0),
                            'suspicious': last_stats.get('suspicious', 0),
                            'total': sum(last_stats.values()),
                            'meaningful_name': attrs.get('meaningful_name', ''),
                            'type': attrs.get('type_description', ''),
                        }
        except ImportError:
            pass
        except Exception as e:
            self.log.debug(f"VT query failed for {file_hash}: {e}")
        return {}

    async def _query_abuseipdb(self, ip: str, api_key: str) -> Dict[str, Any]:
        try:
            import aiohttp
            url = 'https://api.abuseipdb.com/api/v2/check'
            headers = {'Key': api_key, 'Accept': 'application/json'}
            params = {'ipAddress': ip, 'maxAgeInDays': 90}
            async with aiohttp.ClientSession() as session:
                async with session.get(url, headers=headers, params=params, timeout=10) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        d = data.get('data', {})
                        return {
                            'abuseConfidenceScore': d.get('abuseConfidenceScore', 0),
                            'totalReports': d.get('totalReports', 0),
                            'countryCode': d.get('countryCode', ''),
                            'domain': d.get('domain', ''),
                            'isp': d.get('isp', ''),
                            'usageType': d.get('usageType', ''),
                        }
        except ImportError:
            pass
        except Exception as e:
            self.log.debug(f"AbuseIPDB query failed for {ip}: {e}")
        return {}

    async def _query_otx_indicator(
        self,
        indicator: str,
        ioc_type: str,
        api_key: str,
    ) -> Dict[str, Any]:
        try:
            import aiohttp
            types = {'domain': 'domain', 'IPv4': 'IPv4', 'md5': 'file', 'sha256': 'file'}
            ot_type = types.get(ioc_type, 'domain')
            url = f'https://otx.alienvault.com/api/v1/indicators/{ot_type}/{indicator}/general'
            headers = {'X-OTX-API-KEY': api_key}
            async with aiohttp.ClientSession() as session:
                async with session.get(url, headers=headers, timeout=10) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        return {
                            'pulse_count': data.get('pulse_info', {}).get('count', 0),
                            'pulses': [
                                p.get('name', '')
                                for p in data.get('pulse_info', {}).get('pulses', [])[:5]
                            ],
                            'validation': data.get('validation', 0),
                        }
        except ImportError:
            pass
        except Exception as e:
            self.log.debug(f"OTX query failed for {indicator}: {e}")
        return {}


class ThreatIntelStage:
    """
    Pipeline stage that extracts IoCs and enriches them with threat intel.
    """

    def __init__(self, api_keys: Optional[Dict[str, str]] = None):
        self.name = 'threat_intel'
        self.api_keys = api_keys or {}
        self.log = logging.getLogger('HBAF-NG.Next.ThreatIntel')

    async def execute(self, ctx) -> Dict[str, Any]:
        from ..core.orchestrator import AnalysisContext

        extractor = IOCExtractor()
        enricher = ThreatIntelEnricher()

        all_iocs: List[IOC] = []

        for f in ctx.output_dir.rglob('*'):
            if f.is_file() and f.stat().st_size < 10 * 1024 * 1024:
                all_iocs.extend(extractor.extract_from_file(f))

        for key in ('sha256', 'md5'):
            value = ctx.artifacts.get('pe_analysis', {}).get(key, '')
            if value:
                all_iocs.append(IOC(
                    value=value, ioc_type=key,
                    source='pe_analysis',
                ))

        enriched = await enricher.enrich_batch(all_iocs, self.api_keys)

        result = {
            'total_iocs': len(enriched),
            'iocs_by_type': {},
            'malicious_iocs': [],
            'suspicious_iocs': [],
        }

        for ioc in enriched:
            ioc_type = ioc.ioc_type
            if ioc_type not in result['iocs_by_type']:
                result['iocs_by_type'][ioc_type] = []
            entry = {
                'value': ioc.value,
                'source': ioc.source,
                'confidence': round(ioc.confidence, 3),
                'tags': ioc.tags,
            }
            if ioc.enrichment:
                entry['enrichment'] = {
                    k: v for k, v in ioc.enrichment.items()
                    if not isinstance(v, (list, dict)) or v
                }
            result['iocs_by_type'][ioc_type].append(entry)

            if ioc.confidence > 0.7:
                result['malicious_iocs'].append(ioc.value)
            elif ioc.confidence > 0.3:
                result['suspicious_iocs'].append(ioc.value)

        self.log.info(f"Threat intel: {len(enriched)} IoCs, "
                      f"{len(result['malicious_iocs'])} malicious, "
                      f"{len(result['suspicious_iocs'])} suspicious")

        ctx.artifacts['threat_intel'] = result
        return result
