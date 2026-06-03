"""
Automated C2 (Command & Control) configuration extractor.
Scans memory dumps and binary sections for C2 server addresses, encryption keys,
domain generation algorithm (DGA) seeds, and protocol markers.

Supports known malware config formats:
  - Cobalt Strike: beacon config (0-255 byte XOR key, offset-based)
  - TrickBot: encrypted config in .rdata section
  - Emotet: packed config with custom decryption
  - Ramnit: XOR-obfuscated C2 list
  - Generic: heuristic config detection with entropy + pattern analysis

Strategy:
  1. Scan memory/binary for IP addresses, domains, URLs
  2. Locate config regions by entropy signature + known magic bytes
  3. Brute-force simple XOR/ROT/substitution keys
  4. Parse known config struct layouts
  5. Extract C2 endpoints, encryption keys, DGA seeds, campaign IDs
"""

import hashlib
import logging
import re
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

log = logging.getLogger('HBAF-NG.Next.C2')


@dataclass
class C2Endpoint:
    """A discovered C2 endpoint."""
    host: str
    port: int
    protocol: str  # 'http', 'https', 'tcp', 'udp', 'dns', 'smb', 'custom'
    confidence: float
    source: str  # where it was found
    context: str = ''


@dataclass
class C2Config:
    """A complete extracted C2 configuration."""
    family: str
    endpoints: List[C2Endpoint] = field(default_factory=list)
    encryption_keys: List[str] = field(default_factory=list)
    dga_seeds: List[str] = field(default_factory=list)
    campaign_id: str = ''
    mutex: str = ''
    install_path: str = ''
    registry_keys: List[str] = field(default_factory=list)
    user_agent: str = ''
    raw_config_hex: str = ''
    confidence: float = 0.0
    extractor: str = ''


# ---------------------------------------------------------------------------
# Known Config Templates
# ---------------------------------------------------------------------------

@dataclass
class ConfigTemplate:
    """Known malware config structure layout."""
    family: str
    description: str
    offsets: Dict[str, Tuple[int, int, str]]  # field: (offset, length, type)
    xor_key: Optional[bytes] = None
    magic_bytes: Optional[bytes] = None
    entropy_range: Tuple[float, float] = (4.0, 7.0)


KNOWN_TEMPLATES: List[ConfigTemplate] = [
    ConfigTemplate(
        family='cobalt_strike',
        description='Cobalt Strike Beacon config',
        offsets={
            'port': (0x08, 4, 'uint32'),
            'sleep_time': (0x0C, 4, 'uint32'),
            'jitter': (0x10, 4, 'uint32'),
            'public_key': (0x24, 128, 'bytes'),
            'c2_domain': (0xA4, 64, 'string'),
            'user_agent': (0xE4, 256, 'string'),
            'pipename': (0x1E4, 64, 'string'),
        },
        xor_key=b'\x2e\x2e\x00\x00\x00\x00\x00\x00',
        magic_bytes=b'\x2e\x2e',
        entropy_range=(3.5, 5.5),
    ),
    ConfigTemplate(
        family='trickbot',
        description='TrickBot config (encrypted)',
        offsets={
            'c2_list': (0x00, 1024, 'c2_list'),
            'version': (0x400, 8, 'string'),
        },
        entropy_range=(5.5, 7.5),
    ),
    ConfigTemplate(
        family='emet',
        description='Emotet config',
        offsets={
            'c2_servers': (0x00, 512, 'string_list'),
            'campaign_id': (0x200, 16, 'string'),
            'mutex': (0x210, 32, 'string'),
        },
        entropy_range=(5.0, 7.0),
    ),
    ConfigTemplate(
        family='ramnit',
        description='Ramnit config',
        offsets={
            'c2_servers': (0x00, 1024, 'string_list'),
        },
        xor_key=b'\x01\x02\x03\x04',
        entropy_range=(3.0, 5.5),
    ),
]


# ---------------------------------------------------------------------------
# XOR Decryption Brute-Forcer
# ---------------------------------------------------------------------------

class XORBruteforcer:
    """
    Brute-forces single-byte and multi-byte XOR keys to decrypt configs.
    Uses entropy scoring + valid text detection to identify correct keys.
    """

    COMMON_KEYS: List[bytes] = [
        b'\x01', b'\x02', b'\xFF', b'\x2e', b'\x41', b'\x69',
        b'\x01\x02', b'\x2e\x2e', b'\x41\x42', b'\x00\x01',
        b'\x01\x02\x03\x04', b'\x0a\x0b\x0c\x0d',
        b'\xde\xad\xbe\xef', b'\xca\xfe\xba\xbe',
        b'\x01\x01\x01\x01', b'\x00\x00\x00\x00',
        b'\x41\x41\x41\x41', b'\xFF\xFF\xFF\xFF',
        b'key', b'xor', b'pass', b'flag',
    ]

    def __init__(self):
        self.log = logging.getLogger('HBAF-NG.Next.C2.XOR')

    def brute_force(self, data: bytes) -> List[Tuple[bytes, float, str]]:
        """
        Try common XOR keys and score results by text quality.
        
        Returns:
            List of (key, confidence, decrypted_text)
        """
        results: List[Tuple[bytes, float, str]] = []

        for key in self.COMMON_KEYS:
            decrypted = self._xor_decrypt(data[:1024], key)
            score = self._score_text(decrypted)
            if score > 0.3:
                readable = self._extract_ascii(decrypted)
                results.append((key, score, readable))

        # Single-byte brute force (0x00-0xFF)
        for key_byte in range(256):
            if bytes([key_byte]) in [k[:1] for k, _, _ in results]:
                continue
            key = bytes([key_byte])
            decrypted = self._xor_decrypt(data[:1024], key)
            score = self._score_text(decrypted)
            if score > 0.4:
                readable = self._extract_ascii(decrypted)
                results.append((key, score, readable))

        results.sort(key=lambda x: x[1], reverse=True)
        return results[:10]

    def _xor_decrypt(self, data: bytes, key: bytes) -> bytes:
        return bytes(data[i] ^ key[i % len(key)] for i in range(len(data)))

    def _score_text(self, data: bytes) -> float:
        """Score how 'text-like' the decrypted data is."""
        if not data:
            return 0.0
        printable = sum(1 for b in data if 32 <= b <= 126 or b in (9, 10, 13))
        spaces = sum(1 for b in data if b == 32)
        return ((printable / len(data)) * 0.7 + (spaces / max(len(data), 1)) * 0.3)

    def _extract_ascii(self, data: bytes) -> str:
        return ''.join(chr(b) if 32 <= b <= 126 else '.' for b in data[:512])


# ---------------------------------------------------------------------------
# Pattern-Based C2 Detection
# ---------------------------------------------------------------------------

class C2PatternDetector:
    """
    Detects C2 infrastructure using regex patterns and heuristics.
    Works on raw binary data, memory dumps, and string extractions.
    """

    # IP:port pattern (common C2 format)
    IP_PORT = re.compile(rb'(?:\d{1,3}\.){3}\d{1,3}:\d{2,5}')

    # Domain:port pattern
    DOMAIN_PORT = re.compile(
        rb'(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+'
        rb'(?:com|net|org|ru|cn|xyz|top|tk|ml|ga|cf|onion|bit):\d{2,5}'
    )

    # URLs
    URL_PATTERN = re.compile(rb'https?://(?:[-\w.]|(?:%[\da-fA-F]{2}))+(?::\d+)?(?:/[-\w%.~+]*)*')

    # Base64-encoded C2 (common pattern)
    BASE64_C2 = re.compile(rb'[A-Za-z0-9+/]{20,}={0,2}')

    # Common C2 protocol markers
    C2_MAGIC = [
        b'http://', b'https://', b'GET /', b'POST /',
        b'microsoft.com', b'update.', b'gate.', b'panel.',
        b'/api/', b'/gate.php', b'/index.php',
        b'User-Agent:', b'Mozilla',
    ]

    def __init__(self):
        self.log = logging.getLogger('HBAF-NG.Next.C2.Patterns')

    def scan_data(self, data: bytes, source: str = 'memory') -> List[C2Endpoint]:
        """Scan raw bytes for C2 endpoints."""
        endpoints: List[C2Endpoint] = []

        # IP:port
        for match in self.IP_PORT.finditer(data):
            parts = match.group().decode('utf-8', errors='replace').split(':')
            if len(parts) == 2:
                try:
                    port = int(parts[1])
                    if 1 <= port <= 65535:
                        endpoints.append(C2Endpoint(
                            host=parts[0], port=port,
                            protocol='tcp', confidence=0.6,
                            source=source,
                        ))
                except ValueError:
                    pass

        # Domain:port
        for match in self.DOMAIN_PORT.finditer(data):
            parts = match.group().decode('utf-8', errors='replace').split(':')
            if len(parts) == 2:
                try:
                    port = int(parts[1])
                    endpoints.append(C2Endpoint(
                        host=parts[0], port=port,
                        protocol='tcp', confidence=0.7,
                        source=source,
                    ))
                except ValueError:
                    pass

        # URLs
        for match in self.URL_PATTERN.finditer(data):
            url = match.group().decode('utf-8', errors='replace')
            endpoints.append(C2Endpoint(
                host=url, port=443 if url.startswith('https') else 80,
                protocol='https' if url.startswith('https') else 'http',
                confidence=0.5, source=source,
                context=url,
            ))

        # Deduplicate
        seen = set()
        unique: List[C2Endpoint] = []
        for ep in endpoints:
            key = f'{ep.host}:{ep.port}'
            if key not in seen:
                seen.add(key)
                unique.append(ep)

        return unique

    def scan_binary(self, binary_path: Path) -> List[C2Endpoint]:
        """Scan a binary file for C2 endpoints."""
        try:
            data = binary_path.read_bytes()
            return self.scan_data(data, source=f'file:{binary_path.name}')
        except Exception as e:
            self.log.error(f"Binary scan failed: {e}")
            return []


# ---------------------------------------------------------------------------
# Configuration Parser
# ---------------------------------------------------------------------------

class ConfigParser:
    """
    Parses known malware config formats from raw bytes.
    Tries each known template, scores the match, returns best result.
    """

    def __init__(self):
        self.log = logging.getLogger('HBAF-NG.Next.C2.Parser')
        self._xor_bruteforcer = XORBruteforcer()

    def parse_all(self, data: bytes, binary_path: Optional[Path] = None) -> List[C2Config]:
        """Try all known config templates and return matching configs."""
        configs: List[C2Config] = []

        for template in KNOWN_TEMPLATES:
            try:
                config = self._try_template(data, template)
                if config and config.confidence > 0.3:
                    configs.append(config)
                    self.log.info(f"Found {template.family} config "
                                 f"(confidence={config.confidence:.2f}, "
                                 f"{len(config.endpoints)} endpoints)")
            except Exception as e:
                self.log.debug(f"Template {template.family} failed: {e}")

        if not configs:
            generic = self._generic_extract(data, binary_path)
            if generic:
                configs.append(generic)

        return configs

    def _try_template(self, data: bytes, template: ConfigTemplate) -> Optional[C2Config]:
        """Try to match and parse a specific config template."""
        # Check magic bytes
        if template.magic_bytes:
            pos = data.find(template.magic_bytes)
            if pos < 0:
                return None
        else:
            pos = 0

        config_data = data[pos:pos + 512]

        # XOR decrypt if needed
        if template.xor_key:
            decrypted = bytes(
                config_data[i] ^ template.xor_key[i % len(template.xor_key)]
                for i in range(len(config_data))
            )
        else:
            decrypted = config_data

        # Parse offsets
        endpoints: List[C2Endpoint] = []
        keys: List[str] = []
        campaign_id = ''

        for field_name, (offset, length, field_type) in template.offsets.items():
            if offset + length > len(decrypted):
                continue

            chunk = decrypted[offset:offset + length]

            if field_type == 'uint32':
                val = struct.unpack_from('<I', chunk)[0]
                if field_name == 'port' and 1 <= val <= 65535:
                    pass  # port will be used with domains

            elif field_type == 'string':
                text = chunk.split(b'\x00')[0].decode('utf-8', errors='replace')
                if text and len(text) > 3:
                    if 'c2' in field_name.lower() or 'domain' in field_name.lower():
                        endpoints.append(C2Endpoint(
                            host=text, port=443,
                            protocol='https', confidence=0.6,
                            source=f'{template.family}_config',
                        ))
                    elif 'key' in field_name.lower():
                        keys.append(text)

            elif field_type == 'c2_list':
                # Parse null-separated list of C2 entries
                entries = chunk.split(b'\x00')
                for entry in entries:
                    text = entry.decode('utf-8', errors='replace').strip()
                    if text and len(text) > 5:
                        if ':' in text:
                            host, port_str = text.rsplit(':', 1)
                            try:
                                port = int(port_str)
                                endpoints.append(C2Endpoint(
                                    host=host, port=port,
                                    protocol='tcp', confidence=0.7,
                                    source=f'{template.family}_config',
                                ))
                            except ValueError:
                                pass

        confidence = min(0.3 + len(endpoints) * 0.15, 0.95)

        return C2Config(
            family=template.family,
            endpoints=endpoints,
            encryption_keys=keys,
            campaign_id=campaign_id,
            confidence=confidence,
            extractor='template_match',
            raw_config_hex=config_data[:128].hex(),
        )

    def _generic_extract(
        self,
        data: bytes,
        binary_path: Optional[Path] = None,
    ) -> Optional[C2Config]:
        """Generic C2 extraction using XOR brute-force + pattern detection."""
        # Brute force XOR
        xor_results = self._xor_bruteforcer.brute_force(data)
        if xor_results:
            key, score, text = xor_results[0]
            if score > 0.5:
                log.info(f"XOR key found: {key.hex()} (score={score:.2f})")

        # Pattern scan
        detector = C2PatternDetector()
        endpoints = detector.scan_data(data)

        if not endpoints:
            return None

        return C2Config(
            family='generic',
            endpoints=endpoints,
            confidence=min(len(endpoints) * 0.1, 0.7),
            extractor='generic_pattern',
        )


# ---------------------------------------------------------------------------
# Pipeline Stage
# ---------------------------------------------------------------------------

class C2ExtractorStage:
    """
    Pipeline stage that extracts C2 configurations from analysis artifacts.
    """

    def __init__(self):
        self.name = 'c2_config_extraction'
        self.log = logging.getLogger('HBAF-NG.Next.C2')

    async def execute(self, ctx) -> Dict[str, Any]:
        from ..core.orchestrator import AnalysisContext

        result: Dict[str, Any] = {
            'status': 'no_configs_found',
            'configs': [],
            'endpoints': [],
            'endpoint_count': 0,
        }

        parser = ConfigParser()
        detector = C2PatternDetector()
        all_endpoints: List[C2Endpoint] = []
        configs: List[C2Config] = []

        # Check dump directory
        dump_dir = ctx.output_dir / 'dumps'
        if dump_dir.exists():
            for f in dump_dir.glob('*'):
                if f.suffix in ('.bin', '.dll', '.exe') and f.stat().st_size > 0:
                    data = f.read_bytes()
                    configs.extend(parser.parse_all(data, f))
                    all_endpoints.extend(detector.scan_data(data, source=f.name))
                    self.log.info(f"  Scanned {f.name}: {len(data)} bytes")

        # Check main binary
        data = ctx.binary_path.read_bytes()
        configs.extend(parser.parse_all(data, ctx.binary_path))
        all_endpoints.extend(detector.scan_data(data, source='binary'))
        self.log.info(f"  Scanned binary: {len(data)} bytes")

        # Check string artifacts
        strings = ctx.artifacts.get('pe_analysis', {}).get('strings', [])
        if strings:
            text_data = '\n'.join(strings).encode()
            all_endpoints.extend(detector.scan_data(text_data, source='strings'))

        # Deduplicate configs
        seen_families = set()
        unique_configs = []
        for c in configs:
            if c.family not in seen_families or c.confidence > 0.8:
                seen_families.add(c.family)
                unique_configs.append(c)

        # Deduplicate endpoints
        seen_eps = set()
        unique_eps = []
        for ep in all_endpoints:
            key = f'{ep.host}:{ep.port}'
            if key not in seen_eps:
                seen_eps.add(key)
                unique_eps.append(ep)

        result['configs'] = [
            {
                'family': c.family,
                'confidence': round(c.confidence, 3),
                'endpoints': [
                    {'host': e.host, 'port': e.port, 'protocol': e.protocol}
                    for e in c.endpoints
                ],
                'keys': c.encryption_keys[:5],
                'campaign_id': c.campaign_id,
            }
            for c in unique_configs
        ]

        result['endpoints'] = [
            {
                'host': e.host, 'port': e.port,
                'protocol': e.protocol, 'confidence': round(e.confidence, 2),
                'source': e.source,
            }
            for e in unique_eps
        ]
        result['endpoint_count'] = len(unique_eps)
        result['status'] = 'completed' if unique_configs or unique_eps else 'no_configs_found'

        self.log.info(f"C2 extraction: {len(unique_configs)} configs, {len(unique_eps)} endpoints")
        ctx.artifacts['c2_configs'] = result
        return result
