"""Enhanced PE analysis using LIEF with deep structural analysis."""

import hashlib
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..config import HBAFConfig

try:
    import lief
    HAS_LIEF = True
except ImportError:
    HAS_LIEF = False

log = logging.getLogger('HBAF-NG.PEAnalyzer')


class PEEnhancedAnalyzer:
    """Advanced PE analysis using LIEF for deep structural introspection."""

    def __init__(self, config: HBAFConfig):
        self.config = config
        self.name = 'enhanced_pe_analysis'
        self.log = logging.getLogger('HBAF-NG.PEAnalyzer')

    async def execute(self, ctx) -> Dict[str, Any]:
        from ..core.orchestrator import AnalysisContext
        binary = ctx.binary_path

        if not HAS_LIEF:
            self.log.warning("LIEF not available. Install: pip install lief")
            return self._fallback_pefile(ctx)

        self.log.info(f"Analyzing: {binary.name}")
        binary_obj = lief.parse(str(binary))
        if binary_obj is None:
            self.log.error("LIEF failed to parse binary")
            return {'error': 'LIEF parse failed'}

        report: Dict[str, Any] = {
            'file': str(binary),
            'format': str(binary_obj.format),
            'size': binary.stat().st_size,
            'md5': hashlib.md5(binary.read_bytes()).hexdigest(),
            'sha256': hashlib.sha256(binary.read_bytes()).hexdigest(),
        }

        if isinstance(binary_obj, lief.PE.Binary):
            pe = binary_obj
            dos_header = {
                'magic': hex(pe.dos_header.magic),
                'address_of_new_exe_header': hex(pe.dos_header.addressof_new_exeheader),
            }
            report['dos_header'] = dos_header

            rich_header = pe.rich_header
            if rich_header and rich_header.entries:
                report['rich_header'] = [
                    {
                        'id': hex(e.id),
                        'build_id': hex(e.build_id),
                        'count': e.count,
                        'version': f"{(e.build_id >> 16) & 0xFFFF}.{e.build_id & 0xFFFF}",
                    }
                    for e in rich_header.entries
                ]
                self.log.info(f"Rich header entries: {len(report['rich_header'])}")

            nt_header = {
                'timestamp': pe.header.time_date_stamps,
                'characteristics': hex(pe.header.characteristics),
                'machine': str(pe.header.machine),
                'optional_header': {
                    'subsystem': str(pe.optional_header.subsystem),
                    'image_base': hex(pe.optional_header.imagebase),
                    'entry_point': hex(pe.optional_header.addressof_entrypoint),
                    'section_alignment': hex(pe.optional_header.section_alignment),
                    'file_alignment': hex(pe.optional_header.file_alignment),
                    'size_of_image': pe.optional_header.sizeof_image,
                    'size_of_code': pe.optional_header.sizeof_code,
                    'size_of_headers': pe.optional_header.sizeof_headers,
                    'dll_characteristics': hex(pe.optional_header.dll_characteristics),
                    'number_of_rva_and_sizes': pe.optional_header.numberof_rva_and_sizes,
                }
            }
            report['nt_header'] = nt_header

            sections = []
            for s in pe.sections:
                entropy = s.entropy
                sections.append({
                    'name': s.name,
                    'virtual_address': hex(s.virtual_address),
                    'virtual_size': s.virtual_size,
                    'raw_size': s.sizeof_raw_data,
                    'entropy': round(entropy, 4),
                    'is_packed': entropy > 6.5,
                    'characteristics': [
                        str(c).replace('PE_SECTION_CHARACTERISTICS.', '')
                        for c in s.characteristics_lists
                    ],
                    'md5': hashlib.md5(s.content).hexdigest() if s.content else '',
                })
                if entropy > 6.5:
                    self.log.warning(f"  Packed section: {s.name} (entropy={entropy:.4f})")
            report['sections'] = sections

            imports: Dict[str, List[str]] = {}
            if pe.imports:
                for imp in pe.imports:
                    dll = imp.name
                    funcs = [e.name for e in imp.entries if e.name]
                    if funcs:
                        imports[dll] = funcs
            report['imports'] = imports

            suspicious_apis = [
                'VirtualAllocEx', 'WriteProcessMemory', 'CreateRemoteThread',
                'LoadLibrary', 'LdrLoadDll', 'NtUnmapViewOfSection',
                'SetWindowsHookEx', 'QueueUserAPC', 'NtQueryInformationProcess',
                'IsDebuggerPresent', 'CheckRemoteDebuggerPresent',
            ]
            report['suspicious_apis'] = [
                api for dll, funcs in imports.items()
                for api in funcs if api in suspicious_apis
            ]
            if report['suspicious_apis']:
                self.log.warning(f"Suspicious APIs: {report['suspicious_apis']}")

            exports = []
            if pe.export:
                exports = [
                    {'name': e.name, 'address': hex(e.address)}
                    for e in pe.export.entries if e.name
                ]
            report['exports'] = exports

            if pe.tls:
                tls = pe.tls
                report['tls'] = {
                    'callbacks': [hex(c) for c in tls.callbacks] if tls.callbacks else [],
                    'address_of_index': hex(tls.addressof_index),
                    'address_of_callbacks': hex(tls.addressof_callbacks),
                }
                if tls.callbacks:
                    self.log.warning(f"TLS callbacks present: {len(tls.callbacks)} (possible packer)")

            if pe.resources:
                resources = []
                for rsrc in pe.resources:
                    try:
                        resources.append({
                            'type': str(rsrc.type),
                            'id': rsrc.id,
                            'name': rsrc.name or '',
                            'size': len(rsrc.content) if rsrc.content else 0,
                            'language': str(rsrc.lang) if rsrc.has_lang else '',
                        })
                    except Exception:
                        pass
                report['resources'] = resources
                self.log.info(f"Resources: {len(resources)}")

            report['authenticode'] = pe.has_signature
            if pe.has_signature:
                self.log.info("Binary has Authenticode signature")

        ctx.artifacts['pe_analysis'] = report
        self.log.info("Enhanced PE analysis complete")
        return report

    def _fallback_pefile(self, ctx) -> Dict[str, Any]:
        """Fallback to pefile if LIEF is unavailable."""
        try:
            import pefile
            pe = pefile.PE(str(ctx.binary_path))
            from ..static.iat_rebuilder import IATRebuilder
            iap = IATRebuilder(self.config)
            return iap._analyze_with_pefile(pe)
        except Exception as e:
            self.log.error(f"Fallback PE analysis failed: {e}")
            return {'error': str(e)}
