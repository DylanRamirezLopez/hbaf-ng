"""
Automatic YARA rule generation from deobfuscated code.
Extracts unique byte patterns, string constants, and structural signatures
from unpacked/deobfuscated binaries and generates optimized YARA rules.

Strategy:
  1. Basic block hashing: extract unique byte sequences from each basic block
  2. String extraction: collect unique strings from the unpacked code
  3. API call pattern hashing: hash sequences of resolved API calls
  4. Entropy section detection: generate rules for known packer signatures
  5. Rule optimization: minimize false positives by selecting distinctive patterns
"""

import hashlib
import json
import logging
import re
import struct
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

log = logging.getLogger('HBAF-NG.Next.YARA')


class BasicBlockHasher:
    """
    Extract and hash basic blocks from a binary for YARA signature generation.
    
    A basic block is a contiguous sequence of instructions with one entry
    point and one exit point. Hashing these blocks creates robust signatures
    that survive minor code changes.
    """

    def __init__(self, min_block_size: int = 8, max_block_size: int = 256):
        self.min_size = min_block_size
        self.max_size = max_block_size
        self.log = logging.getLogger('HBAF-NG.Next.YARA.BlockHash')

    def extract_blocks_from_r2(self, binary_path: Path) -> List[Dict[str, Any]]:
        """
        Extract basic blocks using r2pipe.
        
        Returns:
            List of dicts with 'address', 'size', 'bytes', 'md5', 'sha256'
        """
        blocks: List[Dict[str, Any]] = []
        try:
            import r2pipe
            r2 = r2pipe.open(str(binary_path))
            r2.cmd('aaa')

            # Get all functions
            funcs = json.loads(r2.cmd('aflj') or '[]')
            self.log.info(f"Found {len(funcs)} functions for block extraction")

            for func in funcs[:100]:  # Limit to 100 functions
                addr = func.get('offset', 0)
                name = func.get('name', f'func_{addr:x}')
                if name in ('section..text', '.text') or not addr:
                    continue

                r2.cmd(f's {addr}')
                raw = r2.cmd('pdrj')  # Print disassembly with references
                if not raw:
                    continue

                try:
                    blocks_json = json.loads(raw)
                    if isinstance(blocks_json, list):
                        for block in blocks_json:
                            if isinstance(block, dict):
                                bb_addr = block.get('addr', 0)
                                bb_size = block.get('size', 0)
                                if self.min_size <= bb_size <= self.max_size:
                                    bb_bytes = r2.cmd(f'p8 {bb_size} @ {bb_addr}').strip()
                                    if bb_bytes and len(bb_bytes) >= self.min_size:
                                        raw_bytes = bytes.fromhex(bb_bytes)
                                        blocks.append({
                                            'address': bb_addr,
                                            'size': bb_size,
                                            'function': name,
                                            'bytes': raw_bytes,
                                            'md5': hashlib.md5(raw_bytes).hexdigest(),
                                            'sha256': hashlib.sha256(raw_bytes).hexdigest(),
                                            'ssdeep': self._ssdeep_hash(raw_bytes),
                                        })
                except json.JSONDecodeError:
                    continue

            r2.quit()

        except ImportError:
            self.log.warning("r2pipe not available for block extraction")
        except Exception as e:
            self.log.error(f"Block extraction failed: {e}")

        self.log.info(f"Extracted {len(blocks)} basic blocks")
        return blocks

    def extract_blocks_raw(self, data: bytes, base_addr: int = 0x400000) -> List[Dict[str, Any]]:
        """
        Extract blocks by scanning for common x86 instruction patterns.
        Uses Capstone for disassembly-based block identification.
        """
        blocks: List[Dict[str, Any]] = []
        try:
            import capstone
            md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

            offset = 0
            block_start = 0
            block_bytes = b''

            for insn in md.disasm(data, base_addr):
                if len(block_bytes) >= self.max_size:
                    if len(block_bytes) >= self.min_size:
                        blocks.append({
                            'address': block_start,
                            'size': len(block_bytes),
                            'bytes': block_bytes,
                            'md5': hashlib.md5(block_bytes).hexdigest(),
                        })
                    block_start = insn.address
                    block_bytes = insn.bytes
                elif insn.mnemonic in ('ret', 'retf', 'jmp', 'call', 'int3'):
                    block_bytes += insn.bytes
                    if len(block_bytes) >= self.min_size:
                        blocks.append({
                            'address': block_start,
                            'size': len(block_bytes),
                            'bytes': block_bytes,
                            'md5': hashlib.md5(block_bytes).hexdigest(),
                        })
                    block_start = insn.address + insn.size
                    block_bytes = b''
                else:
                    block_bytes += insn.bytes

        except ImportError:
            pass
        except Exception as e:
            self.log.debug(f"Raw block extraction: {e}")

        return blocks

    def _ssdeep_hash(self, data: bytes) -> str:
        """Compute a simple fuzzy hash (ssdeep-like)."""
        if not data:
            return ''
        h = hashlib.sha256(data).hexdigest()[:32]
        return f'{len(data)}:{h[:16]}:{h[16:32]}'


class YARARuleGenerator:
    """
    Generates optimized YARA rules from deobfuscated code artifacts.
    
    Rule types:
      - Byte patterns: from unique basic block hashes
      - String patterns: from extracted strings
      - API call sequences: from resolved IAT entries
      - Entropy rules: for packed section detection
      - Function signatures: from function prologue bytes
    """

    def __init__(self, min_confidence: float = 0.6):
        self.min_confidence = min_confidence
        self.log = logging.getLogger('HBAF-NG.Next.YARA.Generator')
        self._generated_rules: List[str] = []

    def generate_from_blocks(self, blocks: List[Dict[str, Any]], label: str = 'unknown') -> str:
        """
        Generate a YARA rule from unique basic block byte patterns.
        Selects the most distinctive blocks (longer, unique across the binary).
        
        Args:
            blocks: Basic blocks with 'bytes', 'address', 'size' keys
            label: Label for the rule (e.g., 'malware_family')
        
        Returns:
            YARA rule source string
        """
        if not blocks:
            return ''

        # Deduplicate and sort by size
        seen_hashes: Set[str] = set()
        unique_blocks: List[Dict[str, Any]] = []
        for b in sorted(blocks, key=lambda x: x.get('size', 0), reverse=True):
            h = b.get('md5', '')
            if h and h not in seen_hashes and b.get('size', 0) >= 8:
                seen_hashes.add(h)
                unique_blocks.append(b)

        # Take top 10 most distinctive blocks
        top_blocks = unique_blocks[:10]

        if not top_blocks:
            return ''

        safe_label = re.sub(r'[^a-zA-Z0-9_]', '_', label) if label else 'unknown_sample'

        rule_lines = []
        rule_lines.append(f'rule hbaf_auto_{safe_label} {{')
        rule_lines.append('    meta:')
        rule_lines.append(f'        description = "Auto-generated by HBAF NG from {label}"')
        rule_lines.append(f'        source = "hbaf_ng.yara_generator"')
        rule_lines.append(f'        blocks = "{len(unique_blocks)}"')
        rule_lines.append(f'        confidence = "high"')
        rule_lines.append('')
        rule_lines.append('    strings:')

        for i, block in enumerate(top_blocks):
            bbytes = block['bytes']
            if len(bbytes) > 32:
                bbytes = bbytes[:32]
            hex_str = ' '.join(f'{b:02x}' for b in bbytes)
            rule_lines.append(f'        $block_{i} = {{ {hex_str} }}')

        rule_lines.append('')
        rule_lines.append('    condition:')
        if len(top_blocks) >= 3:
            rule_lines.append(f'        {sum(1 for i in range(len(top_blocks)) if f"$block_{i}" in locals())} of them')
        else:
            rule_lines.append(f'        $block_0')
        rule_lines.append('}')

        rule = '\n'.join(rule_lines)
        self._generated_rules.append(rule)
        self.log.info(f"Generated byte pattern rule: {safe_label} ({len(top_blocks)} blocks)")
        return rule

    def generate_from_strings(
        self,
        strings: List[str],
        label: str = 'unknown',
        min_len: int = 6,
    ) -> str:
        """
        Generate a YARA rule from unique string constants.
        Filters out common/benign strings to reduce false positives.
        """
        # Filter: exclude very short strings, numbers only, common strings
        filtered = []
        for s in strings:
            s = s.strip()
            if len(s) < min_len:
                continue
            if s.isdigit() or s.isnumeric():
                continue
            if s in ('This program', 'Cannot be run', 'PE', 'null'):
                continue
            filtered.append(s)

        if not filtered:
            return ''

        # Deduplicate and take top 15
        unique = list(dict.fromkeys(filtered))[:15]
        safe_label = re.sub(r'[^a-zA-Z0-9_]', '_', label) if label else 'strings_unknown'

        rule_lines = []
        rule_lines.append(f'rule hbaf_strings_{safe_label} {{')
        rule_lines.append('    meta:')
        rule_lines.append(f'        description = "String-based rule for {label}"')
        rule_lines.append(f'        source = "hbaf_ng.yara_generator"')
        rule_lines.append(f'        strings_count = "{len(unique)}"')
        rule_lines.append('')
        rule_lines.append('    strings:')

        for i, s in enumerate(unique):
            escaped = s.replace('\\', '\\\\').replace('"', '\\"')
            rule_lines.append(f'        $str_{i} = "{escaped}" nocase')

        rule_lines.append('')
        rule_lines.append('    condition:')
        rule_lines.append(f'        {max(2, len(unique) // 3)} of them')
        rule_lines.append('}')

        rule = '\n'.join(rule_lines)
        self._generated_rules.append(rule)
        self.log.info(f"Generated string rule: {safe_label} ({len(unique)} strings)")
        return rule

    def generate_from_imports(
        self,
        imports: Dict[str, List[str]],
        label: str = 'unknown',
    ) -> str:
        """
        Generate a YARA rule from import address table patterns.
        Matches on suspicious API combinations.
        """
        suspicious_apis = {
            'VirtualAllocEx', 'WriteProcessMemory', 'CreateRemoteThread',
            'NtUnmapViewOfSection', 'SetWindowsHookEx', 'QueueUserAPC',
            'LdrLoadDll', 'NtCreateThreadEx',
        }

        matched = []
        for dll, funcs in imports.items():
            for f in funcs:
                if f in suspicious_apis:
                    matched.append(f'{dll}!{f}')

        if not matched:
            return ''

        safe_label = re.sub(r'[^a-zA-Z0-9_]', '_', label) if label else 'imports_unknown'

        rule_lines = []
        rule_lines.append(f'rule hbaf_imports_{safe_label} {{')
        rule_lines.append('    meta:')
        rule_lines.append(f'        description = "Import-based rule for {label}"')
        rule_lines.append(f'        source = "hbaf_ng.yara_generator"')
        rule_lines.append(f'        imports = "{len(matched)}"')
        rule_lines.append('')
        rule_lines.append('    condition:')
        for api in matched:
            dll, func = api.split('!', 1)
            rule_lines.append(f'        pe.imports("{dll}", "{func}") or')
        rule_lines[-1] = rule_lines[-1].rstrip(' or')
        rule_lines.append('}')

        rule = '\n'.join(rule_lines)
        self._generated_rules.append(rule)
        self.log.info(f"Generated import rule: {safe_label} ({len(matched)} APIs)")
        return rule

    def generate_packer_rule(
        self,
        sections: List[Dict[str, Any]],
        label: str = 'unknown',
    ) -> str:
        """Generate a rule from packed section characteristics."""
        packed = [s for s in sections if s.get('is_packed')]
        if not packed:
            return ''

        safe_label = f'packed_{label}' if label else 'packed_unknown'

        rule_lines = []
        rule_lines.append(f'rule hbaf_packed_{safe_label} {{')
        rule_lines.append('    meta:')
        rule_lines.append(f'        description = "Packed binary: {label}"')
        rule_lines.append(f'        source = "hbaf_ng.yara_generator"')
        rule_lines.append(f'        packed_sections = "{len(packed)}"')
        rule_lines.append('')
        rule_lines.append('    condition:')
        for s in packed:
            name = s.get('name', '')
            entropy = s.get('entropy', 0)
            rule_lines.append(f'        pe.sections[{name}].entropy > {entropy - 0.5} or')
        rule_lines[-1] = rule_lines[-1].rstrip(' or')
        rule_lines.append('}')

        rule = '\n'.join(rule_lines)
        self._generated_rules.append(rule)
        return rule

    def generate_full_ruleset(
        self,
        binary_path: Path,
        label: str = 'unknown',
        artifacts: Optional[Dict[str, Any]] = None,
    ) -> str:
        """
        Generate a comprehensive YARA ruleset from all available data.
        
        Combines:
          - Basic block patterns
          - String constants
          - Import signatures
          - Section entropy characteristics
          - API call graph signatures
        """
        artifacts = artifacts or {}
        rules = []

        # Block-based rules
        hasher = BasicBlockHasher()
        blocks = hasher.extract_blocks_from_r2(binary_path)
        block_rule = self.generate_from_blocks(blocks, label)
        if block_rule:
            rules.append(block_rule)

        # Raw block scan as fallback
        if not blocks:
            try:
                data = binary_path.read_bytes()
                blocks = hasher.extract_blocks_raw(data)
                block_rule = self.generate_from_blocks(blocks, label)
                if block_rule:
                    rules.append(block_rule)
            except Exception:
                pass

        # String-based rules
        strings = artifacts.get('strings', [])
        if not strings:
            try:
                import string as str_mod
                from ..static.pe_analyzer import PEEnhancedAnalyzer
                # Try to extract strings via `strings` command
                import subprocess
                result = subprocess.run(
                    ['strings', str(binary_path)],
                    capture_output=True, text=True, timeout=30,
                )
                if result.returncode == 0:
                    strings = result.stdout.split('\n')
            except Exception:
                pass
        if strings:
            str_rule = self.generate_from_strings(strings, label)
            if str_rule:
                rules.append(str_rule)

        # Import-based rules
        imports = (artifacts.get('pe_analysis') or {}).get('imports', {})
        if imports:
            imp_rule = self.generate_from_imports(imports, label)
            if imp_rule:
                rules.append(imp_rule)

        # Section-based rules
        sections = (artifacts.get('pe_analysis') or {}).get('sections', [])
        if sections:
            sec_rule = self.generate_packer_rule(sections, label)
            if sec_rule:
                rules.append(sec_rule)

        full_ruleset = '\n\n'.join(rules)
        self.log.info(f"Generated ruleset: {len(rules)} rules for {binary_path.name}")
        return full_ruleset

    def save_rules(self, path: Path, ruleset: str) -> None:
        """Save YARA rules to file."""
        path.write_text(ruleset)
        self.log.info(f"YARA rules saved: {path} ({len(ruleset)} bytes)")


class YARARuleGeneratorStage:
    """
    Pipeline stage that generates YARA rules from analysis artifacts.
    """

    def __init__(self):
        self.name = 'yara_rule_generation'
        self.log = logging.getLogger('HBAF-NG.Next.YARA')

    async def execute(self, ctx) -> Dict[str, Any]:
        from ..core.orchestrator import AnalysisContext

        result: Dict[str, Any] = {
            'status': 'no_data',
            'rules_count': 0,
            'rules_file': None,
        }

        binary = ctx.binary_path
        artifacts = ctx.artifacts

        generator = YARARuleGenerator()
        ruleset = generator.generate_full_ruleset(
            binary,
            label=binary.stem,
            artifacts=artifacts,
        )

        if ruleset:
            output_path = ctx.output_dir / f'{binary.stem}_auto.yara'
            generator.save_rules(output_path, ruleset)
            result['status'] = 'completed'
            result['rules_count'] = len(generator._generated_rules)
            result['rules_file'] = str(output_path)
            self.log.info(f"Auto YARA: {result['rules_count']} rules → {output_path}")
        else:
            self.log.warning("No YARA rules generated (insufficient data)")

        ctx.artifacts['yara_rules'] = result
        return result
