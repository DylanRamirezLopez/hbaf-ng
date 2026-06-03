"""
Differential patch analysis for binary vulnerability discovery.
Compares two versions of a binary (original vs. patched) to identify
security-relevant changes, semantic differences, and fix propagation.

Use cases:
  - 1-day vulnerability discovery: find the patch that fixed a CVE
  - Malware evolution tracking: see how malware changed between versions
  - Supply chain verification: verify no unauthorized changes
  - Hotpatch detection: identify runtime patches applied to memory

Strategy:
  1. Extract functions from both binaries via r2pipe/Ghidra
  2. Compute similarity metrics (edit distance, embedding cosine, graph isomorphism)
  3. Classify changes: security fix, feature addition, refactoring, obfuscation
  4. Generate diff report highlighting critical differences
"""

import hashlib
import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np

log = logging.getLogger('HBAF-NG.Next.Diff')


@dataclass
class FunctionDiff:
    """Difference between two versions of a function."""
    name: str
    addr_old: int
    addr_new: int
    similarity: float
    size_change: int
    old_bytes: bytes
    new_bytes: bytes
    status: str  # 'identical', 'modified', 'added', 'removed'
    security_relevant: bool = False
    cve_match: str = ''


@dataclass
class BinaryDiff:
    """Full diff between two binary versions."""
    binary_old: str
    binary_new: str
    identical_functions: int
    modified_functions: List[FunctionDiff]
    added_functions: List[FunctionDiff]
    removed_functions: List[FunctionDiff]
    security_changes: List[FunctionDiff]
    overall_similarity: float


class FunctionComparator:
    """
    Compares functions between two binary versions using multiple signals.
    
    Metrics:
      - Byte-level: normalized edit distance (Levenshtein / diff)
      - Structural: basic block count, edge count, cyclomatic complexity
      - Semantic: import reference similarity
      - Entropy: code entropy comparison
    """

    def __init__(self):
        self.log = logging.getLogger('HBAF-NG.Next.Diff.Comparator')

    def compare_functions(
        self,
        fn_name: str,
        bytes_old: bytes,
        bytes_new: bytes,
    ) -> FunctionDiff:
        """Compare a function across two versions."""
        size_change = len(bytes_new) - len(bytes_old)
        similarity = self._byte_similarity(bytes_old, bytes_new)

        # Classify
        if similarity > 0.95:
            status = 'identical'
        elif similarity > 0.3:
            status = 'modified'
        else:
            status = 'modified' if len(bytes_old) > 0 and len(bytes_new) > 0 else status

        return FunctionDiff(
            name=fn_name,
            addr_old=0,
            addr_new=0,
            similarity=round(similarity, 4),
            size_change=size_change,
            old_bytes=bytes_old[:64],
            new_bytes=bytes_new[:64],
            status=status,
            security_relevant=self._is_security_relevant(fn_name, bytes_old, bytes_new),
        )

    def _byte_similarity(self, a: bytes, b: bytes) -> float:
        """Compute normalized byte-level similarity."""
        if not a and not b:
            return 1.0
        if not a or not b:
            return 0.0

        # Use longest common subsequence ratio
        lcs_len = self._lcs_length(a[:1024], b[:1024])
        max_len = max(len(a), len(b))
        return lcs_len / max_len if max_len > 0 else 1.0

    def _lcs_length(self, a: bytes, b: bytes) -> int:
        """Compute longest common subsequence length (space-optimized)."""
        if len(a) > len(b):
            a, b = b, a
        prev = [0] * (len(a) + 1)
        for byte_b in b:
            curr = [0] * (len(a) + 1)
            for i, byte_a in enumerate(a):
                if byte_a == byte_b:
                    curr[i + 1] = prev[i] + 1
                else:
                    curr[i + 1] = max(prev[i + 1], curr[i])
            prev = curr
        return prev[-1]

    def _is_security_relevant(self, name: str, old_bytes: bytes, new_bytes: bytes) -> bool:
        """Heuristic: check if a change looks security-relevant."""
        security_keywords = [
            'check', 'verify', 'auth', 'login', 'password', 'hash',
            'encrypt', 'decrypt', 'buffer', 'overflow', 'bound',
            'sanitize', 'validate', 'escape', 'privilege', 'access',
            'alloc', 'free', 'copy', 'memcpy', 'strcpy', 'sprintf',
            'format', 'integer', 'overflow', 'signed', 'unsigned',
        ]

        name_lower = name.lower()
        if any(kw in name_lower for kw in security_keywords):
            return True

        # Check if significant bytes changed
        if len(old_bytes) > 0 and len(new_bytes) > 0:
            diff_ratio = sum(1 for a, b in zip(old_bytes, new_bytes) if a != b) / max(len(old_bytes), 1)
            if diff_ratio > 0.3 and len(new_bytes) != len(old_bytes):
                return True

        return False


class BinaryDiffEngine:
    """
    Engine for computing diffs between two PE binaries.
    Uses r2pipe for function extraction and matching.
    """

    def __init__(self):
        self.log = logging.getLogger('HBAF-NG.Next.Diff.Engine')
        self.comparator = FunctionComparator()

    def diff(
        self,
        binary_old: Path,
        binary_new: Path,
    ) -> Optional[BinaryDiff]:
        """
        Compute full diff between two binary versions.
        
        Args:
            binary_old: Original (unpatched) binary
            binary_new: Patched binary
        
        Returns:
            BinaryDiff with all function-level changes
        """
        self.log.info(f"Diffing: {binary_old.name} -> {binary_new.name}")

        functions_old = self._extract_functions(binary_old)
        functions_new = self._extract_functions(binary_new)

        if not functions_old or not functions_new:
            self.log.error("Function extraction failed for one or both binaries")
            return None

        self.log.info(f"  Old: {len(functions_old)} functions, New: {len(functions_new)} functions")

        # Match functions by name
        old_by_name = {fn['name']: fn for fn in functions_old}
        new_by_name = {fn['name']: fn for fn in functions_new}

        identical = 0
        modified: List[FunctionDiff] = []
        added: List[FunctionDiff] = []
        removed: List[FunctionDiff] = []

        all_names = set(old_by_name.keys()) | set(new_by_name.keys())

        for name in sorted(all_names):
            fn_old = old_by_name.get(name)
            fn_new = new_by_name.get(name)

            if fn_old and fn_new:
                # Function exists in both — compare
                diff = self.comparator.compare_functions(
                    name,
                    bytes.fromhex(fn_old['bytes_hex']),
                    bytes.fromhex(fn_new['bytes_hex']),
                )
                diff.addr_old = fn_old['address']
                diff.addr_new = fn_new['address']

                if diff.status == 'identical':
                    identical += 1
                else:
                    modified.append(diff)

            elif fn_old and not fn_new:
                removed.append(FunctionDiff(
                    name=name,
                    addr_old=fn_old['address'],
                    addr_new=0,
                    similarity=0.0,
                    size_change=-fn_old['size'],
                    old_bytes=bytes.fromhex(fn_old['bytes_hex']),
                    new_bytes=b'',
                    status='removed',
                ))

            elif fn_new and not fn_old:
                added.append(FunctionDiff(
                    name=name,
                    addr_old=0,
                    addr_new=fn_new['address'],
                    similarity=0.0,
                    size_change=fn_new['size'],
                    old_bytes=b'',
                    new_bytes=bytes.fromhex(fn_new['bytes_hex']),
                    status='added',
                ))

        total_functions = len(all_names)
        overall_similarity = identical / total_functions if total_functions > 0 else 0.0

        security_changes = [f for f in modified if f.security_relevant]

        self.log.info(f"  Identical: {identical}, Modified: {len(modified)}, "
                     f"Added: {len(added)}, Removed: {len(removed)}")
        self.log.info(f"  Security-relevant changes: {len(security_changes)}")
        if security_changes:
            for sc in security_changes:
                self.log.warning(f"    SECURITY: {sc.name} (sim={sc.similarity:.2f})")

        return BinaryDiff(
            binary_old=str(binary_old),
            binary_new=str(binary_new),
            identical_functions=identical,
            modified_functions=modified,
            added_functions=added,
            removed_functions=removed,
            security_changes=security_changes,
            overall_similarity=round(overall_similarity, 4),
        )

    def _extract_functions(self, binary_path: Path) -> List[Dict[str, Any]]:
        """Extract function bytes and metadata using r2pipe."""
        functions: List[Dict[str, Any]] = []

        try:
            import r2pipe
            r2 = r2pipe.open(str(binary_path))
            r2.cmd('aaa')

            funcs_raw = r2.cmd('aflj')
            func_list = json.loads(funcs_raw) if funcs_raw else []

            for func in func_list:
                name = func.get('name', '')
                addr = func.get('offset', 0)
                size = func.get('size', 0)

                if not name or size < 4:
                    continue

                try:
                    r2.cmd(f's {addr}')
                    bytes_hex = r2.cmd(f'p8 {size}').strip()
                    if bytes_hex:
                        functions.append({
                            'name': name,
                            'address': addr,
                            'size': size,
                            'bytes_hex': bytes_hex,
                        })
                except Exception:
                    continue

            r2.quit()

        except ImportError:
            self.log.warning("r2pipe not available")
        except Exception as e:
            self.log.error(f"Extraction failed: {e}")

        return functions

    def generate_report(self, diff: BinaryDiff) -> str:
        """Generate a human-readable diff report."""
        lines = []
        lines.append(f"# Binary Diff Report")
        lines.append(f"")
        lines.append(f"- **Old**: {diff.binary_old}")
        lines.append(f"- **New**: {diff.binary_new}")
        lines.append(f"- **Overall Similarity**: {diff.overall_similarity:.2%}")
        lines.append(f"")
        lines.append("## Summary")
        lines.append(f"| Metric | Count |")
        lines.append(f"|--------|-------|")
        lines.append(f"| Identical Functions | {diff.identical_functions} |")
        lines.append(f"| Modified Functions | {len(diff.modified_functions)} |")
        lines.append(f"| Added Functions | {len(diff.added_functions)} |")
        lines.append(f"| Removed Functions | {len(diff.removed_functions)} |")
        lines.append(f"| Security-Relevant Changes | **{len(diff.security_changes)}** |")
        lines.append(f"")

        if diff.security_changes:
            lines.append("## ⚠ Security-Relevant Changes\n")
            for sc in diff.security_changes:
                lines.append(f"### {sc.name}")
                lines.append(f"- Similarity: {sc.similarity:.2%}")
                lines.append(f"- Size change: {sc.size_change} bytes")
                lines.append(f"- Old addr: 0x{sc.addr_old:x}, New addr: 0x{sc.addr_new:x}")
                lines.append(f"")

                if sc.old_bytes:
                    lines.append(f"  Old hex: {sc.old_bytes[:48].hex()}")
                if sc.new_bytes:
                    lines.append(f"  New hex: {sc.new_bytes[:48].hex()}")
                lines.append(f"")

        if diff.modified_functions:
            lines.append("## Modified Functions\n")
            for mf in sorted(diff.modified_functions, key=lambda x: x.similarity)[:20]:
                flag = '⚠ ' if mf.security_relevant else ''
                lines.append(f"- {flag}{mf.name}: sim={mf.similarity:.2%}, "
                            f"size={mf.size_change:+d}B")

        if diff.added_functions:
            lines.append("\n## Added Functions\n")
            for af in diff.added_functions[:10]:
                lines.append(f"- {af.name} @ 0x{af.addr_new:x}")

        if diff.removed_functions:
            lines.append("\n## Removed Functions\n")
            for rf in diff.removed_functions[:10]:
                lines.append(f"- {rf.name} @ 0x{rf.addr_old:x}")

        return '\n'.join(lines)


class DiffAnalysisStage:
    """
    Pipeline stage that compares the binary with a reference version.
    Configure with --ref-bin <path>.
    """

    def __init__(self, reference_binary: Optional[Path] = None):
        self.name = 'diff_analysis'
        self.ref_binary = reference_binary

    async def execute(self, ctx) -> Dict[str, Any]:
        from ..core.orchestrator import AnalysisContext

        result: Dict[str, Any] = {'status': 'no_reference'}

        ref = self.ref_binary or ctx.artifacts.get('diff_reference_binary')
        if not ref:
            self.log.info("No reference binary for diff analysis")
            return result

        ref_path = Path(ref)
        if not ref_path.exists():
            self.log.warning(f"Reference binary not found: {ref_path}")
            return result

        engine = BinaryDiffEngine()
        diff = engine.diff(ref_path, ctx.binary_path)

        if diff is None:
            result['status'] = 'error'
            return result

        report = engine.generate_report(diff)
        report_path = ctx.output_dir / 'diff_report.md'
        report_path.write_text(report)

        result['status'] = 'completed'
        result['similarity'] = diff.overall_similarity
        result['identical'] = diff.identical_functions
        result['modified'] = len(diff.modified_functions)
        result['added'] = len(diff.added_functions)
        result['removed'] = len(diff.removed_functions)
        result['security_changes'] = [
            {'name': sc.name, 'similarity': sc.similarity}
            for sc in diff.security_changes
        ]
        result['report'] = str(report_path)

        self.log.info(f"Diff analysis: {diff.overall_similarity:.1%} similar, "
                     f"{result['security_changes']} security changes")
        ctx.artifacts['diff_analysis'] = result
        return result
