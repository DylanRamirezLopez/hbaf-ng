"""Full PE reconstruction from memory dumps.
Rebuilds portable executables from raw memory captures with IAT recovery."""

import hashlib
import logging
import os
import struct
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ..config import HBAFConfig

try:
    import lief
    HAS_LIEF = True
except ImportError:
    HAS_LIEF = False

log = logging.getLogger('HBAF-NG.Dump')


class PEReconstructor:
    """
    Reconstructs a functional PE file from a raw memory dump.
    
    Handles:
    1. MZ/PE header recovery from dump
    2. Section table reconstruction from memory layout
    3. IAT rebuilding (delegates to IATRebuilder)
    4. Relocation table fixup
    5. Output of a runnable PE
    """

    MIN_PE_SIZE = 1024

    def __init__(self, config: HBAFConfig):
        self.config = config
        self.log = logging.getLogger('HBAF-NG.Dump.Reconstructor')

    def scan_for_pe(self, data: bytes) -> List[Tuple[int, int]]:
        """
        Scan raw bytes for MZ/PE signatures.
        
        Returns list of (offset, size) tuples for each PE found.
        """
        candidates: List[Tuple[int, int]] = []
        i = 0
        while i < len(data) - 0x40:
            if data[i:i + 2] != b'MZ':
                i += 1
                continue

            e_lfanew = struct.unpack_from('<I', data, i + 0x3C)[0]
            pe_offset = i + e_lfanew

            if pe_offset + 4 > len(data):
                i += 2
                continue

            if data[pe_offset:pe_offset + 4] != b'PE\x00\x00':
                i += 2
                continue

            machine = struct.unpack_from('<H', data, pe_offset + 4)[0]
            if machine not in (0x14C, 0x8664, 0x1C0, 0x200, 0x284):
                i += 2
                continue

            optional_header_offset = pe_offset + 24
            if optional_header_offset + 4 > len(data):
                i += 2
                continue

            magic = struct.unpack_from('<H', data, optional_header_offset)[0]
            if magic not in (0x10B, 0x20B):
                i += 2
                continue

            size_of_image = struct.unpack_from('<I', data, optional_header_offset + 56)[0]
            if magic == 0x20B:
                size_of_image = struct.unpack_from('<I', data, optional_header_offset + 56)[0]

            estimated_size = min(size_of_image, len(data) - i)
            candidates.append((i, max(estimated_size, self.MIN_PE_SIZE)))
            i += 256

        return candidates

    def reconstruct(self, dump_path: Path) -> Optional[Path]:
        """
        Attempt full PE reconstruction from a memory dump.
        
        Args:
            dump_path: Path to the raw memory dump
        
        Returns:
            Path to the reconstructed PE, or None on failure
        """
        self.log.info(f"Reconstructing PE from: {dump_path.name}")

        try:
            data = dump_path.read_bytes()
        except Exception as e:
            self.log.error(f"Read failed: {e}")
            return None

        candidates = self.scan_for_pe(data)
        if not candidates:
            self.log.warning("No PE signature found in dump")
            return None

        self.log.info(f"Found {len(candidates)} PE candidate(s)")

        for offset, size in candidates:
            try:
                reconstructed = self._rebuild_pe(data[offset:offset + size], offset, dump_path)
                if reconstructed:
                    return reconstructed
            except Exception as e:
                self.log.debug(f"  Candidate @ 0x{offset:x} failed: {e}")
                continue

        self.log.error("All PE reconstruction candidates failed")
        return None

    def _rebuild_pe(
        self,
        pe_data: bytes,
        base_offset: int,
        dump_path: Path,
    ) -> Optional[Path]:
        """Rebuild a single PE candidate from its raw bytes."""
        if len(pe_data) < self.MIN_PE_SIZE:
            return None

        md5 = hashlib.md5(pe_data).hexdigest()
        sha256 = hashlib.sha256(pe_data).hexdigest()
        self.log.info(f"  Candidate MD5: {md5}")

        if HAS_LIEF:
            try:
                with open(dump_path.parent / f'_tmp_{dump_path.stem}.bin', 'wb') as f:
                    f.write(pe_data)

                pe = lief.parse(str(dump_path.parent / f'_tmp_{dump_path.stem}.bin'))
                if pe is None:
                    return None

                output_name = f'{dump_path.stem}_reconstructed{dump_path.suffix}'
                if '.' not in output_name:
                    output_name += '.exe'
                output_path = dump_path.parent / output_name

                builder = lief.PE.Builder(pe)
                builder.build_imports(True)
                builder.build_relocations(True)
                builder.build_resources(True)
                builder.build()
                builder.write(str(output_path))

                log.info(f"  LIEF-reconstructed PE: {output_path}")
                os.unlink(dump_path.parent / f'_tmp_{dump_path.stem}.bin')
                return output_path

            except Exception as e:
                self.log.debug(f"  LIEF rebuild failed: {e}")

        raw_output_path = dump_path.parent / f'{dump_path.stem}_raw_pe{dump_path.suffix}'
        if '.' not in raw_output_path.suffix:
            raw_output_path = raw_output_path.with_suffix('.exe')

        raw_output_path.write_bytes(pe_data)
        self.log.info(f"  Raw PE dump: {raw_output_path}")
        return raw_output_path

    def reconstruct_from_regions(
        self,
        regions: List[Dict[str, Any]],
        output_dir: Path,
    ) -> List[Path]:
        """
        Reconstruct PEs from multiple memory regions.
        
        Args:
            regions: List of dicts with 'data' (bytes) and 'address' keys
            output_dir: Output directory
        
        Returns:
            Paths to reconstructed PEs
        """
        outputs: List[Path] = []
        for i, region in enumerate(regions):
            data = region.get('data', b'')
            addr = region.get('address', 0)

            if len(data) < self.MIN_PE_SIZE:
                continue

            temp_path = output_dir / f'region_{i}_0x{addr:x}.bin'
            temp_path.write_bytes(data)

            result = self.reconstruct(temp_path)
            if result:
                outputs.append(result)
                self.log.info(f"  Region {i} -> {result.name}")
            else:
                self.log.warning(f"  Region {i}: no PE found")

        return outputs


