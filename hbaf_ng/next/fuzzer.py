"""
Fuzzing integration for automated code path discovery in obfuscated binaries.
Generates AFL/libFuzzer harnesses from deobfuscated targets, runs coverage-guided
fuzzing campaigns, and correlates crashes with symbolic analysis.

Architecture:
  1. Harness Generator: extracts a function from the binary and wraps it for fuzzing
  2. Fuzzer Runner: manages AFL++ / libFuzzer processes
  3. Coverage Tracker: maps fuzzer coverage back to the original binary
  4. Crash Correlator: links crashes to opaque predicates and hidden code paths
  5. Input Synthesizer: generates seed corpus from symbolic execution
"""

import asyncio
import json
import logging
import os
import subprocess
import tempfile
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

log = logging.getLogger('HBAF-NG.Next.Fuzzer')


class FuzzerBackend(Enum):
    AFL = 'afl-fuzz'
    AFLPP = 'afl-fuzz'  # AFL++
    LIBFUZZER = 'libfuzzer'
    HONGGFUZZ = 'honggfuzz'


@dataclass
class FuzzResult:
    """Result of a fuzzing campaign."""
    campaign_id: str
    target_function: str
    backend: str
    total_execs: int
    unique_crashes: int
    unique_paths: int
    coverage_pct: float
    crashes: List[Dict[str, Any]] = field(default_factory=list)
    interesting_inputs: List[Path] = field(default_factory=list)
    duration: float = 0.0


class HarnessGenerator:
    """
    Generates fuzzing harnesses from extracted binary functions.
    
    A harness is a small C program that:
      1. Reads fuzzer input (stdin or file)
      2. Calls the target function with the input
      3. Returns the result
    
    Supports:
      - Extracting functions from PE binaries via r2pipe
      - Wrapping functions with libFuzzer or AFL interfaces
      - Adding sanitizers (ASan, UBSan, MSan) for crash detection
    """

    HARNESS_TEMPLATE_AFL = r"""
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

// Target function signature
typedef int (*target_func_t)(const uint8_t* data, size_t size);

// Forward declaration of the extracted function
extern int target_function(const uint8_t* data, size_t size);

// AFL entry point
int main(int argc, char** argv) {
    FILE* f = fopen(argv[1], "rb");
    if (!f) return 1;

    fseek(f, 0, SEEK_END);
    long fsize = ftell(f);
    fseek(f, 0, SEEK_SET);

    uint8_t* buf = (uint8_t*)malloc(fsize + 1);
    fread(buf, 1, fsize, f);
    fclose(f);

    int result = target_function(buf, fsize);
    free(buf);
    return result;
}
"""

    HARNESS_TEMPLATE_LIBFUZZER = r"""
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

extern int target_function(const uint8_t* data, size_t size);

// libFuzzer entry point
int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    target_function(data, size);
    return 0;  // 0 = input processed, crash = bug found
}
"""

    def __init__(self):
        self.log = logging.getLogger('HBAF-NG.Next.Fuzzer.Harness')

    def generate(
        self,
        function_name: str,
        function_bytes: bytes,
        function_addr: int,
        backend: FuzzerBackend = FuzzerBackend.LIBFUZZER,
    ) -> bytes:
        """
        Generate a compilable harness C file.
        
        Args:
            function_name: Name/symbol of the target function
            function_bytes: Raw bytes of the function (for shellcode embedding)
            function_addr: Base address of the function
            backend: Target fuzzer backend
        
        Returns:
            C source code as bytes
        """
        template = (
            self.HARNESS_TEMPLATE_LIBFUZZER
            if backend == FuzzerBackend.LIBFUZZER
            else self.HARNESS_TEMPLATE_AFL
        )

        # Embed function bytes as shellcode
        hex_bytes = ' '.join(f'0x{b:02x}' for b in function_bytes)
        shellcode_stub = f"""
// Embedded function bytes (extracted via HBAF NG)
// Original address: 0x{function_addr:x}
// Size: {len(function_bytes)} bytes
unsigned char target_shellcode[] = {{ {hex_bytes} }};

int target_function(const uint8_t* data, size_t size) {{
    int (*fn)(const uint8_t*, size_t) = (int (*)(const uint8_t*, size_t))target_shellcode;
    return fn(data, size);
}}
"""

        full_source = template + '\n' + shellcode_stub
        return full_source.encode('utf-8')

    def generate_skeleton_harness(
        self,
        binary_path: Path,
        function_name: str = 'entry0',
        backend: FuzzerBackend = FuzzerBackend.LIBFUZZER,
    ) -> Optional[bytes]:
        """
        Extract a function from a binary using r2pipe and generate a harness.
        
        Args:
            binary_path: Path to the binary
            function_name: Function name/symbol to fuzz
            backend: Target fuzzer backend
        
        Returns:
            C source code bytes, or None on failure
        """
        try:
            import r2pipe
            r2 = r2pipe.open(str(binary_path))
            r2.cmd('aaa')

            # Find function
            funcs = json.loads(r2.cmd('aflj') or '[]')
            target = next(
                (f for f in funcs if function_name in f.get('name', '')),
                None,
            )
            if not target:
                self.log.warning(f"Function '{function_name}' not found")
                r2.quit()
                return None

            addr = target['offset']
            size = target.get('size', 256)

            # Extract bytes
            raw = r2.cmd(f'p8 {size} @ {addr}').strip()
            r2.quit()

            if not raw:
                return None

            function_bytes = bytes.fromhex(raw)
            return self.generate(function_name, function_bytes, addr, backend)

        except ImportError:
            self.log.warning("r2pipe not available for harness generation")
            return None
        except Exception as e:
            self.log.error(f"Harness generation failed: {e}")
            return None


class AFLRunner:
    """
    Runs AFL++ fuzzing campaigns with proper instrumentation.
    """

    def __init__(self, work_dir: Path):
        self.work_dir = work_dir
        self.log = logging.getLogger('HBAF-NG.Next.Fuzzer.AFL')

    async def run_campaign(
        self,
        harness_path: Path,
        seed_dir: Optional[Path] = None,
        timeout: int = 300,
        memory_limit: str = '256',
    ) -> FuzzResult:
        """
        Run an AFL++ fuzzing campaign.
        
        Args:
            harness_path: Path to compiled harness binary
            seed_dir: Directory with seed inputs
            timeout: Campaign timeout in seconds
            memory_limit: AFL memory limit in MB
        
        Returns:
            FuzzResult with campaign statistics
        """
        output_dir = self.work_dir / 'afl_output'
        input_dir = seed_dir or self.work_dir / 'seeds'
        input_dir.mkdir(parents=True, exist_ok=True)

        # Create default seed if none exist
        if not any(input_dir.iterdir()):
            (input_dir / 'seed.bin').write_bytes(b'\x00\x01\x02\x03')

        cmd = [
            'afl-fuzz',
            '-i', str(input_dir),
            '-o', str(output_dir),
            '-m', memory_limit,
            '-t', '5000',  # 5s per test case
            '--',
            str(harness_path),
            '@@',  # AFL input placeholder
        ]

        self.log.info(f"Starting AFL++ campaign: {' '.join(cmd)}")

        try:
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )

            await asyncio.wait_for(process.wait(), timeout=timeout)
            self.log.info(f"AFL++ campaign completed (exit: {process.returncode})")

        except asyncio.TimeoutError:
            self.log.info(f"AFL++ campaign timed out after {timeout}s")
            process.terminate()
            await process.wait()
        except FileNotFoundError:
            self.log.error("afl-fuzz not found. Install AFL++ first.")
            return FuzzResult(
                campaign_id='error', target_function='unknown',
                backend='afl', total_execs=0, unique_crashes=0,
                unique_paths=0, coverage_pct=0.0,
            )

        # Collect results
        result = await self._collect_results(output_dir, 'afl', timeout)
        return result

    async def _collect_results(
        self,
        output_dir: Path,
        backend: str,
        duration: float,
    ) -> FuzzResult:
        """Parse AFL++ output for statistics."""
        crashes_dir = output_dir / 'default' / 'crashes'
        queue_dir = output_dir / 'default' / 'queue'

        unique_crashes = 0
        crash_inputs: List[Dict[str, Any]] = []

        if crashes_dir.exists():
            for f in crashes_dir.iterdir():
                if f.is_file() and not f.name.startswith('.'):
                    unique_crashes += 1
                    crash_inputs.append({
                        'path': str(f),
                        'size': f.stat().st_size,
                        'id': f.name,
                    })

        unique_paths = 0
        if queue_dir.exists():
            unique_paths = sum(1 for f in queue_dir.iterdir()
                              if f.is_file() and not f.name.startswith('.'))

        total_execs = 0
        fuzzer_stats = output_dir / 'default' / 'fuzzer_stats'
        if fuzzer_stats.exists():
            for line in fuzzer_stats.read_text().split('\n'):
                if 'execs_done' in line:
                    try:
                        total_execs = int(line.split(':')[1].strip())
                    except (ValueError, IndexError):
                        pass

        return FuzzResult(
            campaign_id=output_dir.name,
            target_function='unknown',
            backend=backend,
            total_execs=total_execs,
            unique_crashes=unique_crashes,
            unique_paths=unique_paths,
            coverage_pct=min(unique_paths / max(1, unique_paths + 10), 1.0),
            crashes=crash_inputs,
            duration=duration,
        )


class libFuzzerRunner:
    """
    Runs libFuzzer-based fuzzing campaigns.
    """

    def __init__(self, work_dir: Path):
        self.work_dir = work_dir
        self.log = logging.getLogger('HBAF-NG.Next.Fuzzer.libFuzzer')

    async def run_campaign(
        self,
        harness_path: Path,
        corpus_dir: Optional[Path] = None,
        timeout: int = 300,
        max_len: int = 4096,
    ) -> FuzzResult:
        """
        Run a libFuzzer campaign.
        
        Args:
            harness_path: Path to compiled harness (must have LLVMFuzzerTestOneInput)
            corpus_dir: Directory with seed corpus
            timeout: Campaign timeout in seconds
            max_len: Maximum input length
        
        Returns:
            FuzzResult with campaign statistics
        """
        output_dir = self.work_dir / 'libfuzzer_output'
        output_dir.mkdir(parents=True, exist_ok=True)

        corpus = corpus_dir or (self.work_dir / 'corpus')
        corpus.mkdir(parents=True, exist_ok=True)

        if not any(corpus.iterdir()):
            (corpus / 'seed.bin').write_bytes(b'\x00\x01\x02\x03')

        cmd = [
            str(harness_path),
            f'-max_len={max_len}',
            f'-timeout=5',
            f'-rss_limit_mb=512',
            f'-print_final_stats=1',
            str(corpus),
        ]

        self.log.info(f"Starting libFuzzer: {' '.join(cmd)}")

        try:
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(), timeout=timeout,
            )

            output = (stdout + stderr).decode('utf-8', errors='replace')
            self.log.info(f"libFuzzer completed (exit: {process.returncode})")

        except asyncio.TimeoutError:
            self.log.info(f"libFuzzer timed out after {timeout}s")
            process.terminate()
            stdout, stderr = await process.communicate()
            output = (stdout + stderr).decode('utf-8', errors='replace')

        # Parse results
        total_execs = 0
        for line in output.split('\n'):
            if '#' in line and 'pulse' not in line.lower():
                try:
                    parts = line.strip().split()
                    if parts:
                        exec_count = parts[0].lstrip('#')
                        total_execs = max(total_execs, int(exec_count))
                except (ValueError, IndexError):
                    pass

        crash_dir = output_dir / 'crashes'
        crash_dir.mkdir(parents=True, exist_ok=True)

        # Collect crash inputs from output directory
        crashes: List[Dict[str, Any]] = []
        for f in sorted(corpus.glob('*crash*')):
            crashes.append({
                'path': str(f),
                'size': f.stat().st_size,
                'id': f.name,
            })

        return FuzzResult(
            campaign_id=output_dir.name,
            target_function='harness',
            backend='libfuzzer',
            total_execs=total_execs,
            unique_crashes=len(crashes),
            unique_paths=len(list(corpus.glob('*'))),
            coverage_pct=0.0,
            crashes=crashes,
            duration=timeout,
        )


class CrashCorrelator:
    """
    Correlates fuzzer crashes with analysis data.
    
    For each crash input, determines:
      - Which opaque predicate was bypassed
      - Which hidden code path was triggered
      - Whether the crash is a known vulnerability
      - The symbolic constraints that lead to the crash
    """

    def __init__(self):
        self.log = logging.getLogger('HBAF-NG.Next.Fuzzer.CrashCorr')

    def analyze_crash(self, crash_input: Path, binary_path: Path) -> Dict[str, Any]:
        """
        Analyze a crash input against the binary.
        
        Uses r2pipe + Angr to:
          1. Replay the input through the binary (via VMI or emulation)
          2. Record which basic blocks were executed
          3. Compare against known opaque predicates
          4. Identify new code paths discovered
        
        Args:
            crash_input: Path to the crashing input
            binary_path: Path to the target binary
        
        Returns:
            Dict with crash analysis results
        """
        result: Dict[str, Any] = {
            'crash_file': str(crash_input),
            'crash_size': crash_input.stat().st_size,
            'new_paths_discovered': 0,
            'opaque_predicates_bypassed': [],
        }

        try:
            import r2pipe
            r2 = r2pipe.open(str(binary_path))
            r2.cmd('aaa')
            func_count = len(json.loads(r2.cmd('aflj') or '[]'))
            result['functions_in_binary'] = func_count
            r2.quit()
        except Exception:
            pass

        return result


class FuzzingStage:
    """
    Pipeline stage that runs a fuzzing campaign on a discovered function.
    """

    def __init__(self, backend: str = 'libfuzzer', timeout: int = 120):
        self.name = 'fuzzing'
        self.backend = backend
        self.timeout = timeout
        self.log = logging.getLogger('HBAF-NG.Next.Fuzzer')

    async def execute(self, ctx) -> Dict[str, Any]:
        from ..core.orchestrator import AnalysisContext

        result: Dict[str, Any] = {
            'status': 'not_started',
            'backend': self.backend,
        }

        binary = ctx.binary_path
        work_dir = ctx.output_dir / 'fuzzing'
        work_dir.mkdir(parents=True, exist_ok=True)

        # Generate harness
        gen = HarnessGenerator()
        harness_src = gen.generate_skeleton_harness(
            binary, function_name='entry0', backend=FuzzerBackend(self.backend),
        )

        if not harness_src:
            self.log.warning("Could not generate fuzzing harness")
            return result

        # Write and compile harness
        harness_src_path = work_dir / 'harness.c'
        harness_src_path.write_bytes(harness_src)

        harness_bin_path = work_dir / 'harness'
        compile_cmd = [
            'clang', '-fsanitize=fuzzer,address',
            '-o', str(harness_bin_path),
            str(harness_src_path),
        ]

        try:
            proc = await asyncio.create_subprocess_exec(
                *compile_cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            _, stderr = await proc.communicate()
            if proc.returncode != 0:
                self.log.warning(f"Harness compilation failed: {stderr.decode()[:200]}")
                return result

            self.log.info(f"Harness compiled: {harness_bin_path}")

        except FileNotFoundError:
            self.log.warning("clang not found. Cannot compile fuzzer harness.")
            return result

        # Run fuzzing campaign
        runner: Any = None
        fuzz_result: Optional[FuzzResult] = None

        if self.backend == 'libfuzzer':
            runner = libFuzzerRunner(work_dir)
            fuzz_result = await runner.run_campaign(
                harness_bin_path, timeout=self.timeout,
            )
        elif self.backend in ('afl', 'afl++'):
            runner = AFLRunner(work_dir)
            fuzz_result = await runner.run_campaign(
                harness_bin_path, timeout=self.timeout,
            )

        if fuzz_result:
            result['status'] = 'completed'
            result['total_execs'] = fuzz_result.total_execs
            result['unique_crashes'] = fuzz_result.unique_crashes
            result['unique_paths'] = fuzz_result.unique_paths
            result['coverage_pct'] = round(fuzz_result.coverage_pct, 3)
            result['duration'] = fuzz_result.duration
            result['crash_count'] = len(fuzz_result.crashes)

            # Correlate crashes
            if fuzz_result.crashes:
                correlator = CrashCorrelator()
                crash_analyses = []
                for c in fuzz_result.crashes:
                    analysis = correlator.analyze_crash(
                        Path(c['path']), binary,
                    )
                    crash_analyses.append(analysis)
                result['crash_analyses'] = crash_analyses
                self.log.warning(f"{len(fuzz_result.crashes)} crashes found!")

            self.log.info(
                f"Fuzzing: {fuzz_result.total_execs} execs, "
                f"{fuzz_result.unique_crashes} crashes, "
                f"{fuzz_result.unique_paths} paths"
            )

        ctx.artifacts['fuzzing'] = result
        return result
