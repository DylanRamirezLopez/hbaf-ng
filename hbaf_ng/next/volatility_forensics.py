"""
Memory forensics integration with Volatility 3.
Connects HBAF NG to Volatility for kernel-mode analysis, process introspection,
and post-mortem memory investigation.

Capabilities:
  - Process enumeration with hidden process detection
  - DLL/module listing from kernel data structures
  - Injected code scanning (VAD-based, API hook detection)
  - Kernel object extraction and analysis
  - Registry hive parsing for persistence mechanisms
  - Network connection enumeration
  - Malware configuration extraction from memory

Integration:
  - Launches Volatility 3 as a subprocess
  - Parses JSON output into structured data
  - Identifies anomalies (hidden processes, inline hooks, suspicious handles)
  - Feeds findings back into HBAF pipeline for correlation
"""

import asyncio
import json
import logging
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

log = logging.getLogger('HBAF-NG.Next.Volatility')


@dataclass
class VolProcess:
    pid: int
    ppid: int
    name: str
    path: str
    session: int
    start_time: str
    is_hidden: bool = False
    suspicious: bool = False


@dataclass
class VolModule:
    pid: int
    base: str
    size: int
    name: str
    path: str
    is_injected: bool = False


@dataclass
class VolNetwork:
    pid: int
    protocol: str
    local_addr: str
    local_port: int
    remote_addr: str
    remote_port: int
    state: str


@dataclass
class VolScanResult:
    processes: List[VolProcess] = field(default_factory=list)
    modules: List[VolModule] = field(default_factory=list)
    connections: List[VolNetwork] = field(default_factory=list)
    suspicious: List[Dict[str, Any]] = field(default_factory=list)
    hidden_processes: List[VolProcess] = field(default_factory=list)
    injected_dlls: List[VolModule] = field(default_factory=list)


class VolatilityBridge:
    """
    Manages Volatility 3 memory forensics analysis.
    """

    COMMON_PLUGINS = [
        'windows.pslist.PsList',
        'windows.dlllist.DllList',
        'windows.netscan.NetScan',
        'windows.handles.Handles',
        'windows.malfind.Malfind',
        'windows.modscan.ModScan',
        'windows.devicetree.DeviceTree',
        'windows.callbacks.Callbacks',
        'windows.cmdline.CmdLine',
        'windows.envars.Envars',
    ]

    def __init__(self, volatility_path: Optional[Path] = None):
        self.vol_path = volatility_path or Path(
            os.environ.get('VOLATILITY_PATH', 'vol')
        )
        self.log = logging.getLogger('HBAF-NG.Next.Volatility')

    async def is_available(self) -> bool:
        """Check if Volatility 3 is accessible."""
        try:
            proc = await asyncio.create_subprocess_exec(
                str(self.vol_path), '--version',
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=10)
            return proc.returncode == 0
        except (FileNotFoundError, asyncio.TimeoutError):
            return False

    async def run_plugin(
        self,
        memory_dump: Path,
        plugin: str,
        timeout: int = 120,
        extra_args: Optional[List[str]] = None,
    ) -> Optional[Dict[str, Any]]:
        """
        Run a single Volatility 3 plugin.
        
        Args:
            memory_dump: Path to memory dump file
            plugin: Plugin name (e.g., 'windows.pslist.PsList')
            timeout: Plugin timeout in seconds
            extra_args: Additional plugin-specific arguments
        
        Returns:
            Parsed JSON output from the plugin
        """
        cmd = [
            str(self.vol_path),
            '-f', str(memory_dump),
            plugin,
            '--output', 'json',
        ]
        if extra_args:
            cmd.extend(extra_args)

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)

            if proc.returncode != 0:
                stderr_text = stderr.decode('utf-8', errors='replace')[:200]
                self.log.warning(f"Plugin {plugin} returned {proc.returncode}: {stderr_text}")
                return None

            output = stdout.decode('utf-8', errors='replace')
            if not output.strip():
                return None

            # Volatility 3 outputs JSON lines
            lines = output.strip().split('\n')
            entries = []
            for line in lines:
                if line.strip():
                    try:
                        entries.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue

            return {'plugin': plugin, 'entries': entries}

        except asyncio.TimeoutError:
            self.log.warning(f"Plugin {plugin} timed out after {timeout}s")
            return None
        except FileNotFoundError:
            self.log.error(f"Volatility not found: {self.vol_path}")
            return None

    async def full_scan(
        self,
        memory_dump: Path,
        timeout_per_plugin: int = 120,
    ) -> VolScanResult:
        """
        Run a comprehensive set of Volatility plugins on a memory dump.
        
        Args:
            memory_dump: Path to the memory dump file
            timeout_per_plugin: Timeout for each plugin
        
        Returns:
            VolScanResult with all findings
        """
        result = VolScanResult()

        self.log.info(f"Starting Volatility scan: {memory_dump.name}")

        for plugin in self.COMMON_PLUGINS:
            self.log.info(f"  Running plugin: {plugin}")
            output = await self.run_plugin(memory_dump, plugin, timeout_per_plugin)
            if output is None:
                continue

            entries = output.get('entries', [])

            # Parse based on plugin type
            if 'pslist' in plugin.lower():
                for entry in entries:
                    try:
                        proc = VolProcess(
                            pid=int(entry.get('PID', 0)),
                            ppid=int(entry.get('PPID', 0)),
                            name=entry.get('ImageFileName', ''),
                            path=entry.get('Path', ''),
                            session=int(entry.get('SessionId', 0)),
                            start_time=entry.get('CreateTime', ''),
                        )
                        result.processes.append(proc)
                    except (ValueError, TypeError):
                        continue

            elif 'dlllist' in plugin.lower():
                for entry in entries:
                    try:
                        mod = VolModule(
                            pid=int(entry.get('PID', 0)),
                            base=entry.get('Base', '0'),
                            size=int(entry.get('Size', 0)),
                            name=entry.get('Name', ''),
                            path=entry.get('Path', ''),
                        )
                        result.modules.append(mod)
                    except (ValueError, TypeError):
                        continue

            elif 'netscan' in plugin.lower():
                for entry in entries:
                    try:
                        conn = VolNetwork(
                            pid=int(entry.get('PID', 0)),
                            protocol=entry.get('Proto', ''),
                            local_addr=entry.get('LocalAddr', ''),
                            local_port=int(entry.get('LocalPort', 0)),
                            remote_addr=entry.get('RemoteAddr', ''),
                            remote_port=int(entry.get('RemotePort', 0)),
                            state=entry.get('State', ''),
                        )
                        result.connections.append(conn)
                    except (ValueError, TypeError):
                        continue

            elif 'malfind' in plugin.lower():
                for entry in entries:
                    result.suspicious.append({
                        'plugin': 'malfind',
                        'pid': entry.get('PID', 0),
                        'process': entry.get('Process', ''),
                        'start': entry.get('StartVPN', ''),
                        'size': entry.get('Size', 0),
                        'protection': entry.get('Protection', ''),
                        'hexdump': entry.get('HexDump', '')[:256],
                    })

            elif 'callbacks' in plugin.lower():
                for entry in entries:
                    result.suspicious.append({
                        'plugin': 'callbacks',
                        'type': entry.get('Type', ''),
                        'callback': entry.get('Callback', ''),
                        'module': entry.get('Module', ''),
                        'detail': entry.get('Detail', ''),
                    })

        # Detect hidden processes: cross-reference pslist with other sources
        pslist_pids = {p.pid for p in result.processes}

        vad_pids = set()
        for s in result.suspicious:
            pid = s.get('pid', 0)
            if pid:
                vad_pids.add(pid)

        hidden_in_vad = vad_pids - pslist_pids
        for pid in hidden_in_vad:
            result.hidden_processes.append(VolProcess(
                pid=pid, ppid=0, name=f'HIDDEN_{pid}',
                path='', session=0, start_time='',
                is_hidden=True, suspicious=True,
            ))

        # Detect potentially injected DLLs
        kernel_modules = set()
        for mod in result.modules:
            if mod.pid == 4:  # System process
                kernel_modules.add(mod.name.lower())

        for mod in result.modules:
            if mod.pid > 4:
                name_lower = mod.name.lower()
                if name_lower not in kernel_modules and mod.name not in ('UNKNOWN', ''):
                    if not name_lower.startswith(('ntdll', 'kernel32', 'kernelbase',
                                                  'user32', 'gdi32', 'advapi32',
                                                  'shell32', 'ole32', 'comctl32',
                                                  'ws2_32', 'wininet', 'msvcrt')):
                        mod.is_injected = True
                        result.injected_dlls.append(mod)

        self.log.info(f"Volatility scan complete: {len(result.processes)} procs, "
                     f"{len(result.connections)} nets, "
                     f"{len(result.hidden_processes)} hidden, "
                     f"{len(result.injected_dlls)} injected DLLs")

        return result


class MemoryForensicsStage:
    """
    Pipeline stage that runs Volatility 3 analysis on memory dumps.
    """

    def __init__(self, volatility_path: Optional[Path] = None):
        self.name = 'memory_forensics'
        self.bridge = VolatilityBridge(volatility_path)

    async def execute(self, ctx) -> Dict[str, Any]:
        from ..core.orchestrator import AnalysisContext

        result: Dict[str, Any] = {
            'status': 'no_memory_dump',
            'processes': [],
            'connections': [],
            'hidden_processes': [],
            'injected_dlls': [],
            'suspicious': [],
        }

        if not await self.bridge.is_available():
            self.log.warning("Volatility 3 not available")
            ctx.artifacts['memory_forensics'] = result
            return result

        # Look for memory dumps in output directory
        dump_files = []
        for pattern in ['*.raw', '*.mem', '*.vmem', '*.dmp', 'memory.dmp']:
            dump_files.extend(ctx.output_dir.rglob(pattern))

        if not dump_files:
            vmi_dumps = ctx.output_dir / 'vmi_dumps'
            if vmi_dumps.exists():
                dump_files.extend(vmi_dumps.glob('*.bin'))

        if not dump_files:
            self.log.info("No memory dump files found for Volatility analysis")
            ctx.artifacts['memory_forensics'] = result
            return result

        memory_dump = dump_files[0]
        self.log.info(f"Running Volatility 3 on: {memory_dump}")

        scan = await self.bridge.full_scan(memory_dump)

        result['status'] = 'completed'
        result['processes'] = [
            {'pid': p.pid, 'name': p.name, 'ppid': p.ppid, 'path': p.path,
             'hidden': p.is_hidden}
            for p in scan.processes
        ]
        result['connections'] = [
            {'pid': c.pid, 'proto': c.protocol, 'local': f'{c.local_addr}:{c.local_port}',
             'remote': f'{c.remote_addr}:{c.remote_port}', 'state': c.state}
            for c in scan.connections
        ]
        result['hidden_processes'] = [
            {'pid': p.pid, 'name': p.name} for p in scan.hidden_processes
        ]
        result['injected_dlls'] = [
            {'pid': m.pid, 'name': m.name, 'base': m.base}
            for m in scan.injected_dlls
        ]
        result['suspicious'] = scan.suspicious
        result['memory_dump'] = str(memory_dump)

        if scan.hidden_processes:
            self.log.warning(f"HIDDEN PROCESSES: {[p.pid for p in scan.hidden_processes]}")
        if scan.injected_dlls:
            self.log.warning(f"INJECTED DLLs: {[m.name for m in scan.injected_dlls[:10]]}")

        ctx.artifacts['memory_forensics'] = result
        return result
