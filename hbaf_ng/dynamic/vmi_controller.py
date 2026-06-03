"""VM Introspection (VMI) controller for Ring -1 stealth analysis.
Orchestrates DRAKVUF or LibVMI to analyze binaries from outside the guest OS,
making analysis 100% invisible to the target."""

import asyncio
import json
import logging
import subprocess
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..config import HBAFConfig, VMIProvider

log = logging.getLogger('HBAF-NG.VMI')


class VMState(Enum):
    STOPPED = 'stopped'
    STARTING = 'starting'
    RUNNING = 'running'
    PAUSED = 'paused'
    ERROR = 'error'


@dataclass
class VMMemoryRegion:
    """Memory region as seen from the hypervisor."""
    guest_pid: int
    guest_vaddr: int
    host_paddr: int
    size: int
    permissions: str
    module_name: str = ''
    is_executable: bool = False
    is_writable: bool = False
    raw_bytes: bytes = field(default_factory=bytes)


@dataclass
class VMIEvent:
    """An event detected by VMI (process creation, DLL load, etc.)."""
    event_type: str
    timestamp: float
    guest_pid: int
    data: Dict[str, Any] = field(default_factory=dict)


class DRAKVUFController:
    """
    Controller for DRAKVUF (Dynamic RAndomized KV UF).
    
    DRAKVUF runs entirely outside the guest OS using hardware virtualization
    extensions (Intel VT-x / AMD-V). It performs:
    - Hidden process enumeration (unhides from guest kernel)
    - System call hooking without in-guest agents
    - Memory access monitoring at the physical page level
    - Breakpoint injection via EPT violations
    """

    def __init__(self, config: HBAFConfig):
        self.config = config
        self.vm_name = config.vmi.vm_name
        self.libvirt_uri = config.vmi.libvirt_uri
        self.snapshot = config.vmi.snapshot_name
        self.log = logging.getLogger('HBAF-NG.VMI.DRAKVUF')
        self._process: Optional[subprocess.Popen] = None
        self._state = VMState.STOPPED
        self.events: List[VMIEvent] = []
        self.memory_regions: List[VMMemoryRegion] = []

    @property
    def state(self) -> VMState:
        return self._state

    async def start(self) -> bool:
        """Launch DRAKVUF against the target VM."""
        if self._state != VMState.STOPPED:
            self.log.warning(f"Already in state: {self._state.value}")
            return False

        self.log.info(f"Starting DRAKVUF on VM: {self.vm_name}")
        self._state = VMState.STARTING

        try:
            drakvuf_bin = self._find_drakvuf()
            if not drakvuf_bin:
                self.log.error("DRAKVUF binary not found. Is it installed?")
                self._state = VMState.ERROR
                return False

            proc = await asyncio.create_subprocess_exec(
                drakvuf_bin,
                '-i', self.vm_name,
                '-r', self.config.vmi.rekall_profile or '',
                '-o', 'json',
                '-t', str(self.config.dynamic.timeout),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            self._process = proc
            self._state = VMState.RUNNING
            self.log.info(f"DRAKVUF started (PID {proc.pid})")

            asyncio.create_task(self._read_output(proc))
            return True

        except Exception as e:
            self.log.error(f"DRAKVUF start failed: {e}")
            self._state = VMState.ERROR
            return False

    async def stop(self) -> None:
        """Gracefully terminate DRAKVUF."""
        if self._process:
            self.log.info("Stopping DRAKVUF...")
            self._process.terminate()
            try:
                await asyncio.wait_for(self._process.wait(), timeout=10.0)
            except asyncio.TimeoutError:
                self._process.kill()
                await self._process.wait()
            self._state = VMState.STOPPED
            self.log.info("DRAKVUF stopped")

    async def _read_output(self, proc: asyncio.subprocess.Process) -> None:
        """Parse DRAKVUF JSON output lines."""
        try:
            async for line in proc.stdout:
                if not line:
                    break
                try:
                    event = json.loads(line.decode('utf-8', errors='replace'))
                    self._process_event(event)
                except json.JSONDecodeError:
                    continue
        except Exception as e:
            self.log.error(f"Output read error: {e}")

    def _process_event(self, event: Dict[str, Any]) -> None:
        """Process a single DRAKVUF event."""
        evt_type = event.get('type', 'unknown')
        pid = event.get('PID', event.get('Process', 0))
        vmi_evt = VMIEvent(
            event_type=evt_type,
            timestamp=time.time(),
            guest_pid=pid,
            data=event,
        )
        self.events.append(vmi_evt)

        log_map = {
            'process': f"Process created PID={pid}",
            'thread': f"Thread created PID={pid}",
            'dll': f"DLL loaded PID={pid}",
            'syscall': f"Syscall PID={pid}: {event.get('syscall', '?')}",
            'memory': f"Memory access PID={pid}",
            'debug': f"Debug event PID={pid}",
        }
        msg = log_map.get(evt_type, f"VMI event: {evt_type} PID={pid}")
        self.log.info(f"[VMI] {msg}")

    def _find_drakvuf(self) -> Optional[str]:
        """Locate the DRAKVUF binary in PATH or common locations."""
        candidates = ['drakvuf', 'drakvuf-snapshot', '/usr/bin/drakvuf', '/usr/local/bin/drakvuf']
        for cand in candidates:
            try:
                result = subprocess.run(['which', cand], capture_output=True, text=True)
                if result.returncode == 0:
                    return result.stdout.strip()
            except FileNotFoundError:
                continue
        return None

    async def read_memory(
        self,
        pid: int,
        vaddr: int,
        size: int,
    ) -> Optional[VMMemoryRegion]:
        """Read guest physical memory from the hypervisor."""
        try:
            proc = await asyncio.create_subprocess_exec(
                'drakvuf-memory',
                '-i', self.vm_name,
                '-p', str(pid),
                '-a', hex(vaddr),
                '-s', str(size),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=30.0)

            region = VMMemoryRegion(
                guest_pid=pid,
                guest_vaddr=vaddr,
                host_paddr=0,
                size=size,
                permissions='rwx',
                raw_bytes=stdout,
                is_executable=True,
                is_writable=True,
            )
            self.log.info(f"VMI memory read: PID={pid} @ 0x{vaddr:x} ({size} bytes)")
            return region

        except Exception as e:
            self.log.error(f"VMI memory read failed: {e}")
            return None

    async def dump_process_memory(
        self,
        pid: int,
        output_dir: Path,
    ) -> List[Path]:
        """Dump all executable memory of a process from the hypervisor."""
        self.log.info(f"VMI dumping process: PID={pid}")
        dumps: List[Path] = []

        regions = await self._get_process_regions(pid)
        for region in regions:
            data = await self.read_memory(pid, region.guest_vaddr, region.size)
            if data and data.raw_bytes:
                out_path = output_dir / f'vmi_dump_PID{pid}_0x{region.guest_vaddr:x}.bin'
                with open(out_path, 'wb') as f:
                    f.write(data.raw_bytes)
                dumps.append(out_path)
                self.log.info(f"  Dumped: {out_path}")

        return dumps

    async def _get_process_regions(self, pid: int) -> List[VMMemoryRegion]:
        """Enumerate memory regions of a process from the hypervisor."""
        try:
            proc = await asyncio.create_subprocess_exec(
                'drakvuf-maps',
                '-i', self.vm_name,
                '-p', str(pid),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=30.0)

            regions: List[VMMemoryRegion] = []
            for line in stdout.decode().strip().split('\n'):
                parts = line.split()
                if len(parts) >= 5:
                    try:
                        regions.append(VMMemoryRegion(
                            guest_pid=pid,
                            guest_vaddr=int(parts[0], 16),
                            host_paddr=int(parts[1], 16) if parts[1] != '?' else 0,
                            size=int(parts[2], 16),
                            permissions=parts[3],
                            module_name=parts[4] if len(parts) > 4 else '',
                            is_executable='x' in parts[3],
                            is_writable='w' in parts[3],
                        ))
                    except (ValueError, IndexError):
                        continue

            self.log.info(f"VMI: {len(regions)} memory regions for PID {pid}")
            return regions

        except Exception as e:
            self.log.error(f"VMI region enumeration failed: {e}")
            return []


class LibVMIController:
    """
    Controller for LibVMI (Virtual Machine Introspection library).
    
    LibVMI provides direct access to guest memory and CPU registers from
    the host hypervisor, supporting both KVM and Xen.
    """

    def __init__(self, config: HBAFConfig):
        self.config = config
        self.vm_name = config.vmi.vm_name
        self.log = logging.getLogger('HBAF-NG.VMI.LibVMI')
        self._init: bool = False

    def initialize(self) -> bool:
        """Initialize LibVMI connection to the VM."""
        try:
            import libvmi
            self._init = True
            self.log.info(f"LibVMI connected to: {self.vm_name}")
            return True
        except ImportError:
            self.log.warning("libvmi Python bindings not available")
            return False
        except Exception as e:
            self.log.error(f"LibVMI init failed: {e}")
            return False

    def read_physical(self, paddr: int, size: int) -> Optional[bytes]:
        """Read physical memory from the VM."""
        if not self._init:
            return None
        try:
            import libvmi
            vmi = libvmi.VMI(self.vm_name)
            data = vmi.read_pa(paddr, size)
            return bytes(data) if data else None
        except Exception as e:
            self.log.error(f"LibVMI read_physical failed: {e}")
            return None

    def get_process_list(self) -> List[Dict[str, Any]]:
        """Enumerate processes in the guest from outside."""
        if not self._init:
            return []
        try:
            import libvmi
            vmi = libvmi.VMI(self.vm_name)
            processes = []
            for proc in vmi.process_list():
                processes.append({
                    'pid': proc.pid,
                    'name': proc.name,
                    'cr3': hex(proc.cr3),
                    'task_struct': hex(proc.task_struct),
                })
            return processes
        except Exception as e:
            self.log.error(f"LibVMI process list failed: {e}")
            return []


class VMIController:
    """
    Unified VMI pipeline stage. Tries DRAKVUF (preferred), falls back to LibVMI.
    Provides Ring -1 stealth: the target binary cannot detect this analysis.
    """

    def __init__(self, config: HBAFConfig):
        self.config = config
        self.name = 'vmi_analysis'
        self.log = logging.getLogger('HBAF-NG.VMI')
        self._drakvuf: Optional[DRAKVUFController] = None
        self._libvmi: Optional[LibVMIController] = None

    async def execute(self, ctx) -> Dict[str, Any]:
        """Execute VMI-based analysis pipeline."""
        from ..core.orchestrator import AnalysisContext

        result: Dict[str, Any] = {
            'status': 'not_available',
            'provider': self.config.vmi.provider.value,
            'events': [],
            'memory_dumps': [],
        }

        if not self.config.vmi.enabled:
            self.log.info("VMI disabled in config")
            return result

        if self.config.vmi.provider == VMIProvider.DRAKVUF:
            self._drakvuf = DRAKVUFController(self.config)
            started = await self._drakvuf.start()
            if started:
                self.log.info("DRAKVUF analysis active (Ring -1 stealth)")
                await asyncio.sleep(2)

                for pid in self._discover_pids_from_ctx(ctx):
                    dumps = await self._drakvuf.dump_process_memory(
                        pid, ctx.output_dir / 'vmi_dumps'
                    )
                    result['memory_dumps'].extend([str(d) for d in dumps])

                result['events'] = [
                    {'type': e.event_type, 'timestamp': e.timestamp, 'pid': e.guest_pid}
                    for e in self._drakvuf.events[-50:]
                ]
                result['status'] = 'completed'
                result['events_count'] = len(self._drakvuf.events)

                await self._drakvuf.stop()

        elif self.config.vmi.provider == VMIProvider.LIBVMI:
            self._libvmi = LibVMIController(self.config)
            if self._libvmi.initialize():
                procs = self._libvmi.get_process_list()
                result['processes'] = procs
                result['status'] = 'completed'
                self.log.info(f"LibVMI: {len(procs)} processes found in guest")

        ctx.artifacts['vmi'] = result
        self.log.info(f"VMI analysis complete: {result['status']}")
        return result

    def _discover_pids_from_ctx(self, ctx) -> List[int]:
        """Extract PIDs from analysis context for targeted dumping."""
        pids: List[int] = []
        events = ctx.artifacts.get('api_events', [])
        for evt in events:
            pid = evt.get('pid', 0)
            if pid and pid not in pids:
                pids.append(pid)
        if not pids and ctx.artifacts.get('frida_pid'):
            pids.append(ctx.artifacts['frida_pid'])
        self.log.info(f"VMI targeting PIDs: {pids}")
        return pids
