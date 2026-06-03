"""Enhanced Frida agent with API call graph extraction and stealth improvements."""

import json
import logging
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from ..config import HBAFConfig

try:
    import frida
    HAS_FRIDA = True
except ImportError:
    HAS_FRIDA = False

log = logging.getLogger('HBAF-NG.Frida')


class EnhancedFridaAgent:
    """
    Next-gen Frida agent with API call graph extraction, timing normalization,
    and improved stealth. Feeds events into the ML classification pipeline.
    """

    API_GRAPH_JS = r"""
'use strict';

var apiEvents = [];
var callGraph = {};
var maxEvents = 10000;

function recordAPI(api, args, pid, tid) {
    if (apiEvents.length >= maxEvents) return;
    var evt = {
        api: api,
        timestamp: Date.now(),
        pid: pid,
        tid: tid,
        args: args
    };
    apiEvents.push(evt);
    send({type: 'api_call_graph', event: evt});
}

function hookAllExports(moduleName) {
    try {
        var mod = Process.findModuleByName(moduleName);
        if (!mod) return;
        var exports = Module.enumerateExports(moduleName);
        exports.forEach(function(exp) {
            try {
                Interceptor.attach(exp.address, {
                    onEnter: function(args) {
                        recordAPI(moduleName + '!' + exp.name, {
                            r0: args[0].toString(),
                            r1: args[1].toString(),
                            r2: args[2].toString()
                        }, Process.id, this.threadId);
                    }
                });
            } catch(e) {}
        });
    } catch(e) {}
}

function hookInjectionAPIs() {
    var targets = [
        ['kernel32.dll', 'VirtualAlloc'],
        ['kernel32.dll', 'VirtualAllocEx'],
        ['kernel32.dll', 'VirtualProtect'],
        ['kernel32.dll', 'VirtualProtectEx'],
        ['kernel32.dll', 'WriteProcessMemory'],
        ['kernel32.dll', 'ReadProcessMemory'],
        ['kernel32.dll', 'CreateRemoteThread'],
        ['kernel32.dll', 'CreateThread'],
        ['kernel32.dll', 'LoadLibraryA'],
        ['kernel32.dll', 'LoadLibraryW'],
        ['kernel32.dll', 'LoadLibraryExA'],
        ['kernel32.dll', 'LoadLibraryExW'],
        ['kernel32.dll', 'QueueUserAPC'],
        ['kernel32.dll', 'IsDebuggerPresent'],
        ['kernel32.dll', 'CheckRemoteDebuggerPresent'],
        ['ntdll.dll', 'NtQueryInformationProcess'],
        ['ntdll.dll', 'NtSetInformationThread'],
        ['ntdll.dll', 'NtClose'],
        ['ntdll.dll', 'NtUnmapViewOfSection'],
        ['ntdll.dll', 'NtAllocateVirtualMemory'],
        ['ntdll.dll', 'NtProtectVirtualMemory'],
        ['ntdll.dll', 'NtWriteVirtualMemory'],
        ['ntdll.dll', 'NtCreateThreadEx'],
        ['ntdll.dll', 'LdrLoadDll'],
        ['ntdll.dll', 'LdrUnloadDll'],
        ['user32.dll', 'SetWindowsHookExA'],
        ['user32.dll', 'SetWindowsHookExW'],
        ['user32.dll', 'SetWinEventHook'],
        ['user32.dll', 'CallWindowProcA'],
        ['user32.dll', 'CallWindowProcW'],
        ['advapi32.dll', 'OpenSCManagerA'],
        ['advapi32.dll', 'CreateServiceA'],
        ['advapi32.dll', 'StartServiceA'],
    ];
    targets.forEach(function(t) {
        try {
            var addr = Module.findExportByName(t[0], t[1]);
            if (addr) {
                Interceptor.attach(addr, {
                    onEnter: function(args) {
                        recordAPI(t[0] + '!' + t[1], {}, Process.id, this.threadId);
                    }
                });
            }
        } catch(e) {}
    });
}

// PE + Heap patch
function patchPEB() {
    try {
        var peb = null;
        Process.enumerateThreads({
            onMatch: function(t) {
                if (t.context && t.context.peb && !peb) { peb = t.context.peb; }
            },
            onComplete: function() {}
        });
        if (!peb) return;
        var is64 = Process.pointerSize === 8;
        Memory.writeU8(peb.add(0x2), 0);
        Memory.writeU32(peb.add(is64 ? 0xBC : 0x68), 0);
        try {
            var heap = Memory.readPointer(peb.add(0x18));
            if (!heap.isNull()) {
                Memory.writeU32(heap.add(is64 ? 0x70 : 0x6C), 2);
                Memory.writeU32(heap.add(is64 ? 0x74 : 0x70), 0);
            }
        } catch(e) {}
        send({type: 'stealth', msg: 'PEB patched'});
    } catch(e) {}
}

function main() {
    patchPEB();
    hookInjectionAPIs();
    send({type: 'ready', api_graph: true});
    setTimeout(function() { patchPEB(); }, 200);
}

main();
"""

    def __init__(self, config: HBAFConfig):
        self.config = config
        self.log = logging.getLogger('HBAF-NG.Frida')
        self._session: Optional[Any] = None
        self._script: Optional[Any] = None
        self._pid: Optional[int] = None
        self._api_events: List[Dict[str, Any]] = []
        self._on_event: Optional[Callable] = None

    def set_event_callback(self, cb: Callable) -> None:
        self._on_event = cb

    def _on_message(self, message: Dict, data: Any) -> None:
        try:
            if message['type'] == 'send':
                payload = message.get('payload', {})
                msg_type = payload.get('type', '')

                if msg_type == 'api_call_graph':
                    event = payload.get('event', {})
                    self._api_events.append(event)
                    if self._on_event:
                        self._on_event(event)

                elif msg_type == 'stealth':
                    msg = payload.get('msg', '')
                    self.log.debug(f"[Frida] Stealth: {msg}")

                elif msg_type == 'ready':
                    self.log.info("Frida agent ready")

            elif message['type'] == 'error':
                self.log.error(f"[Frida] Error: {message.get('description')}")

        except Exception as e:
            self.log.error(f"Message handler: {e}")

    def spawn_and_inject(self) -> bool:
        if not HAS_FRIDA:
            self.log.error("Frida not available")
            return False
        try:
            binary = self.config.binary_path
            device = frida.get_local_device()
            pid = device.spawn(str(binary))
            self._session = device.attach(pid)
            self._pid = pid
            self._script = self._session.create_script(self.API_GRAPH_JS)
            self._script.on('message', self._on_message)
            self._script.load()
            device.resume(pid)
            self.log.info(f"Spawned PID {pid}")
            return True
        except Exception as e:
            self.log.error(f"Spawn failed: {e}")
            return False

    def attach(self, pid: int) -> bool:
        if not HAS_FRIDA:
            return False
        try:
            device = frida.get_local_device()
            self._session = device.attach(pid)
            self._pid = pid
            self._script = self._session.create_script(self.API_GRAPH_JS)
            self._script.on('message', self._on_message)
            self._script.load()
            self.log.info(f"Attached to PID {pid}")
            return True
        except Exception as e:
            self.log.error(f"Attach failed: {e}")
            return False

    def detach(self) -> None:
        if self._script:
            try:
                self._script.unload()
            except Exception:
                pass
        if self._session:
            try:
                self._session.detach()
            except Exception:
                pass
        self.log.info("Frida detached")

    def get_events(self) -> List[Dict[str, Any]]:
        return self._api_events

    def export_events(self, path: Path) -> None:
        with open(path, 'w') as f:
            json.dump(self._api_events, f, indent=2)
        self.log.info(f"API events exported: {path}")
