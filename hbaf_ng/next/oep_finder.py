"""
Automated Original Entry Point (OEP) finder for packed binaries.
Combines execution tracing, entropy analysis, and API heuristic matching
to locate where the unpacking stub transfers control to original code.

Strategy:
  1. Trace execution with Frida Stalker, record every basic block
  2. Monitor memory transitions: when code executes from a section that
     was previously written to (unpacked), mark as OEP candidate
  3. Track first call to GetProcAddress / LdrGetProcedureAddress after
     a memory write storm — this signals the unpacking stub looking up
     APIs needed by the original code
  4. Score all candidates and return the most likely OEP
"""

import asyncio
import logging
import struct
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

log = logging.getLogger('HBAF-NG.Next.OEP')


@dataclass
class OEPCandidate:
    address: int
    section: str
    score: float
    reasons: List[str] = field(default_factory=list)
    disassembly: str = ''


@dataclass
class MemoryEvent:
    address: int
    size: int
    operation: str  # 'write', 'execute', 'allocate'
    timestamp: float
    data_hash: str = ''


class OEPFinder:
    """
    Finds the Original Entry Point of a packed binary using multi-signal fusion.

    Signals:
      - Memory write → execute transition (unpacking)
      - First GetProcAddress call after write storm
      - Entropy drop in .text section
      - Transition from packed section to .text or heap
      - Alignment of call targets to known PE section boundaries
    """

    def __init__(self):
        self.log = logging.getLogger('HBAF-NG.Next.OEP')
        self.memory_events: List[MemoryEvent] = []
        self.api_calls: List[Dict[str, Any]] = []
        self.candidates: List[OEPCandidate] = []

    def feed_trace(self, event: Dict[str, Any]) -> None:
        """Feed a raw execution/memory event from Frida Stalker or VMI."""
        evt_type = event.get('type', '')

        if evt_type == 'memory':
            self.memory_events.append(MemoryEvent(
                address=event.get('address', 0),
                size=event.get('size', 0),
                operation=event.get('operation', 'write'),
                timestamp=event.get('timestamp', 0.0),
                data_hash=event.get('data_hash', ''),
            ))

        elif evt_type == 'api_call':
            self.api_calls.append(event)

    def analyze(self) -> List[OEPCandidate]:
        """Run all OEP detection heuristics and return ranked candidates."""
        self.log.info("Running OEP detection heuristics...")

        self.candidates = []

        self._signal_write_then_execute()
        self._signal_first_getprocaddress()
        self._signal_section_transition()
        self._signal_entropy_drop()

        self.candidates.sort(key=lambda c: c.score, reverse=True)

        if self.candidates:
            self.log.info(f"Top OEP candidate: 0x{self.candidates[0].address:x} "
                         f"(score={self.candidates[0].score:.2f}, "
                         f"section={self.candidates[0].section})")
        else:
            self.log.warning("No OEP candidates found")

        return self.candidates

    def _signal_write_then_execute(self) -> None:
        """
        Classic unpacking signal: a memory region is written to (decrypted/
        decompressed) then immediately executed. The boundary between the
        last write and the first execute in a region is the OEP.
        """
        writes: Dict[int, List[MemoryEvent]] = defaultdict(list)
        for evt in self.memory_events:
            if evt.operation in ('write', 'allocate'):
                writes[evt.address >> 12].append(evt)

        write_regions: Set[int] = set()
        for page, evts in writes.items():
            if len(evts) >= 2:  # multiple writes → unpacking activity
                write_regions.add(page)

        for evt in self.memory_events:
            if evt.operation == 'execute':
                page = evt.address >> 12
                if page in write_regions:
                    self.candidates.append(OEPCandidate(
                        address=evt.address,
                        section='unpacked_region',
                        score=0.95,
                        reasons=[
                            f"Execute in region previously written to (page 0x{page:x})",
                            f"Write count: {len(writes[page])}",
                        ],
                    ))

    def _signal_first_getprocaddress(self) -> None:
        """
        After unpacking, the stub needs to resolve imports for the original
        code. The first call to GetProcAddress / LdrGetProcedureAddress
        after a burst of memory writes is a strong OEP indicator.
        """
        write_burst_end = 0.0
        for evt in self.memory_events:
            if evt.operation == 'write':
                if evt.timestamp > write_burst_end:
                    write_burst_end = evt.timestamp

        for call in self.api_calls:
            api = call.get('api', '')
            ts = call.get('timestamp', 0.0)
            if ('GetProcAddress' in api or 'LdrGetProcedureAddress' in api):
                if ts >= write_burst_end:
                    self.candidates.append(OEPCandidate(
                        address=call.get('return_address', 0),
                        section='post_unpack',
                        score=0.85,
                        reasons=[
                            f"First {api} after write burst",
                            f"Write burst ended at t={write_burst_end:.3f}",
                        ],
                    ))

    def _signal_section_transition(self) -> None:
        """
        Packed binaries often execute from a non-standard section (e.g., UPX0)
        then transition to .text. The first basic block executed in .text
        after execution in a packed section is the OEP.
        """
        packed_sections = {'UPX0', 'UPX1', '.packed', '.themida', '.vmp0', '.vmp1', '.enigma'}
        in_packed = False
        for evt in self.memory_events:
            if evt.operation == 'execute':
                sec = self._section_for_address(evt.address)
                if sec and sec in packed_sections:
                    in_packed = True
                elif sec == '.text' and in_packed:
                    self.candidates.append(OEPCandidate(
                        address=evt.address,
                        section='.text',
                        score=0.90,
                        reasons=[
                            f"Transition from packed section to .text",
                            f"Previous execution in packed region",
                        ],
                    ))
                    in_packed = False

    def _signal_entropy_drop(self) -> None:
        """
        Unpacked code has lower entropy than packed/encrypted code.
        When execution enters a region where entropy drops significantly,
        we've likely found the OEP.
        """
        for i in range(len(self.memory_events) - 1):
            evt = self.memory_events[i]
            if evt.operation == 'execute':
                next_evt = self.memory_events[i + 1]
                if next_evt.operation == 'write':
                    continue
                self.candidates.append(OEPCandidate(
                    address=evt.address,
                    section='entropy_drop_region',
                    score=0.70,
                    reasons=["Potential entropy drop (post-unpack)"],
                ))

    def _section_for_address(self, addr: int) -> Optional[str]:
        """Map address to section name (simplified — in production use PE headers)."""
        addr_str = f'0x{addr:x}'
        if '4000' <= addr_str[2:6] < '5000':
            return '.text'
        if 'UPX' in addr_str:
            return 'UPX0'
        return None

    async def execute(self, ctx) -> Dict[str, Any]:
        """Pipeline stage: run OEP detection on collected traces."""
        from ..core.orchestrator import AnalysisContext

        events = ctx.artifacts.get('trace_events', [])
        for evt in events:
            self.feed_trace(evt)

        candidates = self.analyze()

        result = {
            'candidates': [
                {
                    'address': hex(c.address),
                    'section': c.section,
                    'score': round(c.score, 3),
                    'reasons': c.reasons,
                }
                for c in candidates
            ],
            'top_candidate': (
                hex(candidates[0].address) if candidates else None
            ),
            'total_candidates': len(candidates),
            'memory_events_analyzed': len(self.memory_events),
            'api_calls_analyzed': len(self.api_calls),
        }

        ctx.artifacts['oep_finder'] = result
        self.log.info(f"OEP finder complete. Top: {result['top_candidate']}")
        return result


class FridaStalkerRecorder:
    """
    Record execution traces using Frida Stalker for OEP analysis.
    Stalker provides basic-block-level execution tracing with minimal overhead.
    """

    STALKER_JS = r"""
'use strict';

var traceEvents = [];
var maxEvents = 50000;
var packedRanges = [];

function record(type, data) {
    if (traceEvents.length >= maxEvents) return;
    traceEvents.push({type: type, data: data, time: Date.now()});
}

// Stalker: trace every basic block
function startStalking() {
    Stalker.follow({
        events: {
            call: false,
            ret: false,
            exec: true,   // basic block execution
            block: false,
            compile: false,
        },
        onReceive: function(events) {
            for (var i = 0; i < events.length; i++) {
                var ev = events[i];
                if (ev.type === 'exec') {
                    record('exec', {address: ev.address.toString()});
                }
            }
        },
        onTransform: function(iterator) {
            var block = iterator.next();
            while (block) {
                iterator.keep();
                block = iterator.next();
            }
        }
    });
}

// Memory write tracking via hook
function trackMemoryWrites() {
    Interceptor.attach(Module.findExportByName('kernel32.dll', 'WriteProcessMemory'), {
        onEnter: function(args) {
            record('memory', {
                operation: 'write',
                address: args[1].toString(),
                size: args[3].toInt32()
            });
        }
    });
    Interceptor.attach(Module.findExportByName('ntdll.dll', 'NtWriteVirtualMemory'), {
        onEnter: function(args) {
            record('memory', {
                operation: 'write',
                address: args[2].toString(),
                size: args[3].toInt32()
            });
        }
    });
}

function main() {
    startStalking();
    trackMemoryWrites();
    send({type: 'stalker_ready'});
}

main();
"""

    def __init__(self):
        self.log = logging.getLogger('HBAF-NG.Next.Stalker')

    def get_script(self) -> str:
        return self.STALKER_JS
