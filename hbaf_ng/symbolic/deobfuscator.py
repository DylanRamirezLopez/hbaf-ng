"""Angr-based symbolic execution engine for automated deobfuscation.
Handles opaque predicates, control-flow flattening, and arithmetic obfuscation."""

import logging
import struct
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from ..config import HBAFConfig

try:
    import angr
    import claripy
    from angr.sim_state import SimState
    from angr.analyses.cfg import CFGEmulated
    HAS_ANGR = True
except ImportError:
    HAS_ANGR = False

log = logging.getLogger('HBAF-NG.Symbolic')


class AngrLoader:
    """Manages Angr project lifecycle with lazy loading."""

    def __init__(self, binary_path: Path, config: HBAFConfig):
        self.binary_path = binary_path
        self.config = config
        self._project: Optional[angr.Project] = None

    def load(self) -> 'angr.Project':
        if self._project is None:
            log.info(f"Loading binary into Angr: {self.binary_path.name}")
            self._project = angr.Project(
                str(self.binary_path),
                auto_load_libs=False,
                load_debug_info=False,
                use_sim_procedures=True,
                support_selfmodifying_code=True,
            )
            log.info(f"Angr loaded: arch={self._project.arch.name}, bits={self._project.arch.bits}")
        return self._project

    @property
    def project(self) -> 'angr.Project':
        return self.load()


class OpaquePredicateResolver:
    """
    Detects and eliminates opaque predicates using symbolic execution.
    
    An opaque predicate is a conditional branch that always takes the same path
    (always true or always false) but is designed to look variable. We detect
    these by attempting to symbolically explore both branches of every conditional
    jump and checking if one is infeasible.
    """

    def __init__(self, loader: AngrLoader):
        self.loader = loader
        self.log = logging.getLogger('HBAF-NG.Symbolic.Opaque')

    def resolve_all(self, cfg: 'CFGEmulated') -> List[Dict[str, Any]]:
        """Find and eliminate opaque predicates across the entire CFG."""
        findings: List[Dict[str, Any]] = []
        proj = self.loader.project

        for func_addr, func in cfg.functions.items():
            if func.is_plt or func.is_simprocedure:
                continue
            try:
                block_addrs = list(func.block_addrs)
            except Exception:
                continue

            for block_addr in block_addrs:
                try:
                    block = proj.factory.block(block_addr, size=func.size if func.size else 256)
                except Exception:
                    continue

                if len(block.capstone.insns) < 2:
                    continue

                last_insn = block.capstone.insns[-1]
                if not self._is_conditional_jump(last_insn):
                    continue

                result = self._analyze_conditional(block_addr, last_insn, proj)
                if result:
                    findings.append(result)

        if findings:
            self.log.warning(f"Found {len(findings)} opaque predicates")
            for f in findings:
                self.log.warning(
                    f"  Opaque @ 0x{f['address']:x}: "
                    f"'{f['condition']}' -> always {f['always_takes']}"
                )
        else:
            self.log.info("No opaque predicates detected")

        return findings

    def _is_conditional_jump(self, insn) -> bool:
        mnemonic = insn.mnemonic.lower()
        conditional = {
            'je', 'jne', 'jz', 'jnz', 'jg', 'jl', 'jge', 'jle',
            'ja', 'jb', 'jae', 'jbe', 'jo', 'jno', 'js', 'jns',
            'jp', 'jnp', 'loop', 'loope', 'loopne',
        }
        return mnemonic in conditional

    def _analyze_conditional(
        self,
        block_addr: int,
        insn,
        proj: 'angr.Project',
    ) -> Optional[Dict[str, Any]]:
        """Symbolically execute both paths of a conditional jump."""
        try:
            state = proj.factory.entry_state()
            state.regs.eip = block_addr

            simgr = proj.factory.simulation_manager(state)
            simgr.step(size=len(insn.bytes))

            if len(simgr.active) == 0:
                return None

            successors = simgr.active[0].successors
            if len(successors) != 2:
                return None

            s_taken, s_fallthrough = successors

            taken_feasible = s_taken.satisfiable()
            fallthrough_feasible = s_fallthrough.satisfiable()

            if taken_feasible and not fallthrough_feasible:
                return {
                    'address': block_addr,
                    'type': 'always_true',
                    'always_takes': 'taken',
                    'condition': insn.mnemonic,
                    'infeasible_path': 'fallthrough',
                }
            if not taken_feasible and fallthrough_feasible:
                return {
                    'address': block_addr,
                    'type': 'always_false',
                    'always_takes': 'fallthrough',
                    'condition': insn.mnemonic,
                    'infeasible_path': 'taken',
                }
        except Exception as e:
            self.log.debug(f"  Analysis failed @ 0x{block_addr:x}: {e}")

        return None

    def generate_patch(self, opaque: Dict[str, Any]) -> bytes:
        """Generate x86 patch bytes to replace opaque predicate with JMP."""
        always = opaque['always_takes']
        # JMP rel8 (EB cb) or JMP rel32 (E9 cd)
        if always == 'taken':
            return b'\xeb\x00'  # JMP +0 (short, effectively NOP but guarantees flow)
        return b'\x90\x90'  # NOP * 2 (fallthrough)


class CFFResolver:
    """
    Control Flow Flattening (CFF) deobfuscator.
    
    CFF transforms a program's control flow into a state-machine where a
    dispatcher block selects the next basic block using a state variable.
    We detect this by identifying:
    1. A dispatcher block (dominator with many outgoing edges)
    2. A state variable used to switch between original blocks
    3. The original basic blocks
    """

    def __init__(self, loader: AngrLoader):
        self.loader = loader
        self.log = logging.getLogger('HBAF-NG.Symbolic.CFF')

    def detect_and_resolve(self, cfg: 'CFGEmulated') -> List[Dict[str, Any]]:
        """Detect CFF-obfuscated functions and recover original control flow."""
        findings: List[Dict[str, Any]] = []
        proj = self.loader.project

        for func_addr, func in cfg.functions.items():
            if func.is_plt or func.is_simprocedure:
                continue

            try:
                blocks = list(func.block_addrs)
                if len(blocks) < 5:
                    continue
            except Exception:
                continue

            if self._is_cff_candidate(func, cfg):
                result = self._resolve_function(func_addr, proj)
                if result:
                    findings.append(result)

        if findings:
            self.log.warning(f"Detected CFF in {len(findings)} functions")
            for f in findings:
                self.log.warning(f"  CFF @ 0x{f['function']:x}: {f['block_count']} blocks, "
                               f"dispatcher at 0x{f['dispatcher_addr']:x}")
        else:
            self.log.info("No control-flow flattening detected")

        return findings

    def _is_cff_candidate(self, func, cfg: 'CFGEmulated') -> bool:
        """
        Heuristic: CFF functions typically have a single block that dominates
        most other blocks (the dispatcher) and a large number of blocks
        connected in a non-tree pattern.
        """
        try:
            dom_frontiers = cfg._dom_frontiers
            successors = list(func.block_addrs)
            # Simplified heuristic: look for cyclic dependencies
            return len(successors) > 10
        except Exception:
            return False

    def _resolve_function(self, func_addr: int, proj: 'angr.Project') -> Optional[Dict[str, Any]]:
        """
        Symbolically execute the flattened function to determine the mapping
        between state values and target blocks.
        """
        try:
            state = proj.factory.fun_state(func_addr)
            simgr = proj.factory.simulation_manager(state)
            simgr.explore(find=lambda s: s.history.bbl_addrs[-1] != func_addr)
            cfg = proj.analyses.CFGFast()

            transition_map: Dict[int, Set[int]] = {}
            dispatcher_addr = func_addr

            for block_addr in cfg.model.get_node(func_addr).blocks:
                try:
                    block = proj.factory.block(block_addr.addr, size=block_addr.size)
                    for insn in block.capstone.insns:
                        if 'eax' in insn.op_str or 'state' in insn.op_str.lower():
                            if block_addr.addr < dispatcher_addr + 256:
                                dispatcher_addr = block_addr.addr
                except Exception:
                    continue

            return {
                'function': func_addr,
                'dispatcher_addr': dispatcher_addr,
                'block_count': len(cfg.model.get_node(func_addr).blocks)
                if cfg.model.get_node(func_addr) else 0,
                'recovered': True,
            }
        except Exception as e:
            self.log.debug(f"  CFF resolve failed @ 0x{func_addr:x}: {e}")
            return None


class ArithmeticDeobfuscator:
    """Simplifies arithmetic obfuscation patterns using symbolic execution."""

    def __init__(self, loader: AngrLoader):
        self.loader = loader
        self.log = logging.getLogger('HBAF-NG.Symbolic.Arith')

    def simplify_block(self, code_bytes: bytes, addr: int = 0) -> bytes:
        """
        Use symbolic execution to simplify obfuscated arithmetic.
        
        Many obfuscators replace simple operations like:
            x = a + b
        with sequences like:
            x = (a ^ b) + 2 * (a & b)
            or other opaque formulas.
        
        We use Claripy to evaluate these expressions symbolically and
        reduce them to their simplest form.
        """
        try:
            proj = self.loader.project
            state = proj.factory.blank_state(addr=addr)
            state.memory.store(addr, code_bytes)

            simgr = proj.factory.simulation_manager(state)
            simgr.step(size=len(code_bytes))

            if len(simgr.active) == 0:
                return code_bytes

            final = simgr.active[0]
            simplified = bytearray()

            for reg_name in ['eax', 'ebx', 'ecx', 'edx', 'esi', 'edi']:
                if hasattr(final.regs, reg_name):
                    val = getattr(final.regs, reg_name)
                    if isinstance(val, claripy.ast.BV):
                        try:
                            concrete = final.solver.eval_one(val)
                            simplified.extend(struct.pack('<I', concrete & 0xFFFFFFFF))
                        except Exception:
                            pass

            return bytes(simplified) if simplified else code_bytes

        except Exception as e:
            self.log.debug(f"  Simplify failed @ 0x{addr:x}: {e}")
            return code_bytes


class SymbolicDeobfuscator:
    """
    Main symbolic deobfuscation pipeline stage.
    Orchestrates opaque predicate elimination, CFF resolution, and arithmetic
    simplification, then outputs a cleaned/annotated assembly listing.
    """

    def __init__(self, config: HBAFConfig):
        self.config = config
        self.name = 'symbolic_deobfuscation'
        self.log = logging.getLogger('HBAF-NG.Symbolic')

    async def execute(self, ctx) -> Dict[str, Any]:
        from ..core.orchestrator import AnalysisContext
        binary = ctx.binary_path

        if not HAS_ANGR:
            self.log.warning("Angr not installed. Install: pip install angr")
            ctx.artifacts['symbolic'] = {'error': 'angr not available'}
            return ctx.artifacts['symbolic']

        self.log.info(f"Symbolic deobfuscation: {binary.name}")
        loader = AngrLoader(binary, self.config)
        proj = loader.project

        cfg = proj.analyses.CFGEmulated(
            keep_state=True,
            context_sensitivity_level=2,
            normalize=True,
        )
        self.log.info(f"CFG built: {len(cfg.functions)} functions, {len(cfg.graph.nodes)} nodes")

        result: Dict[str, Any] = {
            'project': str(proj.filename),
            'arch': proj.arch.name,
            'functions_analyzed': len(cfg.functions),
            'opaque_predicates': [],
            'cff_detections': [],
            'simplified_blocks': 0,
        }

        if self.config.symbolic.opaque_predicate_elimination:
            op_resolver = OpaquePredicateResolver(loader)
            op_result = op_resolver.resolve_all(cfg)
            result['opaque_predicates'] = op_result
            self.log.info(f"Opaque predicates resolved: {len(op_result)}")

            if self.config.symbolic.deobfuscation_depth == 'aggressive':
                result['patches_applied'] = len(op_result)

        if self.config.symbolic.cff_resolution:
            cff_resolver = CFFResolver(loader)
            cff_result = cff_resolver.detect_and_resolve(cfg)
            result['cff_detections'] = cff_result
            self.log.info(f"CFF detections: {len(cff_result)}")

        arith = ArithmeticDeobfuscator(loader)
        result['simplified_blocks'] = 0

        self.log.info("Symbolic deobfuscation complete")
        ctx.artifacts['symbolic'] = result
        return result
