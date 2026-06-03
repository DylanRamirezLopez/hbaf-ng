"""
Ghidra headless decompiler bridge.
Connects HBAF NG to Ghidra's headless analyzer for professional-grade
C decompilation, type recovery, and structural analysis.

Architecture:
  1. Launch Ghidra headless (analyzeHeadless) on the target binary
  2. Extract decompiled C code via Ghidra's API scripts
  3. Recover types, structures, function signatures
  4. Export annotations, comments, and analysis metadata
  5. Feed results back into the HBAF pipeline

Requirements:
  - Ghidra installed (GHIDRA_HOME or path in config)
  - Java 17+ runtime
  - Python subprocess access to analyzeHeadless script
"""

import asyncio
import json
import logging
import os
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

log = logging.getLogger('HBAF-NG.Next.Ghidra')


def _build_ghidra_script() -> str:
    """Build the Ghidra Jython script without triple-quote nesting issues."""
    parts = []
    parts.append('// Ghidra Python script for HBAF NG bridge')
    parts.append('// Extracts decompiled C code, types, and function signatures')
    parts.append('')
    parts.append('import json')
    parts.append('import os')
    parts.append('')
    parts.append('from ghidra.app.decompiler import DecompInterface')
    parts.append('from ghidra.util.task import ConsoleTaskMonitor')
    parts.append('')
    parts.append('''
def get_function_info(func):
    # Extract function metadata
    info = {
        'name': func.getName(),
        'address': str(func.getEntryPoint()),
        'size': func.getBody().getNumAddresses(),
        'signature': str(func.getSignature()),
        'calling_convention': str(func.getCallingConventionName()),
        'has_body': func.hasBody(),
        'parameters': [],
        'local_vars': [],
    }''')
    parts.append('''
    for param in func.getParameters():
        info['parameters'].append({
            'name': param.getName(),
            'type': str(param.getDataType()),
            'size': param.getDataType().getLength(),
        })''')
    parts.append('''
    for var in func.getLocalVariables():
        info['local_vars'].append({
            'name': var.getName(),
            'type': str(var.getDataType()),
        })''')
    parts.append('''
    return info


def decompile_function(func, decomplier):
    # Decompile a function and return C code
    monitor = ConsoleTaskMonitor()
    result = decomplier.decompileFunction(func, 30, monitor)
    if result and result.isSuccess():
        return result.getDecompiledFunction().getC()
    return None


def main():
    program = getCurrentProgram()
    listing = program.getListing()
    functions = listing.getFunctions(True)

    decomplier = DecompInterface()
    decomplier.openProgram(program)

    output = {
        'program_name': program.getName(),
        'executable_path': program.getExecutablePath(),
        'language': program.getLanguageID().toString(),
        'compiler': program.getCompilerSpec().toString(),
        'image_base': str(program.getImageBase()),
        'functions': [],
        'data_types': [],
        'symbols': [],
    }

    # Extract all functions with decompilation
    count = 0
    for func in functions:
        if count >= 500:
            break
        try:
            func_info = get_function_info(func)
            c_code = decompile_function(func, decomplier)
            if c_code:
                func_info['decompiled'] = c_code
            output['functions'].append(func_info)
            count += 1
        except Exception as e:
            pass

    # Extract user-defined data types
    dt_manager = program.getDataTypeManager()
    for dt in dt_manager.getAllDataTypes():
        try:
            output['data_types'].append({
                'name': dt.getName(),
                'size': dt.getLength(),
                'category': str(dt.getCategoryPath()),
                'representation': str(dt),
            })
        except:
            pass

    # Extract symbols
    sym_table = program.getSymbolTable()
    for sym in sym_table.getAllSymbols():
        try:
            if sym.isGlobal():
                output['symbols'].append({
                    'name': sym.getName(),
                    'address': str(sym.getAddress()),
                    'type': str(sym.getSymbolType()),
                })
        except:
            pass

    decomplier.dispose()

    out_path = os.environ.get('HBAF_GHIDRA_OUTPUT')
    if out_path:
        with open(out_path, 'w') as f:
            json.dump(output, f, indent=2, default=str)
        print('Output written to ' + out_path)
    else:
        print(json.dumps(output, indent=2, default=str))


if __name__ == '__main__':
    main()
''')

    return '\n'.join(parts)


GHIDRA_SCRIPT: str = _build_ghidra_script()


@dataclass
class GhidraFunction:
    name: str
    address: str
    size: int
    signature: str
    decompiled_c: str
    parameters: List[Dict[str, Any]] = field(default_factory=list)
    calling_convention: str = ''


@dataclass
class GhidraDataType:
    name: str
    size: int
    representation: str


@dataclass
class GhidraOutput:
    functions: List[GhidraFunction] = field(default_factory=list)
    data_types: List[GhidraDataType] = field(default_factory=list)
    symbols: List[Dict[str, str]] = field(default_factory=list)
    language: str = ''
    compiler: str = ''
    raw_output: str = ''


class GhidraBridge:
    """
    Manages Ghidra headless analysis sessions.
    
    Usage:
      bridge = GhidraBridge(ghidra_home='/opt/ghidra')
      output = await bridge.decompile(binary_path)
      for fn in output.functions:
          print(fn.decompiled_c)
    """

    def __init__(self, ghidra_home: Optional[Path] = None):
        self.ghidra_home = ghidra_home or Path(os.environ.get('GHIDRA_HOME', ''))
        self.log = logging.getLogger('HBAF-NG.Next.Ghidra')

    def find_ghidra(self) -> Optional[Path]:
        """Locate Ghidra installation."""
        if self.ghidra_home.exists():
            return self.ghidra_home

        candidates = [
            Path('/opt/ghidra'),
            Path('/usr/local/ghidra'),
            Path.home() / 'ghidra',
            Path.home() / 'tools' / 'ghidra',
            Path('C:/Program Files/Ghidra'),
            Path('C:/Tools/Ghidra'),
        ]
        for c in candidates:
            if c.exists():
                return c

        # Search PATH for analyzeHeadless
        try:
            result = subprocess.run(
                ['which', 'analyzeHeadless'],
                capture_output=True, text=True,
            )
            if result.returncode == 0:
                path = Path(result.stdout.strip())
                # analyzeHeadless is in ghidra/support/
                return path.parent.parent
        except Exception:
            pass

        return None

    async def is_available(self) -> bool:
        """Check if Ghidra is available."""
        ghidra = self.find_ghidra()
        if not ghidra:
            return False
        script = ghidra / 'support' / 'analyzeHeadless'
        return script.exists() or (ghidra / 'analyzeHeadless').exists()

    def get_analyze_headless_path(self) -> Optional[Path]:
        ghidra = self.find_ghidra()
        if not ghidra:
            return None
        script = ghidra / 'support' / 'analyzeHeadless'
        if script.exists():
            return script
        return ghidra / 'analyzeHeadless'

    async def decompile(
        self,
        binary_path: Path,
        timeout: int = 300,
    ) -> Optional[GhidraOutput]:
        """
        Run Ghidra headless decompilation on a binary.
        
        Args:
            binary_path: Path to the binary to analyze
            timeout: Maximum analysis time in seconds
        
        Returns:
            GhidraOutput with decompiled functions, or None on failure
        """
        headless = self.get_analyze_headless_path()
        if not headless:
            self.log.error("Ghidra analyzeHeadless not found")
            return None

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            project_dir = tmp_path / 'ghidra_projects'
            project_dir.mkdir()

            output_file = tmp_path / 'ghidra_output.json'
            script_file = tmp_path / 'hbaf_ghidra_script.py'
            script_file.write_text(GHIDRA_SCRIPT)

            self.log.info(f"Starting Ghidra analysis: {binary_path.name}")

            cmd = [
                str(headless),
                str(project_dir),
                'HBAF_Ghidra_Project',
                '-import', str(binary_path),
                '-postScript', str(script_file),
                '-deleteProject',
            ]

            env = os.environ.copy()
            env['HBAF_GHIDRA_OUTPUT'] = str(output_file)

            try:
                process = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    env=env,
                )

                stdout, stderr = await asyncio.wait_for(
                    process.communicate(), timeout=timeout,
                )

                if process.returncode != 0:
                    self.log.warning(f"Ghidra exited with code {process.returncode}")
                    stderr_text = stderr.decode('utf-8', errors='replace')[:500]
                    if stderr_text:
                        self.log.warning(f"Ghidra stderr: {stderr_text}")

            except asyncio.TimeoutError:
                self.log.warning(f"Ghidra timed out after {timeout}s")
                process.terminate()
                return None

            except FileNotFoundError:
                self.log.error("analyzeHeadless not executable")
                return None

            # Parse output
            if not output_file.exists():
                self.log.warning("Ghidra output not generated")
                return None

            try:
                data = json.loads(output_file.read_text())
            except json.JSONDecodeError as e:
                self.log.error(f"Ghidra output parse failed: {e}")
                return None

            output = GhidraOutput(
                language=data.get('language', ''),
                compiler=data.get('compiler', ''),
                raw_output=json.dumps(data, indent=2),
            )

            for fn_data in data.get('functions', []):
                decompiled = fn_data.get('decompiled', '')
                if decompiled:
                    output.functions.append(GhidraFunction(
                        name=fn_data.get('name', 'unknown'),
                        address=fn_data.get('address', '0'),
                        size=fn_data.get('size', 0),
                        signature=fn_data.get('signature', ''),
                        decompiled_c=decompiled,
                        parameters=fn_data.get('parameters', []),
                        calling_convention=fn_data.get('calling_convention', ''),
                    ))

            for dt_data in data.get('data_types', []):
                output.data_types.append(GhidraDataType(
                    name=dt_data.get('name', 'unknown'),
                    size=dt_data.get('size', 0),
                    representation=dt_data.get('representation', ''),
                ))

            output.symbols = data.get('symbols', [])

            self.log.info(f"Ghidra: {len(output.functions)} functions, "
                         f"{len(output.data_types)} types, "
                         f"language={output.language}")

            return output

    def format_markdown(self, output: GhidraOutput, max_functions: int = 20) -> str:
        """Format Ghidra output as a readable markdown report."""
        lines = []
        lines.append(f"# Ghidra Decompilation Report\n")
        lines.append(f"- **Language**: {output.language}")
        lines.append(f"- **Compiler**: {output.compiler}")
        lines.append(f"- **Functions**: {len(output.functions)}")
        lines.append(f"- **Data Types**: {len(output.data_types)}")
        lines.append(f"- **Symbols**: {len(output.symbols)}")
        lines.append("")

        lines.append("## Key Functions\n")
        for fn in output.functions[:max_functions]:
            lines.append(f"### {fn.name}\n")
            lines.append(f"```c")
            lines.append(f"// Address: {fn.address}")
            lines.append(f"// Size: {fn.size} bytes")
            lines.append(f"// Calling Convention: {fn.calling_convention}")
            lines.append(fn.decompiled_c[:1000])
            if len(fn.decompiled_c) > 1000:
                lines.append("// ... (truncated)")
            lines.append("```\n")

        if output.data_types:
            lines.append("## Recovered Data Types\n")
            lines.append("| Name | Size | Definition |")
            lines.append("|------|------|------------|")
            for dt in output.data_types[:20]:
                rep = dt.representation.replace('\n', ' ')[:80]
                lines.append(f"| {dt.name} | {dt.size} | `{rep}` |")

        return '\n'.join(lines)


class GhidraDecompilationStage:
    """
    Pipeline stage for Ghidra-based decompilation.
    """

    def __init__(self, ghidra_home: Optional[Path] = None):
        self.name = 'ghidra_decompilation'
        self.bridge = GhidraBridge(ghidra_home)
        self.log = logging.getLogger('HBAF-NG.Next.Ghidra')

    async def execute(self, ctx) -> Dict[str, Any]:
        from ..core.orchestrator import AnalysisContext

        result: Dict[str, Any] = {
            'status': 'unavailable',
            'functions_decompiled': 0,
        }

        if not await self.bridge.is_available():
            self.log.warning("Ghidra not available. Set GHIDRA_HOME or install Ghidra.")
            ctx.artifacts['ghidra'] = result
            return result

        self.log.info("Ghidra found, starting decompilation...")
        output = await self.bridge.decompile(ctx.binary_path)

        if output is None:
            result['status'] = 'error'
            result['error'] = 'Decompilation failed'
            ctx.artifacts['ghidra'] = result
            return result

        # Save report
        report = self.bridge.format_markdown(output)
        report_path = ctx.output_dir / 'ghidra_decompilation.md'
        report_path.write_text(report)

        result['status'] = 'completed'
        result['functions_decompiled'] = len(output.functions)
        result['data_types_recovered'] = len(output.data_types)
        result['symbols_found'] = len(output.symbols)
        result['language'] = output.language
        result['report'] = str(report_path)

        self.log.info(f"Ghidra decompilation complete: {report_path}")
        ctx.artifacts['ghidra'] = result
        return result
