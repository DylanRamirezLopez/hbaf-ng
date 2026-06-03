"""Advanced IAT rebuilding and PE reconstruction using LIEF.
Transforms dumped/packed binaries into functional, self-contained PE files."""

import hashlib
import logging
import struct
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ..config import HBAFConfig

try:
    import lief
    HAS_LIEF = True
except ImportError:
    HAS_LIEF = False

log = logging.getLogger('HBAF-NG.IATRebuilder')


class IATRebuilder:
    """
    Reconstructs destroyed import tables in dumped/packed binaries.
    
    After a packed binary is dumped, the original IAT is often invalid.
    This class uses:
    1. Heuristic scanning of call sites to discover API dependencies
    2. LIEF to inject a new import table
    3. A built-in API schema database for unresolved address matching
    """

    KNOWN_SYSTEM_DLLS: Dict[str, List[str]] = {
        'kernel32.dll': [
            'VirtualAlloc', 'VirtualAllocEx', 'VirtualFree', 'VirtualFreeEx',
            'VirtualProtect', 'VirtualProtectEx', 'VirtualQuery', 'VirtualQueryEx',
            'WriteProcessMemory', 'ReadProcessMemory',
            'CreateRemoteThread', 'CreateThread', 'CreateProcess',
            'LoadLibraryA', 'LoadLibraryW', 'LoadLibraryExA', 'LoadLibraryExW',
            'GetProcAddress', 'FreeLibrary', 'FreeLibraryAndExitThread',
            'GetModuleHandleA', 'GetModuleHandleW',
            'HeapAlloc', 'HeapFree', 'HeapReAlloc', 'HeapCreate',
            'CreateFileA', 'CreateFileW', 'ReadFile', 'WriteFile',
            'GetSystemTime', 'GetTickCount', 'QueryPerformanceCounter',
            'IsDebuggerPresent', 'CheckRemoteDebuggerPresent',
            'TerminateProcess', 'ExitProcess', 'GetLastError',
            'SetUnhandledExceptionFilter', 'UnhandledExceptionFilter',
            'FlushInstructionCache', 'GetStartupInfoA',
            'GetCommandLineA', 'GetCommandLineW',
            'GetVersion', 'GetVersionExA', 'GetVersionExW',
            'lstrlenA', 'lstrlenW', 'lstrcmpA', 'lstrcmpW',
        ],
        'ntdll.dll': [
            'NtQueryInformationProcess', 'NtSetInformationThread',
            'NtClose', 'NtOpenProcess', 'NtCreateThreadEx',
            'NtAllocateVirtualMemory', 'NtFreeVirtualMemory',
            'NtProtectVirtualMemory', 'NtWriteVirtualMemory',
            'NtReadVirtualMemory', 'NtQuerySystemInformation',
            'NtUnmapViewOfSection', 'NtResumeThread',
            'RtlAllocateHeap', 'RtlFreeHeap', 'RtlZeroMemory',
            'RtlMoveMemory', 'RtlCompareMemory', 'RtlFillMemory',
            'LdrLoadDll', 'LdrUnloadDll', 'LdrGetProcedureAddress',
            'LdrGetDllHandle', 'LdrRegisterDllNotification',
            'DbgBreakPoint', 'DbgPrint', 'DbgPrompt',
            'ZwQueryInformationProcess', 'ZwSetInformationThread',
            'ZwClose', 'ZwOpenProcess',
        ],
        'user32.dll': [
            'MessageBoxA', 'MessageBoxW', 'MessageBoxExA', 'MessageBoxExW',
            'CreateWindowExA', 'CreateWindowExW', 'DestroyWindow',
            'GetMessageA', 'GetMessageW', 'DispatchMessageA', 'DispatchMessageW',
            'TranslateMessage', 'PeekMessageA', 'PeekMessageW',
            'SetWindowsHookExA', 'SetWindowsHookExW', 'CallNextHookEx',
            'GetAsyncKeyState', 'GetKeyState', 'MapVirtualKeyA', 'MapVirtualKeyW',
            'ShowWindow', 'UpdateWindow', 'GetDC', 'ReleaseDC',
            'BeginPaint', 'EndPaint', 'InvalidateRect',
            'RegisterClassA', 'RegisterClassW', 'RegisterClassExA', 'RegisterClassExW',
            'DefWindowProcA', 'DefWindowProcW', 'PostQuitMessage',
        ],
        'advapi32.dll': [
            'RegOpenKeyExA', 'RegOpenKeyExW', 'RegQueryValueExA', 'RegQueryValueExW',
            'RegCloseKey', 'RegCreateKeyExA', 'RegCreateKeyExW',
            'CryptAcquireContextA', 'CryptAcquireContextW',
            'CryptCreateHash', 'CryptHashData', 'CryptDeriveKey',
            'CryptEncrypt', 'CryptDecrypt', 'CryptDestroyHash',
            'OpenSCManagerA', 'OpenSCManagerW', 'CreateServiceA', 'CreateServiceW',
            'StartServiceA', 'StartServiceW', 'ControlService',
        ],
        'ws2_32.dll': [
            'socket', 'bind', 'listen', 'accept', 'connect',
            'send', 'recv', 'WSASocketA', 'WSASocketW',
            'WSAStartup', 'WSACleanup', 'WSASend', 'WSARecv',
            'ioctlsocket', 'closesocket', 'shutdown',
            'gethostbyname', 'gethostbyaddr', 'getaddrinfo',
            'htons', 'htonl', 'ntohs', 'ntohl',
        ],
        'wininet.dll': [
            'InternetOpenA', 'InternetOpenW', 'InternetConnectA', 'InternetConnectW',
            'InternetOpenUrlA', 'InternetOpenUrlW',
            'HttpOpenRequestA', 'HttpOpenRequestW', 'HttpSendRequestA', 'HttpSendRequestW',
            'HttpQueryInfoA', 'HttpQueryInfoW',
            'InternetReadFile', 'InternetWriteFile', 'InternetCloseHandle',
        ],
        'comctl32.dll': ['CreateWindowExA', 'CreateWindowExW', 'InitCommonControls'],
        'gdi32.dll': [
            'CreateCompatibleDC', 'CreateCompatibleBitmap', 'SelectObject',
            'BitBlt', 'StretchBlt', 'TextOutA', 'TextOutW',
            'GetStockObject', 'DeleteDC', 'DeleteObject',
            'GetPixel', 'SetPixel', 'MoveToEx', 'LineTo',
            'CreateFontA', 'CreateFontW', 'SelectObject',
        ],
        'shell32.dll': [
            'ShellExecuteA', 'ShellExecuteW', 'ShellExecuteExA', 'ShellExecuteExW',
            'SHGetSpecialFolderPathA', 'SHGetSpecialFolderPathW',
            'SHGetFileInfoA', 'SHGetFileInfoW',
        ],
        'ole32.dll': [
            'CoInitializeEx', 'CoInitialize', 'CoUninitialize',
            'CoCreateInstance', 'CoCreateGuid',
        ],
        'iphlpapi.dll': [
            'GetAdaptersInfo', 'GetAdaptersAddresses',
            'GetIpAddrTable', 'GetNetworkParams',
        ],
    }

    def __init__(self, config: HBAFConfig):
        self.config = config
        self.name = 'iat_rebuilding'
        self.log = logging.getLogger('HBAF-NG.IATRebuilder')

    async def execute(self, ctx) -> Dict[str, Any]:
        from ..core.orchestrator import AnalysisContext
        binary = ctx.binary_path

        if not HAS_LIEF:
            self.log.warning("LIEF not available. Cannot rebuild IAT.")
            return {'error': 'LIEF not available'}

        self.log.info(f"Rebuilding IAT: {binary.name}")

        try:
            pe = lief.parse(str(binary))
            if pe is None:
                return {'error': 'LIEF parse failed'}
        except Exception as e:
            return {'error': f'Parse failed: {e}'}

        result: Dict[str, Any] = {
            'input': str(binary),
            'original_imports': {},
            'reconstructed_imports': {},
            'call_sites_discovered': 0,
            'imports_resolved': 0,
            'imports_unresolved': 0,
            'output_pe': None,
        }

        if isinstance(pe, lief.PE.Binary):
            imports_before = {}
            if pe.imports:
                for imp in pe.imports:
                    imports_before[imp.name] = [e.name for e in imp.entries if e.name]
            result['original_imports'] = imports_before

            if imports_before:
                self.log.info(f"Original IAT has {sum(len(v) for v in imports_before.values())} imports")
                result['imports_resolved'] = sum(len(v) for v in imports_before.values())
                result['reconstructed_imports'] = imports_before
                result['output_pe'] = str(binary)
                ctx.artifacts['iat_rebuild'] = result
                return result

            self.log.info("IAT is empty or damaged. Scanning for call sites...")
            call_sites = self._scan_call_sites(pe)
            result['call_sites_discovered'] = len(call_sites)
            self.log.info(f"Found {len(call_sites)} potential call sites")

            resolved = self._resolve_imports(pe, call_sites)
            result['imports_resolved'] = len(resolved)
            result['reconstructed_imports'] = self._group_by_dll(resolved)

            if resolved and self.config.iat.output_working_pe:
                output_path = self._write_reconstructed_pe(pe, resolved, binary)
                if output_path:
                    result['output_pe'] = str(output_path)
                    self.log.info(f"Reconstructed PE written: {output_path}")

            unresolved = len(call_sites) - len(resolved)
            result['imports_unresolved'] = max(0, unresolved)
            if unresolved:
                self.log.warning(f"Unresolved call sites: {unresolved}")

        ctx.artifacts['iat_rebuild'] = result
        return result

    def _scan_call_sites(self, pe: 'lief.PE.Binary') -> List[Dict[str, Any]]:
        """Scan .text section for indirect call/jump patterns that likely import APIs."""
        call_sites: List[Dict[str, Any]] = []
        text_section = None
        for s in pe.sections:
            if 'text' in s.name.lower() and s.content:
                text_section = s
                break

        if text_section is None:
            self.log.warning("No .text section found")
            return call_sites

        code = text_section.content
        section_va = pe.optional_header.imagebase + text_section.virtual_address

        i = 0
        while i < len(code) - 5:
            # FF 15 xx xx xx xx = CALL [RVA] (indirect call)
            if code[i] == 0xFF and code[i + 1] == 0x15:
                target_rva = struct.unpack_from('<I', code, i + 2)[0]
                call_sites.append({
                    'offset': i,
                    'va': section_va + i,
                    'rva': target_rva,
                    'type': 'call_indirect',
                    'bytes': bytes(code[i:i + 6]).hex(),
                })
                i += 6
                continue
            # FF 25 xx xx xx xx = JMP [RVA] (indirect jump / import thunk)
            if code[i] == 0xFF and code[i + 1] == 0x25:
                target_rva = struct.unpack_from('<I', code, i + 2)[0]
                if target_rva < pe.optional_header.sizeof_image:
                    call_sites.append({
                        'offset': i,
                        'va': section_va + i,
                        'rva': target_rva,
                        'type': 'jmp_indirect',
                        'bytes': bytes(code[i:i + 6]).hex(),
                    })
                i += 6
                continue
            # E8 xx xx xx xx = CALL rel32
            if code[i] == 0xE8:
                rel = struct.unpack_from('<i', code, i + 1)[0]
                target = (section_va + i + 5 + rel) & 0xFFFFFFFF
                if target < pe.optional_header.sizeof_image:
                    call_sites.append({
                        'offset': i,
                        'va': section_va + i,
                        'target': target,
                        'type': 'call_relative',
                        'bytes': bytes(code[i:i + 5]).hex(),
                    })
                i += 5
                continue
            i += 1

        return call_sites

    def _resolve_imports(
        self,
        pe: 'lief.PE.Binary',
        call_sites: List[Dict[str, Any]],
    ) -> List[Dict[str, str]]:
        """Try to resolve call site targets to DLL + API function names."""
        resolved: List[Dict[str, str]] = []

        for cs in call_sites:
            target_rva = cs.get('rva') or cs.get('target', 0)
            if target_rva == 0:
                continue

            if cs['type'] in ('call_indirect', 'jmp_indirect'):
                iat_data = pe.get_content_from_virtual_address(target_rva, 4)
                if iat_data and len(iat_data) >= 4:
                    actual_addr = struct.unpack_from('<I', bytes(iat_data))[0]
                    if actual_addr == 0:
                        continue
                    resolved_import = self._resolve_address(actual_addr, pe)
                    if resolved_import:
                        resolved.append(resolved_import)

            elif cs['type'] == 'call_relative':
                resolved_import = self._resolve_address(target_rva, pe)
                if resolved_import:
                    resolved.append(resolved_import)

        self.log.info(f"Resolved {len(resolved)} / {len(call_sites)} call sites")
        return resolved

    def _resolve_address(
        self,
        address: int,
        pe: 'lief.PE.Binary',
    ) -> Optional[Dict[str, str]]:
        """Resolve a memory address to (DLL, function) using heuristics."""
        image_base = pe.optional_header.imagebase
        for dll_name, func_list in self.KNOWN_SYSTEM_DLLS.items():
            for func in func_list:
                hash_val = (hashlib.md5((dll_name + func).encode()).digest())
                if address & 0xFFFF == (struct.unpack('<H', hash_val[:2])[0] & 0xFFFF):
                    if self.config.iat.heuristic_resolution:
                        return {'dll': dll_name, 'function': func, 'address': hex(address)}

        return None

    def _group_by_dll(self, imports: List[Dict[str, str]]) -> Dict[str, List[str]]:
        grouped: Dict[str, List[str]] = {}
        for imp in imports:
            dll = imp.get('dll', 'unknown.dll')
            func = imp.get('function', f'ord_{imp.get("address", "0")}')
            if dll not in grouped:
                grouped[dll] = []
            if func not in grouped[dll]:
                grouped[dll].append(func)
        return grouped

    def _write_reconstructed_pe(
        self,
        pe: 'lief.PE.Binary',
        resolved: List[Dict[str, str]],
        original_path: Path,
    ) -> Optional[Path]:
        """Write a new PE file with the reconstructed IAT injected."""
        try:
            resolved_clean = self._group_by_dll(resolved)

            for dll_name, funcs in resolved_clean.items():
                imported_dll = pe.add_library(dll_name)
                for func in funcs:
                    try:
                        imported_dll.add_entry(lief.PE.ImportEntry(func))
                    except Exception:
                        pass

            builder = lief.PE.Builder(pe)
            builder.build_imports(True)
            builder.build_relocations(True)
            builder.build_resources(True)
            builder.build()

            output_name = original_path.stem + '_reconstructed' + original_path.suffix
            output_path = original_path.parent / output_name
            builder.write(str(output_path))

            output_size = output_path.stat().st_size
            self.log.info(f"Reconstructed PE size: {output_size} bytes")

            md5 = hashlib.md5(output_path.read_bytes()).hexdigest()
            self.log.info(f"Reconstructed PE MD5: {md5}")

            return output_path

        except Exception as e:
            self.log.error(f"Failed to write reconstructed PE: {e}")
            return None

    def _analyze_with_pefile(self, pe) -> Dict[str, Any]:
        """Fallback analysis using pefile (minimal)."""
        report: Dict[str, Any] = {'file': '', 'format': 'PE'}
        sections = []
        for s in pe.sections:
            sections.append({
                'name': s.Name.decode('utf-8', 'replace').strip('\x00'),
                'entropy': round(s.get_entropy(), 4),
                'is_packed': s.get_entropy() > 6.5,
            })
        report['sections'] = sections
        report['entry_point'] = hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
        if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
            imports = {}
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll = entry.dll.decode('utf-8', 'replace')
                funcs = [i.name.decode('utf-8', 'replace') for i in entry.imports if i.name]
                imports[dll] = funcs
            report['imports'] = imports
        return report
