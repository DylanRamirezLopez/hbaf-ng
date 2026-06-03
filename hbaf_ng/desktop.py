#!/usr/bin/env python3
"""
HBAF NG — DESKTOP APPLICATION
Native Windows GUI. No browser, no WebSocket, no path restrictions.
Full power: native file dialogs, background analysis, all modules.
"""

import asyncio
import json
import logging
import os
import queue
import subprocess
import sys
import threading
import time
import webbrowser
from pathlib import Path
from tkinter import filedialog, messagebox, scrolledtext
from typing import Any, Dict, List, Optional, Set

# ── Ensure hbaf_ng is importable ──
script_dir = os.path.dirname(os.path.abspath(__file__))
parent_dir = os.path.dirname(script_dir)
for d in (script_dir, parent_dir):
    if d not in sys.path:
        sys.path.insert(0, d)

# ── Settings persistence ──
SETTINGS_FILE = Path.home() / '.hbaf_ng_settings.json'

def load_settings() -> dict:
    try:
        if SETTINGS_FILE.exists():
            return json.loads(SETTINGS_FILE.read_text())
    except: pass
    return {}

def save_settings(data: dict):
    try:
        SETTINGS_FILE.write_text(json.dumps(data, indent=2))
    except: pass

logging.basicConfig(level=logging.WARNING)
log = logging.getLogger('HBAF-NG.Desktop')

try:
    import customtkinter as ctk
    ctk.set_appearance_mode(load_settings().get('theme', 'Dark'))
    ctk.set_default_color_theme('dark-blue')
    HAS_CTK = True
except ImportError:
    HAS_CTK = False


# ─────────────────────────────────────────────────────────────────────────────
# Analysis Runner (threaded)
# ─────────────────────────────────────────────────────────────────────────────

class AnalysisWorker:
    """Runs analysis in a background thread, reports to a queue."""

    STAGE_NAMES = [
        ('pe', 'PE Analysis'),
        ('iat', 'IAT Reconstruction'),
        ('yara', 'YARA Scanning'),
        ('symbolic', 'Symbolic Deobfuscation'),
        ('ml', 'ML Classification'),
        ('gnn', 'GNN Classification'),
        ('c2', 'C2 Extraction'),
        ('search', 'Binary Search'),
        ('yara_rules', 'YARA Rule Generation'),
        ('evidence', 'Evidence Chain'),
    ]

    def __init__(self, binary_path: str, output_dir: str, modules: Set[str], callback):
        self.binary = Path(binary_path)
        self.output = Path(output_dir)
        self.modules = modules
        self.callback = callback
        self.results: Dict[str, Any] = {}
        self.stage_status: Dict[str, str] = {}
        self.stage_times: Dict[str, float] = {}
        self._stop = False

    def log(self, msg: str):
        self.callback({'type': 'log', 'message': msg})

    def status(self, key: str, status: str, name: str = '', elapsed: float = 0):
        self.stage_status[key] = status
        if elapsed:
            self.stage_times[key] = elapsed
        self.callback({'type': 'status', 'key': key, 'status': status, 'name': name, 'time': elapsed})

    def result(self, key: str, data: Any):
        self.results[key] = data

    def run(self):
        self.log(f'Target: {self.binary.name}')
        self.output.mkdir(parents=True, exist_ok=True)

        for key, name in self.STAGE_NAMES:
            if self._stop or key not in self.modules:
                continue

            self.status(key, 'running', name)
            self.log(f'  → {name}...')

            t0 = time.time()
            try:
                res = self._run_stage(key)
                elapsed = time.time() - t0

                if res and res.get('status') in ('completed', 'classified', 'ok'):
                    self.status(key, 'ok', name, elapsed)
                    self.log(f'    ✓ {name} ({elapsed:.1f}s)')
                elif res and res.get('status') == 'no_data':
                    self.status(key, 'skip', name, elapsed)
                    self.log(f'    ∼ {name} — no data ({elapsed:.1f}s)')
                else:
                    err = (res or {}).get('error', 'unknown')
                    self.status(key, 'error', name, elapsed)
                    self.log(f'    ✗ {name} — {err} ({elapsed:.1f}s)')

                if res:
                    self.results[key] = res

            except Exception as e:
                elapsed = time.time() - t0
                self.status(key, 'error', name, elapsed)
                self.log(f'    ✗ {name} — {str(e)[:60]} ({elapsed:.1f}s)')

        self._generate_report()
        self.callback({'type': 'done', 'results': self.results,
                       'stage_status': self.stage_status,
                       'stage_times': self.stage_times})

    def _run_stage(self, key: str) -> Optional[Dict]:
        try:
            import importlib
            from hbaf_ng.core.orchestrator import AnalysisContext
            from hbaf_ng.config import HBAFConfig

            cfg = HBAFConfig.default(str(self.binary))
            ctx = AnalysisContext(self.binary, cfg, self.output)
            ctx.artifacts = self.results

            stages = {
                'pe': lambda: self._run_pe(),
                'iat': lambda: self._run_iat(cfg, ctx),
                'yara': lambda: self._run_yara(),
                'symbolic': lambda: self._run_symbolic(cfg, ctx),
                'ml': lambda: self._run_ml(cfg, ctx),
                'gnn': lambda: self._run_gnn(ctx),
                'c2': lambda: self._run_c2(ctx),
                'search': lambda: self._run_search(ctx),
                'yara_rules': lambda: self._run_yara_rules(ctx),
                'evidence': lambda: self._run_evidence(ctx),
            }
            fn = stages.get(key)
            if fn:
                result = fn()
                # Handle both sync (dict) and async (coroutine) returns
                if asyncio.iscoroutine(result):
                    return asyncio.run(result)
                return result
            return {'status': 'skip'}
        except Exception as e:
            return {'status': 'error', 'error': str(e)}

    def _run_pe(self) -> Dict:
        import hashlib, pefile as pf
        pe = pf.PE(str(self.binary))
        sections = []
        for s in pe.sections:
            name = s.Name.decode('utf-8', 'replace').strip('\x00')
            sections.append({'name': name, 'entropy': round(s.get_entropy(), 4),
                             'is_packed': s.get_entropy() > 6.5,
                             'va': hex(s.VirtualAddress)})
        imports = {}
        if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll = entry.dll.decode('utf-8', 'replace')
                funcs = [i.name.decode('utf-8', 'replace') for i in entry.imports if i.name]
                if funcs: imports[dll] = funcs
        return {'status': 'completed', 'sections': sections, 'imports': imports,
                'entry_point': hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
                'md5': hashlib.md5(self.binary.read_bytes()).hexdigest(),
                'packed': [s['name'] for s in sections if s['is_packed']]}

    def _run_iat(self, cfg, ctx) -> Dict:
        from hbaf_ng.static.iat_rebuilder import IATRebuilder
        return asyncio.run(IATRebuilder(cfg).execute(ctx)) if hasattr(asyncio, 'run') else {'status': 'skip'}

    def _run_yara(self) -> Dict:
        try:
            import yara
            rules = yara.compile(source='rule _ { condition: true }')
            matches = rules.match(str(self.binary))
            return {'status': 'completed', 'matches': [{'rule': m.rule} for m in matches[:20]]}
        except: return {'status': 'no_data'}

    def _run_symbolic(self, cfg, ctx) -> Dict:
        from hbaf_ng.symbolic.deobfuscator import SymbolicDeobfuscator
        cfg.symbolic.timeout = 30
        return asyncio.run(SymbolicDeobfuscator(cfg).execute(ctx))

    def _run_ml(self, cfg, ctx) -> Dict:
        from hbaf_ng.ml.behavior_classifier import MLBehaviorClassifier
        cfg.ml.enabled = True
        return asyncio.run(MLBehaviorClassifier(cfg).execute(ctx))

    def _run_gnn(self, ctx) -> Dict:
        try:
            from hbaf_ng.next.gnn_classifier import GNNBehaviorClassifier
            return asyncio.run(GNNBehaviorClassifier().execute(ctx))
        except Exception as e:
            return {'status': 'error', 'error': str(e)}

    def _run_c2(self, ctx) -> Dict:
        from hbaf_ng.next.c2_extractor import C2ExtractorStage
        return asyncio.run(C2ExtractorStage().execute(ctx))

    def _run_search(self, ctx) -> Dict:
        from hbaf_ng.next.binary_search import BinarySearchStage
        return asyncio.run(BinarySearchStage().execute(ctx))

    def _run_yara_rules(self, ctx) -> Dict:
        from hbaf_ng.next.yara_generator import YARARuleGeneratorStage
        return asyncio.run(YARARuleGeneratorStage().execute(ctx))

    def _run_evidence(self, ctx) -> Dict:
        from hbaf_ng.next.blockchain_evidence import EvidenceChainStage
        return asyncio.run(EvidenceChainStage().execute(ctx))

    def _generate_report(self):
        pe = self.results.get('pe', {})
        c2 = self.results.get('c2', {})
        ml = self.results.get('ml', {})
        eps = c2.get('endpoints', [])
        packed = pe.get('packed', [])
        pred = ml.get('prediction', ml.get('classifications', [{}])[0].get('prediction', 'N/A'))
        conf = ml.get('confidence', ml.get('classifications', [{}])[0].get('confidence', 0))
        total = sum(self.stage_times.values())

        html = f'''<!DOCTYPE html><html><head><meta charset="UTF-8"><title>HBAF NG Report</title>
<style>*{{margin:0;padding:0;box-sizing:border-box}}
body{{font-family:system-ui,sans-serif;background:#0d1117;color:#c9d1d9;padding:30px}}
h1{{color:#58a6ff}}table{{width:100%;border-collapse:collapse;margin:12px 0}}
th,td{{padding:8px 12px;text-align:left;border-bottom:1px solid #30363d}}
.section{{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:20px;margin:16px 0}}
</style></head><body>
<h1>HBAF NG — Report</h1>
<p>Target: {self.binary.name} | Time: {total:.1f}s | {len(eps)} C2 | {len(packed)} packed</p>
<div class="section"><h2>Pipeline</h2><table><tr><th>Stage</th><th>Status</th><th>Time</th></tr>
{"".join(f'<tr><td>{k}</td><td>{s}</td><td>{self.stage_times.get(k,0):.1f}s</td></tr>' for k,s in self.stage_status.items())}
<tr style="font-weight:bold;border-top:2px solid #58a6ff"><td>TOTAL</td><td></td><td>{total:.1f}s</td></tr></table></div>
<div class="section"><h2>ML</h2><p>Prediction: <strong>{pred}</strong> (conf: {conf:.1%})</p></div>
<div class="section"><h2>C2</h2><p>{", ".join(f'{e.get("host","?")}:{e.get("port","?")}' for e in eps[:20]) or "None"}</p></div>
<div class="section"><h2>Packed</h2><p>{", ".join(packed) or "None"}</p></div>
</body></html>'''
        rp = self.output / 'FINAL_REPORT.html'
        rp.write_text(html, encoding='utf-8')


# ─────────────────────────────────────────────────────────────────────────────
# Desktop GUI
# ─────────────────────────────────────────────────────────────────────────────

class DesktopApp:
    """Main desktop application window."""

    def __init__(self):
        self.window = ctk.CTk()
        self.window.title('HBAF NG v3.0 — Hybrid Binary Analysis Framework')
        self.window.geometry('1280x800')
        self.window.minsize(1024, 600)

        # Center on screen
        self.window.update_idletasks()
        w = self.window.winfo_width()
        h = self.window.winfo_height()
        sw = self.window.winfo_screenwidth()
        sh = self.window.winfo_screenheight()
        self.window.geometry(f'+{(sw-w)//2}+{(sh-h)//2}')

        # State
        self.binary_path: Optional[str] = None
        self.modules: Dict[str, ctk.BooleanVar] = {}
        self.worker: Optional[AnalysisWorker] = None
        self.results: Dict[str, Any] = {}
        self.stage_status: Dict[str, str] = {}
        self.stage_times: Dict[str, float] = {}
        self.running = False
        self.hex_dump_data: str = ''
        self.disasm_data: str = ''

        # Load persisted settings
        self.settings = load_settings()
        self.binary_path = self.settings.get('last_binary') or None
        saved_modules = self.settings.get('modules', {})
        self._theme = self.settings.get('theme', 'Dark')

        self._build_ui()

        # Restore saved state
        if self.binary_path and os.path.exists(self.binary_path):
            self.path_var.set(self.binary_path)
            self.path_label.configure(text=os.path.basename(self.binary_path), text_color='#7ee787')

        # Keyboard shortcuts
        self.window.bind('<Control-o>', lambda e: self._browse())
        self.window.bind('<Control-r>', lambda e: self._run_analysis())
        self.window.bind('<Control-q>', lambda e: self.window.quit())
        self.window.bind('<Control-s>', lambda e: self._toggle_theme())
        self.window.bind('<Escape>', lambda e: self._cancel())

    def _build_ui(self):
        # ── Main grid ──
        self.window.grid_columnconfigure(0, weight=0, minsize=280)
        self.window.grid_columnconfigure(1, weight=1)
        self.window.grid_rowconfigure(0, weight=1)
        self.window.grid_rowconfigure(2, weight=0, minsize=180)

        # ── Left Panel ──
        left = ctk.CTkFrame(self.window, corner_radius=8)
        left.grid(row=0, column=0, sticky='nsew', padx=6, pady=6)
        left.grid_rowconfigure(4, weight=1)

        ctk.CTkLabel(left, text='HBAF NG v3.0', font=('Segoe UI', 16, 'bold'),
                     text_color='#58a6ff').grid(row=0, column=0, pady=(10, 5), padx=10, sticky='w')

        # File selection
        file_frame = ctk.CTkFrame(left, fg_color='transparent')
        file_frame.grid(row=1, column=0, sticky='ew', padx=10, pady=5)
        file_frame.grid_columnconfigure(0, weight=1)

        self.path_var = ctk.StringVar(value='')
        path_entry = ctk.CTkEntry(file_frame, textvariable=self.path_var, placeholder_text='C:\\path\\to\\file.exe')
        path_entry.grid(row=0, column=0, sticky='ew', padx=(0, 4))
        path_entry.bind('<Return>', lambda e: self._set_path(self.path_var.get()))

        browse_btn = ctk.CTkButton(file_frame, text='Browse', width=70, command=self._browse)
        browse_btn.grid(row=0, column=1)

        self.path_label = ctk.CTkLabel(left, text='No file selected', font=('Segoe UI', 11),
                                       text_color='#8b949e')
        self.path_label.grid(row=2, column=0, sticky='w', padx=10, pady=(0, 5))

        # Output dir
        ctk.CTkLabel(left, text='Output:', font=('Segoe UI', 11)).grid(row=3, column=0, sticky='w', padx=10, pady=(5, 0))
        self.out_var = ctk.StringVar(value='./hbaf_ng_output')
        ctk.CTkEntry(left, textvariable=self.out_var).grid(row=4, column=0, sticky='ew', padx=10, pady=(0, 10))

        # Modules (scrollable)
        modules_frame = ctk.CTkScrollableFrame(left, label_text='Modules', height=300)
        modules_frame.grid(row=5, column=0, sticky='nsew', padx=10, pady=5)

        module_list = [
            ('pe', 'PE Analysis'), ('iat', 'IAT Reconstruction'), ('yara', 'YARA Scanning'),
            ('symbolic', 'Symbolic Deobfuscation'), ('ml', 'ML Classification'),
            ('gnn', 'GNN Classification'), ('c2', 'C2 Extraction'),
            ('search', 'Binary Search'), ('yara_rules', 'YARA Rule Generation'),
            ('evidence', 'Evidence Chain'),
        ]
        for i, (key, name) in enumerate(module_list):
            var = ctk.BooleanVar(value=True)
            self.modules[key] = var
            cb = ctk.CTkCheckBox(modules_frame, text=name, variable=var, font=('Segoe UI', 12))
            cb.grid(row=i, column=0, sticky='w', pady=2)

        # Run / Cancel / Clear buttons
        btn_frame = ctk.CTkFrame(left, fg_color='transparent')
        btn_frame.grid(row=6, column=0, sticky='ew', padx=10, pady=10)
        btn_frame.grid_columnconfigure((0, 1, 2), weight=1)

        self.run_btn = ctk.CTkButton(btn_frame, text='▶  ANALIZAR', fg_color='#1f6feb',
                                     hover_color='#388bfd', command=self._run_analysis, font=('Segoe UI', 14, 'bold'))
        self.run_btn.grid(row=0, column=0, padx=(0, 2), sticky='ew')

        self.cancel_btn = ctk.CTkButton(btn_frame, text='Stop', fg_color='#da3633',
                                        hover_color='#f85149', command=self._cancel)
        self.cancel_btn.grid(row=0, column=1, padx=(2, 2), sticky='ew')

        ctk.CTkButton(btn_frame, text='Clear', fg_color='#333', hover_color='#555',
                      command=self._clear).grid(row=0, column=2, padx=(2, 0), sticky='ew')

        # Export + Theme buttons
        extra_frame = ctk.CTkFrame(left, fg_color='transparent')
        extra_frame.grid(row=7, column=0, sticky='ew', padx=10, pady=(0, 10))
        extra_frame.grid_columnconfigure((0, 1), weight=1)

        ctk.CTkButton(extra_frame, text='Export', fg_color='#238636', hover_color='#2ea043',
                      command=self._export).grid(row=0, column=0, padx=(0, 2), sticky='ew')
        ctk.CTkButton(extra_frame, text='Theme', fg_color='#1f6feb', hover_color='#388bfd',
                      command=self._toggle_theme).grid(row=0, column=1, padx=(2, 0), sticky='ew')

        # Keyboard hints
        ctk.CTkLabel(left, text='Ctrl+O: Archivo  Ctrl+R: Analizar  Ctrl+S: Tema',
                     font=('Segoe UI', 9), text_color='#8b949e').grid(row=8, column=0, pady=(0, 4))

        # ── Right Panel (Tabs) ──
        right = ctk.CTkFrame(self.window, corner_radius=8)
        right.grid(row=0, column=1, sticky='nsew', padx=(0, 6), pady=6)
        right.grid_rowconfigure(0, weight=1)
        right.grid_columnconfigure(0, weight=1)

        self.tabview = ctk.CTkTabview(right)
        self.tabview.grid(row=0, column=0, sticky='nsew', padx=6, pady=6)

        # Create tabs
        self.tab_analyze = self.tabview.add(' Analyze ')
        self.tab_hex = self.tabview.add(' Hex Dump ')
        self.tab_disasm = self.tabview.add(' Disasm ')
        self.tab_c2 = self.tabview.add(' C2 ')
        self.tab_ml = self.tabview.add(' ML ')
        self.tab_files = self.tabview.add(' Files ')
        self.tab_report = self.tabview.add(' Report ')

        self._build_analyze_tab()
        self._build_hex_tab()
        self._build_disasm_tab()
        self._build_c2_tab()
        self._build_ml_tab()
        self._build_files_tab()
        self._build_report_tab()

        # ── Status Bar ──
        self.status_var = ctk.StringVar(value='Ready')
        status_bar = ctk.CTkFrame(self.window, height=24, fg_color='#161b22')
        status_bar.grid(row=1, column=0, columnspan=2, sticky='ew', padx=6, pady=(0, 0))
        status_bar.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(status_bar, textvariable=self.status_var,
                     font=('Segoe UI', 10), text_color='#8b949e').grid(row=0, column=0, sticky='w', padx=8)

        # ── Log ──
        log_frame = ctk.CTkFrame(self.window, corner_radius=8)
        log_frame.grid(row=2, column=0, columnspan=2, sticky='nsew', padx=6, pady=(2, 6))
        log_frame.grid_rowconfigure(0, weight=1)
        log_frame.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(log_frame, text='Log', font=('Segoe UI', 11, 'bold')).grid(row=0, column=0, sticky='w', padx=8, pady=(4, 0))
        self.log_text = ctk.CTkTextbox(log_frame, font=('Consolas', 11), wrap='none')
        self.log_text.grid(row=1, column=0, sticky='nsew', padx=6, pady=6)
        self.log_text.insert('end', 'Ready. Select a binary and click RUN ANALYSIS.\n')
        self.log_text.configure(state='disabled')

    def _build_analyze_tab(self):
        self.analyze_frame = ctk.CTkScrollableFrame(self.tab_analyze)
        self.analyze_frame.pack(fill='both', expand=True, padx=6, pady=6)

        self.progress_label = ctk.CTkLabel(self.analyze_frame, text='', font=('Segoe UI', 12))
        self.progress_label.pack(anchor='w', pady=4)

        self.progress_bar = ctk.CTkProgressBar(self.analyze_frame, height=6)
        self.progress_bar.pack(fill='x', pady=4)
        self.progress_bar.set(0)

        self.stage_frame = ctk.CTkFrame(self.analyze_frame, fg_color='transparent')
        self.stage_frame.pack(fill='both', expand=True, pady=8)

        self.stage_labels: Dict[str, ctk.CTkFrame] = {}
        for key, name in AnalysisWorker.STAGE_NAMES:
            row = ctk.CTkFrame(self.stage_frame, fg_color='transparent')
            row.pack(fill='x', pady=2)
            icon = ctk.CTkLabel(row, text='○', width=24, font=('Segoe UI', 12))
            icon.pack(side='left')
            lbl = ctk.CTkLabel(row, text=name, font=('Segoe UI', 12), anchor='w')
            lbl.pack(side='left', fill='x', expand=True)
            time_lbl = ctk.CTkLabel(row, text='', width=60, font=('Segoe UI', 10), text_color='#8b949e')
            time_lbl.pack(side='right')
            self.stage_labels[key] = {'icon': icon, 'name': lbl, 'time': time_lbl, 'row': row}

    def _build_hex_tab(self):
        self.hex_text = ctk.CTkTextbox(self.tab_hex, font=('Consolas', 12), wrap='none')
        self.hex_text.pack(fill='both', expand=True, padx=6, pady=6)
        self.hex_text.insert('end', 'No dumps available. Run analysis first.\n')
        self.hex_text.configure(state='disabled')

    def _build_disasm_tab(self):
        self.disasm_text = ctk.CTkTextbox(self.tab_disasm, font=('Consolas', 12), wrap='none')
        self.disasm_text.pack(fill='both', expand=True, padx=6, pady=6)
        self.disasm_text.insert('end', 'No disassembly available. Run analysis first.\n')
        self.disasm_text.configure(state='disabled')

    def _build_c2_tab(self):
        self.c2_text = ctk.CTkTextbox(self.tab_c2, font=('Consolas', 12), wrap='word')
        self.c2_text.pack(fill='both', expand=True, padx=6, pady=6)
        self.c2_text.insert('end', 'No C2 endpoints detected.\n')
        self.c2_text.configure(state='disabled')

    def _build_ml_tab(self):
        self.ml_frame = ctk.CTkScrollableFrame(self.tab_ml)
        self.ml_frame.pack(fill='both', expand=True, padx=6, pady=6)
        ctk.CTkLabel(self.ml_frame, text='No ML results. Run analysis first.',
                     font=('Segoe UI', 13)).pack(pady=20)

    def _build_files_tab(self):
        self.files_text = ctk.CTkTextbox(self.tab_files, font=('Consolas', 11), wrap='none')
        self.files_text.pack(fill='both', expand=True, padx=6, pady=6)
        self.files_text.insert('end', 'No files yet. Run analysis first.\n')
        self.files_text.configure(state='disabled')

    def _build_report_tab(self):
        self.report_text = ctk.CTkTextbox(self.tab_report, font=('Consolas', 11), wrap='word')
        self.report_text.pack(fill='both', expand=True, padx=6, pady=6)
        self.report_text.insert('end', 'No report yet. Run analysis first.\n')
        self.report_text.configure(state='disabled')

    # ── File Selection ──
    def _browse(self):
        path = filedialog.askopenfilename(
            title='Select a binary to analyze',
            filetypes=[('Executables', '*.exe *.dll *.bin *.scr *.cpl *.ocx'), ('All files', '*.*')],
        )
        if path:
            self._set_path(path)

    def _set_path(self, path: str):
        if not path or not os.path.exists(path):
            self._log(f'File not found: {path}')
            return
        self.binary_path = path
        self.path_var.set(path)
        self.path_label.configure(text=os.path.basename(path), text_color='#7ee787')
        self._log(f'Target: {path}')

    # ── Run Analysis ──
    def _run_analysis(self):
        if self.running:
            self._log('Already running')
            return
        if not self.binary_path:
            self._log('Select a binary file first')
            return

        out = self.out_var.get().strip() or './hbaf_ng_output'
        enabled = {k for k, var in self.modules.items() if var.get()}

        # Save settings
        self.settings['last_binary'] = self.binary_path
        self.settings['output_dir'] = out
        self.settings['modules'] = {k: var.get() for k, var in self.modules.items()}
        save_settings(self.settings)

        self.running = True
        self.run_btn.configure(state='disabled', text='⏳ Running...')
        self.results = {}
        self.stage_status = {}
        self.stage_times = {}

        # Reset stage labels
        for key, s in self.stage_labels.items():
            s['icon'].configure(text='○', text_color='white')
            s['time'].configure(text='')
            s['row'].configure(fg_color='transparent')

        # Reset tabs
        self.hex_text.configure(state='normal'); self.hex_text.delete('1.0', 'end'); self.hex_text.insert('end', 'Running...\n'); self.hex_text.configure(state='disabled')
        self.disasm_text.configure(state='normal'); self.disasm_text.delete('1.0', 'end'); self.disasm_text.insert('end', 'Running...\n'); self.disasm_text.configure(state='disabled')
        self.c2_text.configure(state='normal'); self.c2_text.delete('1.0', 'end'); self.c2_text.insert('end', 'Running...\n'); self.c2_text.configure(state='disabled')
        self.files_text.configure(state='normal'); self.files_text.delete('1.0', 'end'); self.files_text.insert('end', 'Running...\n'); self.files_text.configure(state='disabled')
        self.report_text.configure(state='normal'); self.report_text.delete('1.0', 'end'); self.report_text.insert('end', 'Running...\n'); self.report_text.configure(state='disabled')

        self._log('Starting analysis...')

        # Start worker thread
        self.worker = AnalysisWorker(self.binary_path, out, enabled, self._on_worker_msg)
        thread = threading.Thread(target=self.worker.run, daemon=True)
        thread.start()

    def _on_worker_msg(self, msg: Dict):
        """Called from worker thread; schedule UI update on main thread."""
        self.window.after(0, self._handle_msg, msg)

    def _handle_msg(self, msg: Dict):
        try:
            t = msg.get('type')
            if t == 'log':
                self._log(msg.get('message', ''))
            elif t == 'status':
                key = msg.get('key', '')
                status = msg.get('status', '')
                name = msg.get('name', '')
                elapsed = msg.get('time', 0)
                self.stage_status[key] = status
                if elapsed:
                    self.stage_times[key] = elapsed

                s = self.stage_labels.get(key)
                if s:
                    icons = {'ok': '✅', 'error': '❌', 'running': '⏳', 'skip': '⏭️', 'done': '✅'}
                    s['icon'].configure(text=icons.get(status, '○'))
                    if elapsed:
                        s['time'].configure(text=f'{elapsed:.1f}s')
                    if status == 'running':
                        s['row'].configure(fg_color='#1f6feb')
                    elif status == 'ok':
                        s['row'].configure(fg_color='#1c3a1c')
                    elif status == 'error':
                        s['row'].configure(fg_color='#3a1c1c')
                    elif status == 'skip':
                        s['row'].configure(fg_color='#2d2d2d')

                # Update progress
                total = len(self.stage_labels)
                done = sum(1 for v in self.stage_status.values() if v in ('ok', 'error', 'skip'))
                self.progress_bar.set(done / max(total, 1))
                self.progress_label.configure(text=f'{done}/{total} stages')

            elif t == 'done':
                self.results = msg.get('results', {})
                self.stage_status = msg.get('stage_status', {})
                self.stage_times = msg.get('stage_times', {})
                self.running = False
                self.run_btn.configure(state='normal', text='▶  ANALIZAR')
                self._log('✓ Analysis complete!')
                self._populate_results()

        except Exception as e:
            self._log(f'Error: {e}')

    def _populate_results(self):
        self._log('Actualizando paneles con resultados...')
        out = Path(self.out_var.get().strip() or './hbaf_ng_output').resolve()

        # Helper to safely update a text widget
        def set_text(widget, text):
            try:
                widget.configure(state='normal')
                widget.delete('1.0', 'end')
                widget.insert('end', text)
                widget.configure(state='disabled')
            except Exception as e:
                self._log(f'Error actualizando panel: {e}')

        # ── Hex Dump ──
        try:
            dumps_dir = out / 'dumps'
            dump_files = sorted(dumps_dir.glob('*')) if dumps_dir.exists() else []
            if dump_files:
                text = ''
                for f in dump_files[:3]:
                    if f.stat().st_size > 0:
                        data = f.read_bytes()
                        text += f'── {f.name} ({len(data)} bytes) ──\n\n'
                        for i in range(0, min(len(data), 1024), 16):
                            chunk = data[i:i+16]
                            text += f'{i:08x}  {" ".join(f"{b:02x}" for b in chunk):<48} {"".join(chr(b) if 32<=b<=126 else "." for b in chunk)}\n'
                        text += '\n'
                set_text(self.hex_text, text if text else 'No dumps disponibles')
            else:
                set_text(self.hex_text, 'No se encontraron dumps')
        except Exception as e:
            set_text(self.hex_text, f'Error cargando dumps: {e}')

        # ── Disassembly ──
        try:
            dumps_dir = out / 'dumps'
            pe_dumps = sorted(dumps_dir.glob('*.dll')) + sorted(dumps_dir.glob('*.exe')) + sorted(dumps_dir.glob('*.bin'))
            if pe_dumps:
                df = pe_dumps[0]
                text = f'; {df.name}\n\n'
                try:
                    import capstone
                    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
                    for insn in md.disasm(df.read_bytes()[:1024], 0x401000):
                        text += f'{insn.address:08x}  {insn.bytes.hex():>20}  {insn.mnemonic:8s} {insn.op_str}\n'
                except ImportError:
                    text += 'Capstone no instalado'
                set_text(self.disasm_text, text)
            else:
                set_text(self.disasm_text, 'No hay dumps para desensamblar')
        except Exception as e:
            set_text(self.disasm_text, f'Error: {e}')

        # ── C2 ──
        try:
            c2 = self.results.get('c2', {})
            eps = c2.get('endpoints', [])
            if eps:
                text = f'Total: {len(eps)} endpoints\n\n'
                for ep in eps:
                    text += f'{ep.get("host","?")}:{ep.get("port","?")}  [{ep.get("protocol","tcp")}]  confianza={ep.get("confidence",0):.0%}\n'
                set_text(self.c2_text, text)
            else:
                set_text(self.c2_text, 'No se detectaron endpoints C2')
        except Exception as e:
            set_text(self.c2_text, f'Error: {e}')

        # ── ML ──
        try:
            for w in self.ml_frame.winfo_children():
                w.destroy()
            ml = self.results.get('ml', {})
            pred = ml.get('prediction', ml.get('classifications', [{}])[0].get('prediction', 'N/A'))
            conf = ml.get('confidence', ml.get('classifications', [{}])[0].get('confidence', 0))
            has_data = pred != 'N/A' and conf > 0
            if has_data:
                ctk.CTkLabel(self.ml_frame, text=f'Prediccion: {pred}',
                             font=('Segoe UI', 18, 'bold'), text_color='#58a6ff').pack(anchor='w', pady=10)
                ctk.CTkLabel(self.ml_frame, text=f'Confianza: {conf:.1%}',
                             font=('Segoe UI', 14), text_color='#8b949e').pack(anchor='w')
                probs = ml.get('probabilities', {})
                if not probs:
                    probs = (ml.get('classifications') or [{}])[0].get('probabilities', {})
                if isinstance(probs, dict):
                    for cls_name, p in probs.items():
                        frame = ctk.CTkFrame(self.ml_frame, fg_color='transparent')
                        frame.pack(fill='x', pady=4)
                        ctk.CTkLabel(frame, text=f'{cls_name}: {float(p):.1%}').pack(anchor='w')
                        bar = ctk.CTkProgressBar(frame, height=12)
                        bar.pack(fill='x', pady=2)
                        bar.set(float(p))
            else:
                ctk.CTkLabel(self.ml_frame, text='Sin resultados de ML',
                             font=('Segoe UI', 14)).pack(pady=20)
        except Exception as e:
            for w in self.ml_frame.winfo_children():
                w.destroy()
            ctk.CTkLabel(self.ml_frame, text=f'Error ML: {e}',
                         font=('Segoe UI', 12), text_color='#f85149').pack(pady=20)

        # ── Files ──
        try:
            all_files = sorted(out.rglob('*')) if out.exists() else []
            if all_files:
                text = f'Total: {len(all_files)} archivos\n\n'
                for f in all_files[:200]:
                    if f.is_file() and f.stat().st_size > 0:
                        try:
                            rel = str(f.relative_to(out))
                            text += f'{rel:60s} {f.stat().st_size:>8,} bytes\n'
                        except:
                            text += f'{f.name:60s} {f.stat().st_size:>8,} bytes\n'
                set_text(self.files_text, text)
            else:
                set_text(self.files_text, 'No hay archivos de salida')
        except Exception as e:
            set_text(self.files_text, f'Error: {e}')

        # ── Report ──
        try:
            rp = out / 'FINAL_REPORT.html'
            if rp.exists():
                text = rp.read_text(encoding='utf-8', errors='replace')[:50000]
                set_text(self.report_text, text)
            else:
                set_text(self.report_text, 'Reporte no encontrado')
        except Exception as e:
            set_text(self.report_text, f'Error: {e}')

        self._log('Paneles actualizados')

    def _clear(self):
        self.binary_path = None
        self.path_var.set('')
        self.path_label.configure(text='No file selected', text_color='#8b949e')
        self.settings.pop('last_binary', None)
        save_settings(self.settings)
        self.results = {}
        self.stage_status = {}
        self.stage_times = {}
        self.progress_bar.set(0)
        self.progress_label.configure(text='')
        for key, s in self.stage_labels.items():
            s['icon'].configure(text='○', text_color='white')
            s['time'].configure(text='')
            s['row'].configure(fg_color='transparent')

        for w in self.ml_frame.winfo_children():
            w.destroy()
        ctk.CTkLabel(self.ml_frame, text='No ML results',
                     font=('Segoe UI', 13)).pack(pady=20)

        for name, text in [('hex', self.hex_text), ('disasm', self.disasm_text),
                           ('c2', self.c2_text), ('files', self.files_text),
                           ('report', self.report_text)]:
            text.configure(state='normal')
            text.delete('1.0', 'end')
            text.insert('end', 'Cleared. Run analysis.\n')
            text.configure(state='disabled')

        self._log('Cleared')

    def _log(self, msg: str):
        self.log_text.configure(state='normal')
        ts = time.strftime('%H:%M:%S')
        self.log_text.insert('end', f'[{ts}] {msg}\n')
        self.log_text.see('end')
        self.log_text.configure(state='disabled')

    # ── Theme toggle ──
    def _toggle_theme(self):
        new = 'Light' if self._theme == 'Dark' else 'Dark'
        self._theme = new
        ctk.set_appearance_mode(new)
        self.settings['theme'] = new
        save_settings(self.settings)
        self._log(f'Theme: {new}')

    # ── Cancel analysis ──
    def _cancel(self):
        if not self.running or not self.worker:
            return
        self.worker._stop = True
        self._log('⏹ Cancelling...')

    # ── Export results ──
    def _export(self):
        out_dir = Path(self.out_var.get().strip() or './hbaf_ng_output')
        if not self.results:
            self._log('No results to export')
            return

        export_path = filedialog.asksaveasfilename(
            defaultextension='.json',
            filetypes=[('JSON', '*.json'), ('All', '*.*')],
            title='Export analysis results',
        )
        if not export_path:
            return

        data = {
            'binary': self.binary_path,
            'timestamp': time.strftime('%Y-%m-%d %H:%M:%S'),
            'stage_status': self.stage_status,
            'stage_times': self.stage_times,
            'results': {k: v for k, v in self.results.items() if v},
        }
        try:
            Path(export_path).write_text(json.dumps(data, indent=2, default=str), encoding='utf-8')
            self._log(f'Exported: {export_path}')

            # Also copy report
            report_src = out_dir / 'FINAL_REPORT.html'
            if report_src.exists():
                report_dst = Path(export_path).parent / f'{Path(export_path).stem}_report.html'
                report_dst.write_text(report_src.read_text(encoding='utf-8'))
                self._log(f'Report: {report_dst}')
        except Exception as e:
            self._log(f'Export error: {e}')

    def _update_status_bar(self):
        peer = id(self)
        parts = []
        parts.append(f'PID: {os.getpid()}')
        if self.running:
            done = sum(1 for v in self.stage_status.values() if v in ('ok', 'error', 'skip'))
            total = len(self.stage_labels)
            parts.append(f'Running: {done}/{total}')
        else:
            parts.append('Ready')
        if self.binary_path:
            parts.append(os.path.basename(self.binary_path))
        self.status_var.set(' | '.join(parts))
        self.window.after(2000, self._update_status_bar)  # refresh every 2s

    def run(self):
        self._update_status_bar()
        self.window.mainloop()


def main():
    if not HAS_CTK:
        print('ERROR: customtkinter not installed.')
        print('Run: pip install customtkinter')
        input('Press Enter...')
        sys.exit(1)
    app = DesktopApp()
    app.run()


if __name__ == '__main__':
    main()
