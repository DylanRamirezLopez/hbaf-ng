# 🔬 HBAF NG — Hybrid Binary Analysis Framework

**Next Generation v3.0** — Framework de análisis de binarios híbrido (estático + dinámico) con capacidades de evasión, desofuscación simbólica, clasificación ML, extracción de C2 y más.

> **Idioma**: Este README está en español porque es el idioma del autor. El código y los comentarios internos están en inglés por convención.

---

## 📦 Descarga rápida

| Opción | Instrucciones |
|--------|---------------|
| **Ejecutable (.exe)** | Descargar de [Releases](https://github.com/tu-usuario/hbaf-ng/releases) → descomprimir → `HBAF_NG_v3.exe` |
| **Desde código fuente** | `git clone ...` → `pip install -r requirements.txt` → `python -m hbaf_ng.desktop` |

No necesita Python instalado si usas el `.exe`.

---

## 🚀 Cómo usar

### ventana desktop (recomendada)

```
1. Abrir HBAF_NG_v3.exe
2. Click "Browse" → seleccionar .exe o .dll
3. Elegir módulos en el panel izquierdo
4. Click "▶ ANALIZAR"
5. Ver resultados en tiempo real en los paneles
```

### atajos de teclado

| Tecla | Acción |
|-------|--------|
| `Ctrl+O` | Buscar archivo |
| `Ctrl+R` | Ejecutar análisis |
| `Ctrl+S` | Cambiar tema claro/oscuro |
| `Esc` | Cancelar análisis |
| `Ctrl+Q` | Salir |

### línea de comandos

```
run.bat                     → Abre la ventana desktop
run.bat malware.exe         → Análisis completo + reporte HTML
run.bat --help              → Ayuda
```

---

## 🧠 Módulos de análisis

| Módulo | Tecnología | Qué hace |
|--------|-----------|----------|
| **PE Analysis** | `pefile` | Parsea estructura PE, calcula entropía por sección, detecta packing (UPX, Themida, etc.), extrae IAT |
| **IAT Reconstruction** | `LIEF` | Reconstruye la tabla de importaciones de binarios volcados/desechados |
| **YARA Scanning** | `yara-python` | Escanea el binario contra reglas YARA (packers, APIs sospechosas) |
| **Symbolic Deobfuscation** | `Angr` | Ejecución simbólica para eliminar opaque predicates y control-flow flattening |
| **ML Classification** | `scikit-learn` | Clasifica el tipo de inyección (process hollowing, reflective DLL, etc.) mediante RandomForest + IsolationForest |
| **GNN Classification** | `PyTorch Geometric` | Red neuronal de grafos (GINConv) sobre el grafo de llamadas API |
| **C2 Extraction** | Heurísticas + templates | Extrae servidores C2, claves de cifrado y semillas DGA de memory dumps. Templates para Cobalt Strike, TrickBot, Emotet, Ramnit |
| **Binary Search** | `CodeBERT` + `FAISS` | Indexa funciones decompiladas y permite búsqueda semántica ("encuentra código similar a este") |
| **YARA Rule Generation** | `r2pipe` + `capstone` | Genera reglas YARA automáticas desde bloques básicos del código desofuscado |
| **Evidence Chain** | Merkle tree SHA-256 | Crea una cadena de custodia hash de todos los artefactos. Anclaje a Ethereum (opcional) |
| **Ghidra Decompilation** | `analyzeHeadless` | Decompila el binario a C usando Ghidra (requiere Ghidra instalado) |
| **Diff Analysis** | `r2pipe` + LCS | Compara dos versiones de un binario para detectar cambios de seguridad |
| **Memory Forensics** | `Volatility 3` | Escanea dumps de memoria en busca de procesos ocultos, DLLs inyectados, conexiones |
| **Intel PT Tracing** | `perf` + Intel PT | Traza instrucción-por-instrucción desde el hipervisor (Ring -1, indetectable) |
| **Differential Fuzzing** | `AFL++` / `libFuzzer` | Genera harness desde funciones extraídas y ejecuta campañas de fuzzing |

---

## 🏗️ Arquitectura

```
magic/
├── hbaf_ng/                  # Paquete principal
│   ├── desktop.py            # App nativa (CustomTkinter) — entrada principal
│   ├── gui.py                # Web GUI alternativa (FastAPI)
│   ├── config.py             # Configuración tipada
│   ├── core/
│   │   └── orchestrator.py   # Pipeline asyncio + job scheduler
│   ├── static/
│   │   ├── pe_analyzer.py    # Análisis PE con LIEF
│   │   └── iat_rebuilder.py  # Reconstrucción IAT
│   ├── symbolic/
│   │   └── deobfuscator.py   # Desofuscación con Angr
│   ├── ml/
│   │   ├── behavior_classifier.py  # ML + RandomForest + IsolationForest
│   │   └── feature_extractor.py    # API call graph → tensores
│   ├── dynamic/
│   │   ├── frida_enhanced.py       # Agente Frida
│   │   └── vmi_controller.py       # DRAKVUF + LibVMI (Ring -1)
│   ├── dump/
│   │   └── pe_reconstructor.py     # Reconstrucción de PE desde memoria
│   └── next/                 # Módulos avanzados (18 sub-módulos)
│       ├── c2_extractor.py   # Extracción de C2
│       ├── binary_search.py  # Búsqueda semántica con CodeBERT
│       ├── gnn_classifier.py # Red neuronal de grafos
│       └── ... (15 más)
├── run.bat                   # Lanzador Windows
├── build.bat                 # Compilación a .exe
├── build_entry.py            # Entry point para PyInstaller
├── requirements.txt          # Dependencias
├── .gitignore
└── README.md
```

---

## 🔧 Compilar desde código

```
git clone https://github.com/tu-usuario/hbaf-ng.git
cd hbaf-ng
pip install -r requirements.txt
python -m hbaf_ng.desktop
```

Para compilar el .exe:

```
pip install pyinstaller
build.bat
```

El .exe se genera en `HBAF_NG_v3/HBAF_NG_v3.exe` (~180 MB, autocontenido).

---

## 🛡️ ¿Por qué es "indetectable"?

1. **Modo usuario**: El agente Frida parchea el PEB (`BeingDebugged`, `NtGlobalFlag`, `ProcessHeap`) y hookea `IsDebuggerPresent`, `CheckRemoteDebuggerPresent`, `NtQueryInformationProcess` antes de que el binario ejecute cualquier código.
2. **Ring -1 (VMI)**: DRAKVUF/LibVMI leen la memoria desde el hipervisor. El sistema operativo invitado NO puede detectar el análisis.
3. **Intel PT**: El traceo por Processor Trace ocurre a nivel de CPU, sin software en el guest.

---

## 📄 Licencia

Uso educativo y de investigación. El autor no se responsabiliza del uso indebido de esta herramienta.
