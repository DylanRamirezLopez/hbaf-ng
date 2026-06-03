"""Central configuration for the HBAF Next-Gen framework."""

from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Dict, Any
from enum import Enum


class LogLevel(Enum):
    DEBUG = 'DEBUG'
    INFO = 'INFO'
    WARNING = 'WARNING'
    ERROR = 'ERROR'
    QUIET = 'QUIET'


class VMIProvider(Enum):
    DRAKVUF = 'drakvuf'
    LIBVMI = 'libvmi'
    NONE = 'none'


@dataclass
class SymbolicConfig:
    enabled: bool = True
    timeout: int = 120
    max_blocks: int = 500
    use_veritesting: bool = True
    cff_resolution: bool = True
    opaque_predicate_elimination: bool = True
    deobfuscation_depth: str = 'aggressive'  # 'light', 'normal', 'aggressive'


@dataclass
class MLConfig:
    enabled: bool = True
    model_path: Optional[Path] = None
    feature_ngram_range: tuple = (2, 4)
    confidence_threshold: float = 0.75
    anomaly_detection: bool = True
    online_learning: bool = False
    ensemble_size: int = 100


@dataclass
class VMIConfig:
    enabled: bool = False
    provider: VMIProvider = VMIProvider.NONE
    vm_name: str = 'analysis-vm'
    libvirt_uri: str = 'qemu:///system'
    snapshot_name: str = 'clean-state'
    memory_dump_interval: float = 1.0
    kernel_analysis: bool = False
    rekall_profile: Optional[str] = None


@dataclass
class IATRebuildConfig:
    enabled: bool = True
    scan_depth: str = 'deep'
    heuristic_resolution: bool = True
    use_api_schema: bool = True
    output_working_pe: bool = True


@dataclass
class DynamicConfig:
    timeout: int = 60
    spawn: bool = True
    attach_pid: Optional[int] = None
    argv: List[str] = field(default_factory=list)
    env: Dict[str, str] = field(default_factory=dict)
    capture_all_memory: bool = False
    stall_on_injection: bool = True


@dataclass
class OutputConfig:
    directory: Path = Path('./hbaf_ng_output')
    verbose: bool = False
    json_report: bool = True
    html_report: bool = False
    keep_dumps: bool = True


@dataclass
class HBAFConfig:
    binary_path: Path = Path()
    symbolic: SymbolicConfig = field(default_factory=SymbolicConfig)
    ml: MLConfig = field(default_factory=MLConfig)
    vmi: VMIConfig = field(default_factory=VMIConfig)
    iat: IATRebuildConfig = field(default_factory=IATRebuildConfig)
    dynamic: DynamicConfig = field(default_factory=DynamicConfig)
    output: OutputConfig = field(default_factory=OutputConfig)
    log_level: LogLevel = LogLevel.INFO
    max_concurrent_jobs: int = 4

    @classmethod
    def default(cls, binary_path: str) -> 'HBAFConfig':
        return cls(binary_path=Path(binary_path).resolve())
