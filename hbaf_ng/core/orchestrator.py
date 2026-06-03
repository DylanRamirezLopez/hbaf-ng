"""Async orchestrator with composable analysis pipelines and parallel job execution."""

import asyncio
import logging
import time
import json
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import (
    Any, Awaitable, Callable, Dict, Generic, List,
    Optional, Protocol, Set, Tuple, TypeVar, Union,
)

from ..config import HBAFConfig


log = logging.getLogger('HBAF-NG.Orch')


T = TypeVar('T')


class PipelineStage(Protocol[T]):
    name: str

    async def execute(self, ctx: 'AnalysisContext') -> T:
        ...


@dataclass
class AnalysisContext:
    binary_path: Path
    config: HBAFConfig
    output_dir: Path
    artifacts: Dict[str, Any] = field(default_factory=dict)
    start_time: float = field(default_factory=time.time)
    errors: List[str] = field(default_factory=list)
    _cancel_requested: bool = False

    def cancel(self) -> None:
        self._cancel_requested = True

    @property
    def cancelled(self) -> bool:
        return self._cancel_requested

    def elapsed(self) -> float:
        return time.time() - self.start_time


@dataclass
class Report:
    pipeline_name: str
    binary: str
    timestamp: str
    duration: float
    stages: Dict[str, Any]
    errors: List[str]
    summary_text: str = ''

    def summary(self) -> str:
        return self.summary_text or (
            f"Pipeline '{self.pipeline_name}' | "
            f"{'OK' if not self.errors else f'{len(self.errors)} errors'} | "
            f"{self.duration:.1f}s"
        )

    def to_json(self, path: Path) -> None:
        with open(path, 'w') as f:
            json.dump({
                'pipeline': self.pipeline_name,
                'binary': self.binary,
                'timestamp': self.timestamp,
                'duration': self.duration,
                'stages': self._serialize(self.stages),
                'errors': self.errors,
            }, f, indent=2, default=str)

    def _serialize(self, obj: Any) -> Any:
        if isinstance(obj, dict):
            return {k: self._serialize(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self._serialize(v) for v in obj]
        if isinstance(obj, bytes):
            return obj.hex()[:128]
        return obj


class Pipeline:
    """A sequential chain of analysis stages."""

    def __init__(self, name: str, stages: List[PipelineStage]):
        self.name = name
        self.stages = stages

    async def run(self, ctx: AnalysisContext) -> Dict[str, Any]:
        log.info(f"[Pipeline:{self.name}] Starting ({len(self.stages)} stages)")
        results: Dict[str, Any] = {}
        for stage in self.stages:
            if ctx.cancelled:
                log.warning(f"[Pipeline:{self.name}] Cancelled before stage '{stage.name}'")
                break
            try:
                log.info(f"[Pipeline:{self.name}] Stage: {stage.name}")
                t0 = time.time()
                result = await stage.execute(ctx)
                elapsed = time.time() - t0
                results[stage.name] = {
                    'status': 'ok',
                    'duration': round(elapsed, 3),
                    'result': result,
                }
                log.info(f"[Pipeline:{self.name}] Stage '{stage.name}' OK ({elapsed:.2f}s)")
            except asyncio.CancelledError:
                results[stage.name] = {'status': 'cancelled'}
                break
            except Exception as e:
                log.error(f"[Pipeline:{self.name}] Stage '{stage.name}' failed: {e}")
                results[stage.name] = {'status': 'error', 'error': str(e)}
                ctx.errors.append(f"{stage.name}: {e}")
        return results


class CompositeStage(PipelineStage):
    """A stage that runs sub-stages in parallel or sequence."""

    def __init__(
        self,
        name: str,
        stages: List[PipelineStage],
        parallel: bool = False,
    ):
        self.name = name
        self.stages = stages
        self.parallel = parallel

    async def execute(self, ctx: AnalysisContext) -> Dict[str, Any]:
        if self.parallel:
            tasks = [stage.execute(ctx) for stage in self.stages]
            results = await asyncio.gather(*tasks, return_exceptions=True)
            return {
                stage.name: (
                    {'status': 'error', 'error': str(r)} if isinstance(r, Exception)
                    else {'status': 'ok', 'result': r}
                )
                for stage, r in zip(self.stages, results)
            }
        results = {}
        for stage in self.stages:
            results[stage.name] = await stage.execute(ctx)
        return results


class JobScheduler:
    """Manages concurrent analysis of multiple binaries."""

    def __init__(self, max_concurrent: int = 4):
        self.max_concurrent = max_concurrent
        self._semaphore = asyncio.Semaphore(max_concurrent)
        self._results: List[Report] = []

    async def submit(
        self,
        pipeline: Pipeline,
        ctx: AnalysisContext,
        priority: int = 0,
    ) -> Report:
        async with self._semaphore:
            log.info(f"[Scheduler] Job started: {ctx.binary_path.name}")
            t0 = time.time()
            stages_result = await pipeline.run(ctx)
            duration = time.time() - t0
            report = Report(
                pipeline_name=pipeline.name,
                binary=str(ctx.binary_path),
                timestamp=datetime.now().isoformat(),
                duration=duration,
                stages=stages_result,
                errors=ctx.errors,
            )
            self._results.append(report)
            log.info(f"[Scheduler] Job done: {ctx.binary_path.name} ({duration:.1f}s)")
            return report

    async def submit_batch(
        self,
        binaries: List[Path],
        pipeline_factory: Callable[[Path], Tuple[Pipeline, AnalysisContext]],
    ) -> List[Report]:
        tasks = []
        for bin_path in binaries:
            pipe, ctx = pipeline_factory(bin_path)
            tasks.append(self.submit(pipe, ctx))
        return await asyncio.gather(*tasks)


class Orchestrator:
    """Top-level orchestrator that wires stages into pipelines and runs them."""

    def __init__(self, config: HBAFConfig):
        self.config = config
        self.scheduler = JobScheduler(config.max_concurrent_jobs)
        self._setup_logging()

    def _setup_logging(self) -> None:
        level = getattr(logging, self.config.log_level.value, logging.INFO)
        logging.basicConfig(
            level=level,
            format='%(asctime)s [%(levelname)s] %(name)s: %(message)s',
            handlers=[
                logging.StreamHandler(),
                logging.FileHandler(
                    self.config.output.directory / 'hbaf_ng.log',
                    mode='w',
                ),
            ],
        )

    async def run_pipeline(
        self,
        symbolic: bool = False,
        ml: bool = False,
        vmi: bool = False,
        rebuild_iat: bool = False,
        static: bool = False,
    ) -> Report:
        ctx = AnalysisContext(
            binary_path=self.config.binary_path,
            config=self.config,
            output_dir=self.config.output.directory,
        )
        ctx.output_dir.mkdir(parents=True, exist_ok=True)

        stages: List[PipelineStage] = []

        if static:
            from ..static.pe_analyzer import PEEnhancedAnalyzer
            stages.append(PEEnhancedAnalyzer(self.config))

        if symbolic and self.config.symbolic.enabled:
            from ..symbolic.deobfuscator import SymbolicDeobfuscator
            stages.append(SymbolicDeobfuscator(self.config))

        if ml and self.config.ml.enabled:
            from ..ml.behavior_classifier import MLBehaviorClassifier
            stages.append(MLBehaviorClassifier(self.config))

        if vmi and self.config.vmi.enabled:
            from ..dynamic.vmi_controller import VMIController
            stages.append(VMIController(self.config))

        if rebuild_iat and self.config.iat.enabled:
            from ..static.iat_rebuilder import IATRebuilder
            stages.append(IATRebuilder(self.config))

        if not stages:
            log.warning("No stages selected. Running default: static + symbolic + iat")
            from ..static.iat_rebuilder import IATRebuilder
            from ..symbolic.deobfuscator import SymbolicDeobfuscator
            from ..static.pe_analyzer import PEEnhancedAnalyzer
            stages = [
                PEEnhancedAnalyzer(self.config),
                SymbolicDeobfuscator(self.config),
                IATRebuilder(self.config),
            ]

        pipeline = Pipeline('hbaf-ng-full', stages)
        return await self.scheduler.submit(pipeline, ctx)

    async def run_batch(
        self,
        binary_paths: List[Path],
        pipeline_name: str = 'hbaf-ng-batch',
    ) -> List[Report]:
        def factory(bp: Path) -> Tuple[Pipeline, AnalysisContext]:
            cfg = HBAFConfig.default(str(bp))
            ctx = AnalysisContext(binary_path=bp, config=cfg, output_dir=cfg.output.directory)
            from ..static.iat_rebuilder import IATRebuilder
            from ..symbolic.deobfuscator import SymbolicDeobfuscator
            from ..static.pe_analyzer import PEEnhancedAnalyzer
            pipe = Pipeline(pipeline_name, [
                PEEnhancedAnalyzer(cfg),
                SymbolicDeobfuscator(cfg),
                IATRebuilder(cfg),
            ])
            return pipe, ctx

        return await self.scheduler.submit_batch(binary_paths, factory)
