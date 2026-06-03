"""
Distributed Analysis Mesh: multi-node orchestration via Redis.
Enables horizontal scaling across a cluster of analysis workers,
each running Frida + static analysis + ML inference.

Architecture:
  - Master: publishes jobs to Redis, collects results
  - Workers: consume jobs, run analysis, publish results
  - Redis: job queue + result store + artifact cache
  - Artifacts: stored on shared filesystem or S3
"""

import asyncio
import json
import logging
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

log = logging.getLogger('HBAF-NG.Next.Mesh')


class JobStatus(Enum):
    PENDING = 'pending'
    RUNNING = 'running'
    COMPLETED = 'completed'
    FAILED = 'failed'


@dataclass
class AnalysisJob:
    id: str
    binary_path: str
    config_json: str
    status: JobStatus = JobStatus.PENDING
    worker_id: str = ''
    result: Dict[str, Any] = field(default_factory=dict)
    error: str = ''
    created_at: float = field(default_factory=time.time)
    completed_at: float = 0.0


class DistributedOrchestrator:
    """
    Redis-based distributed analysis orchestrator.
    
    Master workflow:
      1. Push binary paths as jobs to 'hbaf:jobs' list
      2. Poll 'hbaf:results' for completed analyses
      3. Aggregate results into final report
    
    Worker workflow:
      1. BLPOP from 'hbaf:jobs'
      2. Run analysis pipeline
      3. LPUSH result to 'hbaf:results'
    """

    REDIS_JOB_QUEUE = 'hbaf:jobs'
    REDIS_RESULT_QUEUE = 'hbaf:results'
    REDIS_ARTIFACT_PREFIX = 'hbaf:artifact:'

    def __init__(self, redis_url: str = 'redis://localhost:6379/0'):
        self.redis_url = redis_url
        self._redis = None
        self.worker_id = f'worker-{uuid.uuid4().hex[:8]}'
        self.jobs: Dict[str, AnalysisJob] = {}
        self.log = logging.getLogger('HBAF-NG.Next.Mesh')

    async def _connect(self):
        if self._redis is None:
            try:
                import redis.asyncio as redis_async
                self._redis = await redis_async.from_url(self.redis_url)
                self.log.info(f"Connected to Redis: {self.redis_url}")
            except ImportError:
                self.log.warning("redis-py not available. Install: pip install redis")
                raise
            except Exception as e:
                self.log.error(f"Redis connection failed: {e}")
                raise

    async def publish_jobs(self, binary_paths: List[Path], config_json: str) -> List[str]:
        """Publish analysis jobs to Redis."""
        await self._connect()
        job_ids = []
        for bp in binary_paths:
            job = AnalysisJob(
                id=str(uuid.uuid4()),
                binary_path=str(bp),
                config_json=config_json,
            )
            self.jobs[job.id] = job
            job_ids.append(job.id)
            await self._redis.lpush(
                self.REDIS_JOB_QUEUE,
                json.dumps({'id': job.id, 'binary': job.binary_path, 'config': config_json}),
            )
            self.log.info(f"Published job {job.id}: {bp.name}")
        return job_ids

    async def collect_results(
        self,
        timeout: float = 300.0,
        poll_interval: float = 1.0,
    ) -> Dict[str, AnalysisJob]:
        """Poll for completed job results."""
        await self._connect()
        deadline = time.time() + timeout
        pending = set(self.jobs.keys())

        while pending and time.time() < deadline:
            try:
                result_data = await self._redis.blpop(
                    self.REDIS_RESULT_QUEUE,
                    timeout=int(poll_interval),
                )
                if result_data:
                    _, raw = result_data
                    data = json.loads(raw)
                    job_id = data.get('id', '')
                    if job_id in self.jobs:
                        self.jobs[job_id].status = JobStatus.COMPLETED
                        self.jobs[job_id].result = data.get('result', {})
                        self.jobs[job_id].completed_at = time.time()
                        pending.discard(job_id)
                        self.log.info(f"Result collected: {job_id}")
            except Exception as e:
                self.log.error(f"Result collection error: {e}")
                await asyncio.sleep(poll_interval)

        for pid in pending:
            self.jobs[pid].status = JobStatus.FAILED
            self.jobs[pid].error = 'timeout'
            self.log.warning(f"Job timed out: {pid}")

        return self.jobs

    async def run_worker(
        self,
        pipeline_factory: Callable,
        poll_interval: float = 1.0,
    ) -> None:
        """
        Run as a worker: consume jobs from Redis, execute pipeline, publish results.
        
        Args:
            pipeline_factory: Callable that returns an async pipeline to execute
            poll_interval: Seconds between poll attempts
        """
        await self._connect()
        self.log.info(f"Worker {self.worker_id} started. Waiting for jobs...")

        while True:
            try:
                result = await self._redis.blpop(
                    self.REDIS_JOB_QUEUE,
                    timeout=int(poll_interval),
                )
                if not result:
                    continue

                _, raw = result
                job_data = json.loads(raw)
                job_id = job_data['id']
                binary_path = Path(job_data['binary'])

                self.log.info(f"Worker {self.worker_id} processing job {job_id}: {binary_path.name}")

                # Update status
                await self._redis.set(
                    f'{self.REDIS_ARTIFACT_PREFIX}{job_id}:status',
                    'running',
                )

                try:
                    pipeline = pipeline_factory()
                    from ..core.orchestrator import AnalysisContext
                    from ..config import HBAFConfig
                    cfg = HBAFConfig.default(str(binary_path))
                    ctx = AnalysisContext(
                        binary_path=binary_path,
                        config=cfg,
                        output_dir=cfg.output.directory,
                    )
                    stages = await pipeline.run(ctx)

                    result_data = {
                        'id': job_id,
                        'worker': self.worker_id,
                        'result': stages,
                        'timestamp': time.time(),
                    }
                    await self._redis.lpush(
                        self.REDIS_RESULT_QUEUE,
                        json.dumps(result_data),
                    )
                    self.log.info(f"Job {job_id} completed")

                except Exception as e:
                    self.log.error(f"Job {job_id} failed: {e}")
                    await self._redis.lpush(
                        self.REDIS_RESULT_QUEUE,
                        json.dumps({'id': job_id, 'worker': self.worker_id, 'error': str(e)}),
                    )

            except asyncio.CancelledError:
                self.log.info("Worker shutting down")
                break
            except Exception as e:
                self.log.error(f"Worker error: {e}")
                await asyncio.sleep(1)


class DistributedMeshStage:
    """
    Pipeline stage that distributes analysis across a Redis-backed mesh.
    When running as master, publishes the current binary for remote analysis
    and collects results. When running as worker, processes jobs.
    """

    def __init__(self, mode: str = 'master', redis_url: str = 'redis://localhost:6379/0'):
        self.name = 'distributed_mesh'
        self.mode = mode
        self.redis_url = redis_url
        self.log = logging.getLogger('HBAF-NG.Next.Mesh')

    async def execute(self, ctx) -> Dict[str, Any]:
        from ..core.orchestrator import Orchestrator, AnalysisContext

        result: Dict[str, Any] = {
            'mode': self.mode,
            'redis': self.redis_url,
            'status': 'not_configured',
        }

        try:
            import redis.asyncio
        except ImportError:
            self.log.warning("redis-py not available")
            return result

        orchestrator = DistributedOrchestrator(self.redis_url)

        if self.mode == 'master':
            job_ids = await orchestrator.publish_jobs(
                [ctx.binary_path],
                '{"full": true}',
            )
            jobs = await orchestrator.collect_results(timeout=300)
            result['status'] = 'completed'
            result['jobs_published'] = len(job_ids)
            result['jobs_completed'] = sum(
                1 for j in jobs.values() if j.status == JobStatus.COMPLETED
            )
            result['jobs_failed'] = sum(
                1 for j in jobs.values() if j.status == JobStatus.FAILED
            )

        elif self.mode == 'worker':
            self.log.info("Running as worker. Start via CLI: hbaf-mesh worker")
            result['status'] = 'worker_ready'

        ctx.artifacts['distributed_mesh'] = result
        return result
