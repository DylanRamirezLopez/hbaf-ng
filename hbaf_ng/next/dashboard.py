"""
Web dashboard for real-time analysis visualization.
FastAPI application with WebSocket support for live trace streaming,
interactive graph visualization, and job management.

Features:
  - Real-time API call graph visualization (D3.js force-directed)
  - Live trace stream via WebSocket from Frida/VMI
  - Job queue with progress tracking
  - Historical analysis search and comparison
  - Interactive disassembly viewer
  - REST API for external tool integration
"""

import asyncio
import json
import logging
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

log = logging.getLogger('HBAF-NG.Next.Dashboard')


# ---------------------------------------------------------------------------
# WebSocket Event Manager
# ---------------------------------------------------------------------------

class EventManager:
    """
    Manages WebSocket connections and broadcasts analysis events
    to all connected clients in real time.
    """

    def __init__(self):
        self._connections: Set[Any] = set()
        self._event_buffer: List[Dict[str, Any]] = []
        self._max_buffer: int = 1000
        self.log = logging.getLogger('HBAF-NG.Next.Dashboard.Events')

    async def register(self, websocket: Any) -> None:
        self._connections.add(websocket)
        self.log.info(f"Client connected ({len(self._connections)} total)")

        # Send buffered events to new client
        for evt in self._event_buffer[-50:]:
            try:
                await websocket.send_json(evt)
            except Exception:
                break

    async def unregister(self, websocket: Any) -> None:
        self._connections.discard(websocket)
        self.log.info(f"Client disconnected ({len(self._connections)} remaining)")

    async def broadcast(self, event: Dict[str, Any]) -> None:
        """Broadcast an event to all connected WebSocket clients."""
        self._event_buffer.append(event)
        if len(self._event_buffer) > self._max_buffer:
            self._event_buffer = self._event_buffer[-self._max_buffer:]

        dead: Set[Any] = set()
        for ws in self._connections:
            try:
                await ws.send_json(event)
            except Exception:
                dead.add(ws)

        for ws in dead:
            self._connections.discard(ws)

    async def emit_api_call(self, api: str, pid: int, tid: int, args: Dict[str, Any]) -> None:
        """Emit an API call event to all clients."""
        await self.broadcast({
            'type': 'api_call',
            'data': {
                'api': api,
                'pid': pid,
                'tid': tid,
                'args': args,
                'timestamp': time.time(),
            }
        })

    async def emit_injection(self, api: str, details: Dict[str, Any]) -> None:
        """Emit an injection detection event."""
        await self.broadcast({
            'type': 'injection',
            'severity': 'warning',
            'data': {
                'api': api,
                'details': details,
                'timestamp': time.time(),
            }
        })

    async def emit_ml_result(self, prediction: str, confidence: float) -> None:
        """Emit an ML classification result."""
        await self.broadcast({
            'type': 'ml_classification',
            'data': {
                'prediction': prediction,
                'confidence': confidence,
                'timestamp': time.time(),
            }
        })

    async def emit_coverage(self, coverage: Dict[str, Any]) -> None:
        """Emit code coverage statistics."""
        await self.broadcast({
            'type': 'coverage',
            'data': coverage,
        })

    async def emit_progress(self, stage: str, progress: float, message: str) -> None:
        """Emit pipeline progress update."""
        await self.broadcast({
            'type': 'progress',
            'data': {
                'stage': stage,
                'progress': progress,
                'message': message,
                'timestamp': time.time(),
            }
        })

    async def emit_error(self, source: str, message: str) -> None:
        """Emit an error event."""
        await self.broadcast({
            'type': 'error',
            'severity': 'error',
            'data': {
                'source': source,
                'message': message,
                'timestamp': time.time(),
            }
        })


# ---------------------------------------------------------------------------
# Analysis Job Manager
# ---------------------------------------------------------------------------

@dataclass
class AnalysisJobRecord:
    """A recorded analysis job with full state."""
    id: str
    binary_name: str
    binary_path: str
    status: str = 'pending'  # pending, running, completed, failed
    progress: float = 0.0
    current_stage: str = ''
    started_at: float = 0.0
    completed_at: float = 0.0
    result: Dict[str, Any] = field(default_factory=dict)
    error: str = ''
    events: List[Dict[str, Any]] = field(default_factory=list)


class JobManager:
    """
    Manages analysis jobs with persistent storage.
    Provides CRUD operations and status tracking.
    """

    def __init__(self, storage_dir: Optional[Path] = None):
        self.storage_dir = storage_dir or Path('./dashboard_jobs')
        self.storage_dir.mkdir(parents=True, exist_ok=True)
        self.jobs: Dict[str, AnalysisJobRecord] = {}
        self.log = logging.getLogger('HBAF-NG.Next.Dashboard.Jobs')
        self._load_persisted()

    def create_job(self, binary_path: str) -> AnalysisJobRecord:
        job = AnalysisJobRecord(
            id=str(uuid.uuid4()),
            binary_name=Path(binary_path).name,
            binary_path=binary_path,
            status='pending',
        )
        self.jobs[job.id] = job
        self._persist_job(job)
        self.log.info(f"Job created: {job.id} ({job.binary_name})")
        return job

    def update_job(
        self,
        job_id: str,
        status: Optional[str] = None,
        progress: Optional[float] = None,
        stage: Optional[str] = None,
        result: Optional[Dict[str, Any]] = None,
        error: Optional[str] = None,
    ) -> Optional[AnalysisJobRecord]:
        job = self.jobs.get(job_id)
        if not job:
            return None

        if status:
            job.status = status
            if status == 'running':
                job.started_at = time.time()
            elif status in ('completed', 'failed'):
                job.completed_at = time.time()
        if progress is not None:
            job.progress = progress
        if stage:
            job.current_stage = stage
        if result:
            job.result = result
        if error:
            job.error = error

        self._persist_job(job)
        return job

    def get_job(self, job_id: str) -> Optional[AnalysisJobRecord]:
        return self.jobs.get(job_id)

    def list_jobs(self, limit: int = 50, offset: int = 0) -> List[AnalysisJobRecord]:
        sorted_jobs = sorted(
            self.jobs.values(),
            key=lambda j: j.started_at or 0,
            reverse=True,
        )
        return sorted_jobs[offset:offset + limit]

    def add_event(self, job_id: str, event: Dict[str, Any]) -> None:
        job = self.jobs.get(job_id)
        if job:
            job.events.append(event)
            if len(job.events) > 10000:
                job.events = job.events[-5000:]

    def _persist_job(self, job: AnalysisJobRecord) -> None:
        try:
            path = self.storage_dir / f'{job.id}.json'
            with open(path, 'w') as f:
                json.dump({
                    'id': job.id,
                    'binary_name': job.binary_name,
                    'binary_path': job.binary_path,
                    'status': job.status,
                    'progress': job.progress,
                    'current_stage': job.current_stage,
                    'started_at': job.started_at,
                    'completed_at': job.completed_at,
                    'error': job.error,
                }, f, indent=2)
        except Exception as e:
            self.log.warning(f"Persist failed: {e}")

    def _load_persisted(self) -> None:
        for f in self.storage_dir.glob('*.json'):
            try:
                data = json.loads(f.read_text())
                self.jobs[data['id']] = AnalysisJobRecord(**data)
            except Exception:
                pass


# ---------------------------------------------------------------------------
# FastAPI Application
# ---------------------------------------------------------------------------

class DashboardApp:
    """
    FastAPI web application for the HBAF dashboard.
    
    Provides:
      - WebSocket endpoint for real-time events (/ws)
      - REST API for job management (/api/*)
      - Static file serving for the frontend (/)
      - Live graph data for API call visualization
    """

    def __init__(self, host: str = '0.0.0.0', port: int = 8765):
        self.host = host
        self.port = port
        self.events = EventManager()
        self.jobs = JobManager()
        self.log = logging.getLogger('HBAF-NG.Next.Dashboard')
        self._app: Optional[Any] = None
        self._server: Optional[Any] = None

    def build_app(self):
        """Build the FastAPI application with routes."""
        try:
            from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException
            from fastapi.responses import JSONResponse, HTMLResponse
            from pydantic import BaseModel

            app = FastAPI(
                title='HBAF NG Dashboard',
                version='2.0.0',
                description='Real-time binary analysis visualization',
            )

            # ── WebSocket ──
            @app.websocket('/ws')
            async def websocket_endpoint(ws: WebSocket):
                await ws.accept()
                await self.events.register(ws)
                try:
                    while True:
                        data = await ws.receive_text()
                        msg = json.loads(data)
                        msg_type = msg.get('type', '')
                        if msg_type == 'ping':
                            await ws.send_json({'type': 'pong'})
                except WebSocketDisconnect:
                    pass
                except Exception:
                    pass
                finally:
                    await self.events.unregister(ws)

            # ── API Routes ──
            class JobCreateRequest(BaseModel):
                binary_path: str

            @app.post('/api/jobs')
            async def create_job(req: JobCreateRequest):
                job = self.jobs.create_job(req.binary_path)
                return JSONResponse({
                    'id': job.id,
                    'status': job.status,
                    'binary_name': job.binary_name,
                }, status_code=201)

            @app.get('/api/jobs')
            async def list_jobs(limit: int = 50, offset: int = 0):
                jobs = self.jobs.list_jobs(limit, offset)
                return [
                    {
                        'id': j.id,
                        'binary_name': j.binary_name,
                        'status': j.status,
                        'progress': j.progress,
                        'current_stage': j.current_stage,
                        'started_at': j.started_at,
                        'completed_at': j.completed_at,
                        'error': j.error,
                    }
                    for j in jobs
                ]

            @app.get('/api/jobs/{job_id}')
            async def get_job(job_id: str):
                job = self.jobs.get_job(job_id)
                if not job:
                    raise HTTPException(404, 'Job not found')
                return {
                    'id': job.id,
                    'binary_name': job.binary_name,
                    'status': job.status,
                    'progress': job.progress,
                    'current_stage': job.current_stage,
                    'started_at': job.started_at,
                    'completed_at': job.completed_at,
                    'error': job.error,
                    'result': job.result,
                }

            @app.get('/api/jobs/{job_id}/events')
            async def get_job_events(job_id: str, limit: int = 100):
                job = self.jobs.get_job(job_id)
                if not job:
                    raise HTTPException(404, 'Job not found')
                return job.events[-limit:]

            @app.get('/api/stats')
            async def get_stats():
                jobs = list(self.jobs.jobs.values())
                return {
                    'total_jobs': len(jobs),
                    'completed': sum(1 for j in jobs if j.status == 'completed'),
                    'running': sum(1 for j in jobs if j.status == 'running'),
                    'failed': sum(1 for j in jobs if j.status == 'failed'),
                    'pending': sum(1 for j in jobs if j.status == 'pending'),
                    'connected_clients': len(self.events._connections),
                }

            # ── Frontend ──
            @app.get('/')
            async def index():
                return self._render_index()

            @app.get('/graph')
            async def graph_view():
                return self._render_graph()

            self._app = app
            return app

        except ImportError:
            self.log.warning("FastAPI not installed. Dashboard unavailable.")
            return None

    def _render_index(self) -> str:
        """Render the main dashboard HTML."""
        return """
        <!DOCTYPE html>
        <html>
        <head>
            <title>HBAF NG Dashboard</title>
            <style>
                * { margin: 0; padding: 0; box-sizing: border-box; }
                body { font-family: 'Segoe UI', sans-serif; background: #0d1117; color: #c9d1d9; padding: 20px; }
                .container { max-width: 1400px; margin: 0 auto; }
                h1 { color: #58a6ff; border-bottom: 1px solid #30363d; padding-bottom: 10px; margin-bottom: 20px; }
                .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 16px; }
                .card { background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 16px; }
                .card h3 { color: #58a6ff; margin-bottom: 8px; }
                .stat { font-size: 2em; font-weight: bold; color: #7ee787; }
                table { width: 100%; border-collapse: collapse; }
                th, td { padding: 8px 12px; text-align: left; border-bottom: 1px solid #30363d; }
                th { color: #8b949e; }
                .status-running { color: #d29922; }
                .status-completed { color: #7ee787; }
                .status-failed { color: #f85149; }
                .badge { display: inline-block; padding: 2px 8px; border-radius: 12px; font-size: 0.8em; }
                .badge-api { background: #1f6feb22; color: #58a6ff; }
                .badge-injection { background: #f8514922; color: #f85149; }
                #events { max-height: 400px; overflow-y: auto; font-family: monospace; font-size: 0.85em; }
                .event { padding: 4px 0; border-bottom: 1px solid #21262d; }
                .event-time { color: #8b949e; margin-right: 8px; }
                .ws-indicator { display: inline-block; width: 10px; height: 10px; border-radius: 50%; margin-right: 8px; }
                .ws-connected { background: #7ee787; }
                .ws-disconnected { background: #f85149; }
            </style>
        </head>
        <body>
            <div class="container">
                <h1>HBAF NG — Real-Time Dashboard</h1>
                <span class="ws-indicator" id="wsIndicator"></span>
                <span id="wsStatus">Disconnected</span>

                <div class="grid">
                    <div class="card">
                        <h3>Jobs</h3>
                        <div style="display: flex; gap: 24px;">
                            <div><span class="stat" id="statTotal">0</span><br/>Total</div>
                            <div><span class="stat" id="statRunning" style="color:#d29922;">0</span><br/>Running</div>
                            <div><span class="stat" id="statCompleted" style="color:#7ee787;">0</span><br/>Done</div>
                            <div><span class="stat" id="statFailed" style="color:#f85149;">0</span><br/>Failed</div>
                        </div>
                    </div>
                    <div class="card">
                        <h3>Clients</h3>
                        <div><span class="stat" id="statClients">0</span><br/>Connected</div>
                    </div>
                </div>

                <div class="grid" style="margin-top: 16px;">
                    <div class="card" style="grid-column: span 2;">
                        <h3>Live Event Stream</h3>
                        <div id="events"><em>Waiting for events...</em></div>
                    </div>
                    <div class="card">
                        <h3>Jobs</h3>
                        <table>
                            <thead><tr><th>Binary</th><th>Status</th><th>Progress</th></tr></thead>
                            <tbody id="jobsTable"><tr><td colspan="3"><em>No jobs</em></td></tr></tbody>
                        </table>
                    </div>
                </div>
            </div>

            <script>
                const ws = new WebSocket('ws://' + location.host + '/ws');
                const indicator = document.getElementById('wsIndicator');
                const statusEl = document.getElementById('wsStatus');

                ws.onopen = () => {
                    indicator.className = 'ws-indicator ws-connected';
                    statusEl.textContent = 'Connected';
                };
                ws.onclose = () => {
                    indicator.className = 'ws-indicator ws-disconnected';
                    statusEl.textContent = 'Disconnected (reconnecting...)';
                    setTimeout(() => location.reload(), 5000);
                };

                ws.onmessage = (msg) => {
                    const evt = JSON.parse(msg.data);
                    handleEvent(evt);
                };

                function handleEvent(evt) {
                    const el = document.getElementById('events');
                    if (el.querySelector('em')) el.innerHTML = '';
                    const div = document.createElement('div');
                    div.className = 'event';
                    const time = new Date().toLocaleTimeString();
                    let badge = '<span class="badge badge-api">API</span>';
                    if (evt.type === 'injection') badge = '<span class="badge badge-injection">INJECT</span>';
                    div.innerHTML = '<span class="event-time">' + time + '</span> ' + badge + ' ' +
                        JSON.stringify(evt.data || evt).slice(0, 200);
                    el.prepend(div);
                    if (el.children.length > 200) el.removeChild(el.lastChild);
                }

                function refreshStats() {
                    fetch('/api/stats').then(r => r.json()).then(d => {
                        document.getElementById('statTotal').textContent = d.total_jobs;
                        document.getElementById('statRunning').textContent = d.running;
                        document.getElementById('statCompleted').textContent = d.completed;
                        document.getElementById('statFailed').textContent = d.failed;
                        document.getElementById('statClients').textContent = d.connected_clients;
                    });
                    fetch('/api/jobs').then(r => r.json()).then(jobs => {
                        const tbody = document.getElementById('jobsTable');
                        tbody.innerHTML = jobs.map(j =>
                            '<tr><td>' + j.binary_name + '</td>' +
                            '<td class="status-' + j.status + '">' + j.status + '</td>' +
                            '<td>' + (j.progress * 100).toFixed(0) + '%</td></tr>'
                        ).join('') || '<tr><td colspan="3"><em>No jobs</em></td></tr>';
                    });
                }

                setInterval(refreshStats, 3000);
                refreshStats();
            </script>
        </body>
        </html>
        """

    def _render_graph(self) -> str:
        """Render the API call graph visualization page."""
        return """
        <!DOCTYPE html>
        <html>
        <head>
            <title>HBAF NG — API Call Graph</title>
            <script src="https://d3js.org/d3.v7.min.js"></script>
            <style>
                body { margin: 0; background: #0d1117; color: #c9d1d9; font-family: monospace; }
                svg { width: 100%; height: 100vh; }
                .node circle { stroke: #58a6ff; stroke-width: 1.5px; }
                .node text { fill: #c9d1d9; font-size: 10px; }
                .link { stroke: #30363d; stroke-opacity: 0.6; }
                .link.injection { stroke: #f85149; stroke-width: 2px; }
            </style>
        </head>
        <body>
            <svg id="graph"></svg>
            <script>
                const ws = new WebSocket('ws://' + location.host + '/ws');
                let nodes = [], links = [];

                ws.onmessage = (msg) => {
                    const evt = JSON.parse(msg.data);
                    if (evt.type === 'api_call' || evt.type === 'injection') {
                        const api = evt.data?.api || 'unknown';
                        if (!nodes.find(n => n.id === api)) {
                            nodes.push({id: api, group: evt.type === 'injection' ? 2 : 1});
                        }
                        if (nodes.length > 1 && links.length < 200) {
                            const prev = nodes[nodes.length - 2]?.id || api;
                            if (prev !== api) {
                                links.push({source: prev, target: api, injection: evt.type === 'injection'});
                            }
                        }
                        updateGraph();
                    }
                };

                const svg = d3.select('#graph');
                let simulation;

                function updateGraph() {
                    if (simulation) simulation.stop();

                    svg.selectAll('*').remove();
                    const g = svg.append('g');

                    simulation = d3.forceSimulation(nodes)
                        .force('link', d3.forceLink(links).id(d => d.id).distance(100))
                        .force('charge', d3.forceManyBody().strength(-200))
                        .force('center', d3.forceCenter(window.innerWidth / 2, window.innerHeight / 2));

                    const link = g.selectAll('.link')
                        .data(links).join('line')
                        .attr('class', d => 'link' + (d.injection ? ' injection' : ''));

                    const node = g.selectAll('.node')
                        .data(nodes).join('g')
                        .attr('class', 'node')
                        .call(d3.drag()
                            .on('start', (e, d) => { if (!e.active) simulation.alphaTarget(0.3).restart(); d.fx = d.x; d.fy = d.y; })
                            .on('drag', (e, d) => { d.fx = e.x; d.fy = e.y; })
                            .on('end', (e, d) => { if (!e.active) simulation.alphaTarget(0); d.fx = null; d.fy = null; })
                        );

                    node.append('circle')
                        .attr('r', d => d.group === 2 ? 10 : 6)
                        .attr('fill', d => d.group === 2 ? '#f85149' : '#1f6feb');

                    node.append('text')
                        .text(d => d.id.split('!').pop())
                        .attr('dx', 12).attr('dy', 4);

                    simulation.on('tick', () => {
                        link.attr('x1', d => d.source.x).attr('y1', d => d.source.y)
                            .attr('x2', d => d.target.x).attr('y2', d => d.target.y);
                        node.attr('transform', d => 'translate(' + d.x + ',' + d.y + ')');
                    });
                }
            </script>
        </body>
        </html>
        """

    async def start(self) -> None:
        """Start the FastAPI server."""
        app = self.build_app()
        if app is None:
            self.log.error("Cannot start dashboard: FastAPI not installed")
            return

        try:
            import uvicorn
            config = uvicorn.Config(
                app,
                host=self.host,
                port=self.port,
                log_level='info',
            )
            self._server = uvicorn.Server(config)
            self.log.info(f"Dashboard starting: http://{self.host}:{self.port}")
            await self._server.serve()
        except ImportError:
            self.log.warning("uvicorn not installed. Dashboard unavailable.")
        except Exception as e:
            self.log.error(f"Dashboard start failed: {e}")

    async def stop(self) -> None:
        if self._server:
            await self._server.shutdown()


class DashboardStage:
    """
    Pipeline stage that starts the web dashboard and streams events.
    """

    def __init__(self, host: str = '0.0.0.0', port: int = 8765):
        self.name = 'dashboard'
        self.dashboard = DashboardApp(host, port)
        self.log = logging.getLogger('HBAF-NG.Next.Dashboard')

    async def execute(self, ctx) -> Dict[str, Any]:
        from ..core.orchestrator import AnalysisContext

        result: Dict[str, Any] = {
            'url': f'http://{self.dashboard.host}:{self.dashboard.port}',
            'status': 'starting',
        }

        try:
            asyncio.create_task(self.dashboard.start())
            await asyncio.sleep(1)

            job = self.dashboard.jobs.create_job(str(ctx.binary_path))
            result['job_id'] = job.id
            result['status'] = 'running'

            # Stream events from artifacts to WebSocket
            events = ctx.artifacts.get('api_events', [])
            for evt in events:
                await self.dashboard.events.emit_api_call(
                    evt.get('api', ''),
                    evt.get('pid', 0),
                    evt.get('tid', 0),
                    evt.get('args', {}),
                )

            ml = ctx.artifacts.get('ml_classification', {})
            if ml:
                pred = ml.get('prediction', ml.get('classifications', [{}])[0].get('prediction', ''))
                conf = ml.get('confidence', ml.get('classifications', [{}])[0].get('confidence', 0))
                await self.dashboard.events.emit_ml_result(pred, conf)

            await self.dashboard.events.emit_progress('complete', 1.0, 'Analysis finished')
            result['status'] = 'completed'

        except Exception as e:
            self.log.error(f"Dashboard stage failed: {e}")
            result['status'] = 'error'
            result['error'] = str(e)

        ctx.artifacts['dashboard'] = result
        return result
