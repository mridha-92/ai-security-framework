import asyncio
import logging
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Set
from enum import Enum, auto

logger = logging.getLogger(__name__)


class Priority(Enum):
    LOW = 0
    MEDIUM = 1
    HIGH = 2
    CRITICAL = 3


@dataclass(order=True)
class WorkItem:
    priority: Priority
    created_at: float = field(default_factory=time.time)
    task_id: str = ""
    module: str = ""
    target: str = ""
    callback: Optional[Callable] = None

    def __hash__(self):
        return hash((self.task_id, self.module, self.target))


class DynamicWorkerPool:
    def __init__(self, min_workers: int = 10, max_workers: int = 200):
        self.min_workers = min_workers
        self.max_workers = max_workers
        self.current_workers = min_workers
        self.active_workers: Set[asyncio.Task] = set()
        self._lock = asyncio.Lock()

    async def scale_up(self, count: int = 10) -> None:
        async with self._lock:
            self.current_workers = min(self.current_workers + count, self.max_workers)

    async def scale_down(self, count: int = 10) -> None:
        async with self._lock:
            self.current_workers = max(self.current_workers - count, self.min_workers)

    async def adjust(self, queue_size: int) -> None:
        if queue_size > self.current_workers * 2 and self.current_workers < self.max_workers:
            await self.scale_up(min(20, self.max_workers - self.current_workers))
        elif queue_size < self.current_workers // 4 and self.current_workers > self.min_workers:
            await self.scale_down(min(10, self.current_workers - self.min_workers))


class Orchestrator:
    def __init__(self, engine=None):
        self.engine = engine
        self.work_queue: asyncio.PriorityQueue = asyncio.PriorityQueue()
        self.pool = DynamicWorkerPool()
        self.progress: Dict[str, float] = defaultdict(float)
        self.module_results: Dict[str, Dict[str, Any]] = defaultdict(dict)
        self._running = False
        self._workers: List[asyncio.Task] = []

    async def start(self) -> None:
        self._running = True
        for _ in range(self.pool.min_workers):
            worker = asyncio.create_task(self._worker_loop())
            self._workers.append(worker)

    async def stop(self) -> None:
        self._running = False
        for worker in self._workers:
            worker.cancel()
        await asyncio.gather(*self._workers, return_exceptions=True)
        self._workers.clear()

    async def enqueue(self, item: WorkItem) -> None:
        await self.work_queue.put(item)
        await self.pool.adjust(self.work_queue.qsize())

    async def _worker_loop(self) -> None:
        while self._running:
            try:
                item = await asyncio.wait_for(self.work_queue.get(), timeout=1.0)
                try:
                    if item.callback:
                        await item.callback(item)
                    self.progress[item.task_id] = min(
                        self.progress.get(item.task_id, 0) + 5.0, 100.0
                    )
                except Exception as e:
                    logger.error(f"Worker failed on task {item.task_id}: {e}")
                finally:
                    self.work_queue.task_done()
            except asyncio.TimeoutError:
                continue
            except asyncio.CancelledError:
                break

    async def run_scan(self, target: str, profile: str = "default") -> str:
        if not self.engine:
            raise RuntimeError("Orchestrator has no engine attached")
        task_id = await self.engine.submit(target, profile)
        return task_id

    async def get_progress(self, task_id: str) -> Dict[str, Any]:
        task = await self.engine.get_status(task_id) if self.engine else None
        if task:
            return {
                "task_id": task.task_id,
                "status": task.status.value,
                "progress": task.progress,
                "created_at": task.created_at,
                "completed_at": task.completed_at,
                "error": task.error,
                "module_progress": dict(self.progress),
            }
        return {}

    async def get_results(self, task_id: str) -> Dict[str, Any]:
        task = await self.engine.get_status(task_id) if self.engine else None
        if task:
            return {
                "task_id": task.task_id,
                "target": task.target,
                "status": task.status.value,
                "results": task.results,
                "module_results": dict(self.module_results),
            }
        return {}

    def get_metrics(self) -> Dict[str, Any]:
        return {
            "pool_size": self.pool.current_workers,
            "queue_size": self.work_queue.qsize(),
            "active_workers": len(self.pool.active_workers),
            "engine_metrics": self.engine.get_metrics() if self.engine else {},
        }
