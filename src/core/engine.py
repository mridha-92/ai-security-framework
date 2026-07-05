import asyncio
import logging
import time
import uuid
from typing import Any, Dict, List, Optional
from dataclasses import dataclass, field
from enum import Enum

logger = logging.getLogger(__name__)


class ScanStatus(Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


@dataclass
class ScanTask:
    task_id: str
    target: str
    profile: str
    status: ScanStatus = ScanStatus.PENDING
    progress: float = 0.0
    created_at: float = field(default_factory=time.time)
    completed_at: Optional[float] = None
    results: Dict[str, Any] = field(default_factory=dict)
    error: Optional[str] = None


class ScanEngine:
    def __init__(self, max_workers: int = 100):
        self.max_workers = max_workers
        self.semaphore = asyncio.Semaphore(max_workers)
        self.tasks: Dict[str, ScanTask] = {}
        self._shutdown = False

    async def submit(self, target: str, profile: str = "default") -> str:
        task_id = str(uuid.uuid4())
        task = ScanTask(task_id=task_id, target=target, profile=profile)
        self.tasks[task_id] = task
        asyncio.create_task(self._execute(task))
        return task_id

    async def _execute(self, task: ScanTask) -> None:
        if self._shutdown:
            task.status = ScanStatus.CANCELLED
            return
        async with self.semaphore:
            task.status = ScanStatus.RUNNING
            try:
                from src.discovery.endpoint_scanner import EndpointScanner
                from src.discovery.flow_mapper import FlowMapper
                from src.discovery.parameter_analyzer import ParameterAnalyzer
                from src.scanners.token_analyzer import TokenAnalyzer
                from src.scanners.rate_limiter import RateLimiter
                from src.scanners.logic_tester import LogicTester
                from src.scanners.header_injector import HeaderInjector
                from src.scanners.session_handler import SessionHandler
                from src.ai.anomaly_detector import AnomalyDetector
                from src.ai.pattern_recognizer import PatternRecognizer
                from src.exploit.poc_generator import POCGenerator

                task.progress = 10.0
                endpoints = await EndpointScanner().discover(task.target)
                task.results["endpoints_discovered"] = len(endpoints)

                task.progress = 25.0
                for endpoint in endpoints:
                    params = await ParameterAnalyzer().analyze(endpoint)
                    endpoint["parameters"] = params

                task.progress = 40.0
                flow = await FlowMapper().map_flow(endpoints)
                task.results["flow"] = flow

                task.progress = 55.0
                token_findings = await TokenAnalyzer().analyze(flow)
                task.results["token_findings"] = token_findings

                task.progress = 65.0
                rate_findings = await RateLimiter().test(flow)
                task.results["rate_limit_findings"] = rate_findings

                task.progress = 75.0
                logic_findings = await LogicTester().test(flow)
                task.results["logic_findings"] = logic_findings

                task.progress = 80.0
                header_findings = await HeaderInjector().test(flow)
                task.results["header_findings"] = header_findings

                task.progress = 85.0
                session_findings = await SessionHandler().test(flow)
                task.results["session_findings"] = session_findings

                task.progress = 90.0
                anomaly_findings = await AnomalyDetector().analyze(flow, task.results)
                task.results["anomaly_findings"] = anomaly_findings

                pattern_findings = await PatternRecognizer().analyze(flow, task.results)
                task.results["pattern_findings"] = pattern_findings

                task.progress = 95.0
                poc = await POCGenerator().generate(task.results)
                task.results["proofs_of_concept"] = poc

                task.progress = 100.0
                task.status = ScanStatus.COMPLETED
            except asyncio.CancelledError:
                task.status = ScanStatus.CANCELLED
                task.error = "Scan cancelled"
            except Exception as e:
                task.status = ScanStatus.FAILED
                task.error = str(e)
                logger.exception(f"Scan {task.task_id} failed: {e}")
            finally:
                task.completed_at = time.time()

    async def get_status(self, task_id: str) -> Optional[ScanTask]:
        return self.tasks.get(task_id)

    async def cancel(self, task_id: str) -> bool:
        task = self.tasks.get(task_id)
        if task and task.status == ScanStatus.RUNNING:
            task.status = ScanStatus.CANCELLED
            return True
        return False

    async def shutdown(self) -> None:
        self._shutdown = True
        for task_id in list(self.tasks.keys()):
            await self.cancel(task_id)

    def get_metrics(self) -> Dict[str, Any]:
        statuses = [t.status for t in self.tasks.values()]
        return {
            "total_tasks": len(self.tasks),
            "completed": sum(1 for s in statuses if s == ScanStatus.COMPLETED),
            "running": sum(1 for s in statuses if s == ScanStatus.RUNNING),
            "failed": sum(1 for s in statuses if s == ScanStatus.FAILED),
            "pending": sum(1 for s in statuses if s == ScanStatus.PENDING),
            "cancelled": sum(1 for s in statuses if s == ScanStatus.CANCELLED),
            "max_workers": self.max_workers,
        }
