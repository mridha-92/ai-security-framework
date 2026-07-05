import logging
import uuid
from typing import Any, Dict, Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from src.core.engine import ScanEngine
from src.core.orchestrator import Orchestrator
from src.report.report_generator import ReportGenerator

logger = logging.getLogger(__name__)

app = FastAPI(
    title="AI Security Framework API",
    description="Automated security testing framework for authentication flows",
    version="1.0.0",
)

engine = ScanEngine(max_workers=100)
orchestrator = Orchestrator(engine=engine)
report_gen = ReportGenerator()


class ScanConfiguration(BaseModel):
    target: str = Field(..., description="Target URL to scan")
    profile: str = Field("default", description="Scanning profile")
    max_concurrency: Optional[int] = Field(None, description="Max concurrent requests")


class ScanResponse(BaseModel):
    scan_id: str
    status: str
    message: str


class StatusResponse(BaseModel):
    scan_id: str
    status: str
    progress: float
    error: Optional[str] = None


@app.on_event("startup")
async def startup():
    await orchestrator.start()


@app.on_event("shutdown")
async def shutdown():
    await orchestrator.stop()
    await engine.shutdown()


@app.post("/api/v1/scan", response_model=ScanResponse)
async def start_scan(config: ScanConfiguration):
    from src.utils.validators import Validators
    errors = Validators.validate_scan_config(config.dict())
    if errors:
        raise HTTPException(status_code=400, detail="; ".join(errors))
    task_id = await orchestrator.run_scan(config.target, config.profile)
    return ScanResponse(
        scan_id=task_id,
        status="started",
        message=f"Scan initiated for {config.target} with profile '{config.profile}'"
    )


@app.get("/api/v1/scan/{scan_id}/status", response_model=StatusResponse)
async def get_scan_status(scan_id: str):
    status = await orchestrator.get_progress(scan_id)
    if not status:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")
    return StatusResponse(
        scan_id=scan_id,
        status=status.get("status", "unknown"),
        progress=status.get("progress", 0),
        error=status.get("error"),
    )


@app.get("/api/v1/scan/{scan_id}/report")
async def get_scan_report(scan_id: str, format: str = "json"):
    results = await orchestrator.get_results(scan_id)
    if not results:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")
    target_info = {"target": results.get("target", ""), "profile": "default"}
    report_path = report_gen.generate(results.get("results", {}), target_info)
    return {"report_id": scan_id, "report_path": str(report_path), "status": results.get("status")}


@app.get("/api/v1/scan/{scan_id}/cancel")
async def cancel_scan(scan_id: str):
    cancelled = await engine.cancel(scan_id)
    if not cancelled:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found or already completed")
    return {"scan_id": scan_id, "status": "cancelled"}


@app.get("/api/v1/metrics")
async def get_metrics():
    return engine.get_metrics()


@app.get("/health")
async def health_check():
    return {"status": "healthy", "service": "ai-security-framework"}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
