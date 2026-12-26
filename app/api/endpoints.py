import logging
import time
from datetime import datetime, timezone
from types import SimpleNamespace
from fastapi import APIRouter, BackgroundTasks, HTTPException, Request
from fastapi.responses import Response

from ..state import app_state
from ..models import EventData, ReportRequest, WebsiteMonitorConfig
from ..utils import log_secure_attack_event
from ..services.detection import (
    detect_dos_static,
    detect_static_patterns,
    detect_velocity_anomaly,
    detect_llm_anomaly
)
from ..services.monitoring import start_website_monitoring
from ..services.reporting import create_pdf_report
from ..services.simulation import run_simulation_background_task
from .websocket import broadcast_attack_event

router = APIRouter()
logger = logging.getLogger(__name__)


async def process_event(event_data: EventData, ip: str):
    data = event_data.model_dump()
    event = SimpleNamespace(
        data={**event_data.data, "event_type": event_data.event_type},
        model_dump=lambda: {**data, "source_ip": ip},
    )

    timestamp = time.time()
    app_state.request_timestamps.append(timestamp)

    for detector in [
        detect_dos_static,
        detect_static_patterns,
        detect_velocity_anomaly,
        detect_llm_anomaly,
    ]:
        result = await detector(event)

        if result:
            attack = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "source_ip": ip,
                **result
            }

            app_state.attack_history.append(attack)
            if len(app_state.attack_history) > 1000:
                del app_state.attack_history[:-1000]
            app_state.error_event_timestamps.append(timestamp)
            log_secure_attack_event(attack)

            await broadcast_attack_event(attack)
            return attack

    return None


@router.post("/ingest")
async def ingest(event: EventData, request: Request):
    ip = event.source_ip or (request.client.host if request.client else "Unknown")
    result = await process_event(event, ip)

    return result or {"status": "safe"}


@router.post("/log_event")
async def log_event(event: EventData, request: Request):
    ip = event.source_ip or (request.client.host if request.client else "Unknown")
    result = await process_event(event, ip)

    return result or {"status": "safe"}


@router.get("/attack_log")
async def attack_log():
    return app_state.attack_history[-1000:]


@router.post("/run_simulation", status_code=202)
async def run_simulation(background_tasks: BackgroundTasks):
    background_tasks.add_task(run_simulation_background_task)
    return {"status": "started", "message": "Local generated-event simulation started."}


@router.post("/download_report")
async def download_report(report: ReportRequest):
    try:
        pdf = create_pdf_report(
            "Report generated from the security events recorded by this dashboard.",
            {
                "total_threat_events": len(app_state.attack_history),
                "active_blocks": len(app_state.rate_limited_ips),
            },
            report.trend_chart_img,
            report.severity_chart_img,
        )
    except Exception as exc:
        logger.exception("Security report generation failed")
        raise HTTPException(status_code=500, detail="Unable to generate the report") from exc
    return Response(
        content=pdf,
        media_type="application/pdf",
        headers={"Content-Disposition": 'attachment; filename="security-report.pdf"'},
    )


@router.post("/monitor/website", status_code=202)
async def monitor_website(config: WebsiteMonitorConfig):
    result = await start_website_monitoring(config.url, config)
    return result
