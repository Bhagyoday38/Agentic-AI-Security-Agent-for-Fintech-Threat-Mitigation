import logging
import asyncio
import httpx
import os
import sys
from contextlib import asynccontextmanager, suppress
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse

from .config import settings
from .state import app_state
from .utils import load_secure_attack_events
from .api.endpoints import router as api_router
from .api.websocket import manager, broadcast_metrics_periodically
from .services.monitoring import stop_all_monitoring


if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsProactorEventLoopPolicy())


async def ollama_health_monitor():
    while True:
        try:
            response = await app_state.http_client.get(settings.OLLAMA_URL, timeout=5.0)
            response.raise_for_status()
            app_state.ollama_available = True
            if app_state.llm_circuit_state.is_open:
                app_state.llm_circuit_state.is_open = False
                app_state.llm_circuit_state.failure_count = 0
                logging.info("Ollama recovered; circuit closed.")
        except httpx.HTTPError as exc:
            app_state.ollama_available = False
            logging.warning("Ollama health check failed: %s", exc)
        await asyncio.sleep(10)


@asynccontextmanager
async def lifespan(app: FastAPI):
    app_state.attack_history = load_secure_attack_events()
    client = httpx.AsyncClient(timeout=httpx.Timeout(100.0))
    app_state.http_client = client

    metrics_task = asyncio.create_task(broadcast_metrics_periodically())
    health_task = asyncio.create_task(ollama_health_monitor())

    try:
        yield
    finally:
        metrics_task.cancel()
        health_task.cancel()
        with suppress(asyncio.CancelledError):
            await asyncio.gather(metrics_task, health_task)
        await stop_all_monitoring()
        await client.aclose()
        app_state.http_client = None


app = FastAPI(title="AI Security Agent", lifespan=lifespan)


app.include_router(api_router)


@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await manager.connect(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        manager.disconnect(websocket)


static_path = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "static"
)

if os.path.exists(static_path):
    app.mount("/static", StaticFiles(directory=static_path), name="static")


@app.get("/")
async def get_index():
    index_file = os.path.join(static_path, "index.html")
    if os.path.exists(index_file):
        return FileResponse(index_file)

    return {"message": "Static index.html not found. Check your folder structure."}
