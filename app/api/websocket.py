import asyncio
import logging
import time
from typing import List
from fastapi import WebSocket
from ..state import app_state

logger = logging.getLogger("Runner")


class ConnectionManager:
    def __init__(self):
        self.active_connections: List[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    async def broadcast(self, message: dict):
        for connection in list(self.active_connections):
            try:
                await connection.send_json(message)
            except Exception as exc:
                logger.warning("Removing disconnected dashboard websocket: %s", exc)
                self.disconnect(connection)


manager = ConnectionManager()


# ✅ STANDARDIZED ATTACK EVENT
async def broadcast_attack_event(attack_data: dict):
    await manager.broadcast({
        "type": "attack_event",
        "data": attack_data
    })


# ✅ METRICS (FIXED)
async def broadcast_metrics_periodically():
    logger.info("Starting live metrics broadcasting task...")

    while True:
        try:
            now = time.time()

            while app_state.request_timestamps and app_state.request_timestamps[0] <= now - 60:
                app_state.request_timestamps.popleft()
            while app_state.error_event_timestamps and app_state.error_event_timestamps[0] <= now - 60:
                app_state.error_event_timestamps.popleft()

            ai_status = "ONLINE" if app_state.ollama_available else "OFFLINE"
            if app_state.llm_circuit_state.is_open:
                ai_status = "OFFLINE"

            metrics_payload = {
                "type": "metrics_update",
                "requests_per_minute": len(app_state.request_timestamps),
                "error_events_per_minute": len(app_state.error_event_timestamps),
                "total_threats": len(app_state.attack_history),
                "active_ws_clients": len(manager.active_connections),  # 🔥 FIX
                "llm_status": ai_status,
                "llm_reason": (
                    f"Connected to {settings.LLM_MODEL_NAME}"
                    if ai_status == "ONLINE"
                    else "Ollama is unavailable or temporarily paused after repeated errors."
                )
            }

            await manager.broadcast(metrics_payload)
            await asyncio.sleep(1)

        except asyncio.CancelledError:
            break
        except Exception as e:
            logger.error(f"Metrics Broadcast Error: {e}")
            await asyncio.sleep(5)