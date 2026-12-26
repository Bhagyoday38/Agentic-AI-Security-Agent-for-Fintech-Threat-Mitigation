# app/utils.py
import json
import logging
import os
from threading import RLock
from .config import settings

logger = logging.getLogger("Runner." + __name__)
_attack_log_lock = RLock()

GEOLOCATION_ENABLED = False
try:
    from ip2geotools.databases.noncommercial import DbIpCity
    GEOLOCATION_ENABLED = True
except (ImportError, ModuleNotFoundError):
    logger.warning(
        "ip2geotools not detected in current path. Geolocation disabled.")


async def get_location_from_ip(ip: str):
    if not GEOLOCATION_ENABLED or ip in ["127.0.0.1", "localhost", "WEBSITE_MONITOR"]:
        return {"city": "Unknown", "country": "Local"}
    try:
        res = DbIpCity.get(ip, api_key='free')
        return {"city": res.city, "country": res.country}
    except Exception:
        return {"city": "Unknown", "country": "Unknown"}


def log_secure_attack_event(event_report: dict):
    file_path = settings.LOG_JSON_FILE
    with _attack_log_lock:
        try:
            logs = load_secure_attack_events()
            logs.append(event_report)
            with open(file_path, "w", encoding="utf-8") as log_file:
                json.dump(logs[-1000:], log_file, indent=2)
        except (OSError, TypeError, ValueError) as exc:
            logger.error("Failed to write attack log %s: %s", file_path, exc)


def load_secure_attack_events() -> list[dict]:
    file_path = settings.LOG_JSON_FILE
    if not os.path.exists(file_path):
        return []
    with _attack_log_lock:
        try:
            with open(file_path, "r", encoding="utf-8") as log_file:
                content = log_file.read()
            if not content.strip():
                return []
            logs = json.loads(content)
            if not isinstance(logs, list):
                raise ValueError("Attack log must contain a JSON list")
            return [item for item in logs if isinstance(item, dict)][-1000:]
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            logger.error("Unable to load attack log %s: %s", file_path, exc)
            return []
