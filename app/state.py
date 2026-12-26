from collections import defaultdict, deque
from dataclasses import dataclass


@dataclass
class LlmCircuitState:
    is_open: bool = False
    failure_count: int = 0


class AppState:
    def __init__(self):
        self.request_timestamps = deque(maxlen=10000)
        self.error_event_timestamps = deque(maxlen=10000)
        self.failed_attempts = {}
        self.request_paths = {}
        self.attack_history = []
        self.rate_limited_ips = {}
        self.monitored_websites = {}
        self.website_health_history = defaultdict(lambda: deque(maxlen=100))
        self.website_incidents = deque(maxlen=1000)
        self.active_monitoring_tasks = {}
        self.ollama_available = False

        self.llm_circuit_state = LlmCircuitState()
        self.http_client = None

app_state = AppState()