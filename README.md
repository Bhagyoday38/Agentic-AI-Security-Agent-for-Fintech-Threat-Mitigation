# Payment Security Monitor

A local prototype that inspects payment-related events with deterministic pattern checks and an optional Ollama classifier. The FastAPI service also provides a live dashboard, event history, a generated-event simulator, website health checks, and PDF export.

> **Prototype only:** this project is not a payment gateway, does not authorize or block real transactions, and is not production-ready. The API has no authentication or authorization. Keep it on a trusted development network; do not send real card data or expose it publicly.

## Run locally

Requirements: Python 3.10+ and a running Ollama instance.

```powershell
python -m pip install -r requirements.txt
ollama pull gemma2:2b
python run.py
```

Open <http://127.0.0.1:8000>. By default, the application binds to loopback. Set `HOST=0.0.0.0` only when you intentionally need other machines to access it.

## Run with Docker Compose

```powershell
docker compose up --build
```

Compose starts Ollama with `gemma2:2b`, then starts the dashboard at <http://127.0.0.1:8000>. The application container binds to all container interfaces so Docker can publish its port. Ollama model download and first inference can take time and require sufficient disk and memory.

## Configuration

Settings can be provided through environment variables:

| Variable | Default | Purpose |
| --- | --- | --- |
| `OLLAMA_URL` | `http://localhost:11434` | Ollama server URL |
| `LLM_MODEL_NAME` | `gemma2:2b` | Model name available to Ollama |
| `LLM_REQUEST_TIMEOUT` | `30` | Inference request timeout in seconds |
| `TIME_WINDOW_SECONDS` | `100` | Traffic-count window for the basic DoS threshold |
| `DOS_ATTACK_THRESHOLD` | `50` | Requests in the window that trigger the DoS heuristic |
| `BRUTE_FORCE_THRESHOLD` | `5` | Failed logins or payment failures per source that trigger an alert |
| `SCANNING_THRESHOLD` | `15` | Unique request paths per source that trigger an alert |
| `LOG_JSON_FILE` | `attack_log.json` | JSON event history file |
| `SLACK_WEBHOOK_URL` | unset | Optional high/critical alert webhook |
| `DISCORD_WEBHOOK_URL` | unset | Optional high/critical alert webhook |

The Docker Compose app service sets `OLLAMA_URL` to the Ollama container hostname. For local Ollama, use the default.

## API and dashboard

- `POST /ingest` and `POST /log_event`: classify a JSON event containing `event_type` and optional `data`, `source_ip`, and `user_id`.
- `GET /attack_log`: retrieve recent detected events.
- `POST /run_simulation`: run the built-in local event simulator.
- `POST /monitor/website`: start periodic health checks for an HTTP(S) URL.
- `POST /download_report`: generate a PDF from dashboard chart images.
- `WS /ws`: receive live threat, metric, website, and simulation updates.

Deterministic signature, traffic-velocity, failed-login, payment-failure, and unique-path checks still operate when Ollama is offline. The local model is an additional heuristic and its output should not be treated as a payment decision.
