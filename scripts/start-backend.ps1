$ErrorActionPreference = "Stop"
Write-Host "Starting Pentest Memory Backend on http://127.0.0.1:8742 ..."
uv run uvicorn backend.api.app:create_app --factory --host 127.0.0.1 --port 8742
