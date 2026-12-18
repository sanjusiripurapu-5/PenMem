$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
$python = Join-Path $root ".venv\Scripts\python.exe"
if (-not (Test-Path $python)) {
    throw "Python virtualenv not found at $python. Run 'uv sync --extra dev' in $root first."
}

Write-Host "Starting Pentest Memory Backend on http://127.0.0.1:8742 ..."
$backend = Start-Process -FilePath $python `
    -ArgumentList "-m", "uvicorn", "backend.api.app:create_app", "--factory", "--host", "127.0.0.1", "--port", "8742" `
    -WorkingDirectory $root `
    -PassThru -NoNewWindow

try {
    Start-Sleep -Seconds 2
    Write-Host "Starting Pentest Memory Desktop UI on http://127.0.0.1:5173 ..."
    Set-Location (Join-Path $root "apps\desktop")
    npm run dev
}
finally {
    if ($backend -and -not $backend.HasExited) {
        Write-Host "Stopping Pentest Memory Backend..."
        Stop-Process -Id $backend.Id -Force -ErrorAction SilentlyContinue
    }
}
