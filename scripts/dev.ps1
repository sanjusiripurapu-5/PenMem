$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
$python = Join-Path $root ".venv\Scripts\python.exe"
if (-not (Test-Path $python)) {
    throw "Python virtualenv not found at $python. Run 'uv sync --extra dev' in $root first."
}

if (-not $env:PENTEST_MEMORY_API_TOKEN) {
    $bytes = New-Object byte[] 32
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $env:PENTEST_MEMORY_API_TOKEN = [Convert]::ToBase64String($bytes).Replace("+", "-").Replace("/", "_").TrimEnd("=")
}
$env:VITE_PM_LOCAL_TOKEN = $env:PENTEST_MEMORY_API_TOKEN

Write-Host "Starting Pentest Memory Backend on http://127.0.0.1:8742 (per-session token enforced)..."
$backend = Start-Process -FilePath $python `
    -ArgumentList "-m", "backend.api.main" `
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
