$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
$python = Join-Path $root ".venv\Scripts\python.exe"
if (-not (Test-Path $python)) {
    throw "Python virtualenv not found at $python. Run 'uv sync --extra dev' in $root first."
}

$env:PYTHONPATH = $root

# Stop any stale Pentest Memory processes still holding ports 8742 or 5173
foreach ($p in @(8742, 5173)) {
    $listeners = Get-NetTCPConnection -LocalPort $p -State Listen -ErrorAction SilentlyContinue
    foreach ($l in $listeners) {
        $proc = Get-CimInstance Win32_Process -Filter "ProcessId = $($l.OwningProcess)" -ErrorAction SilentlyContinue
        if ($proc -and (($proc.CommandLine -like "*backend.api.main*") -or ($proc.CommandLine -like "*PenMem*" -and $proc.CommandLine -like "*vite*"))) {
            Write-Host "Stopping stale Pentest Memory process on port $p (PID $($l.OwningProcess))..."
            Stop-Process -Id $l.OwningProcess -Force -ErrorAction SilentlyContinue
            Start-Sleep -Milliseconds 300
        } elseif ($proc) {
            throw "Port $p is already in use by PID $($l.OwningProcess) ($($proc.Name)). Free port $p and retry."
        }
    }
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

Push-Location (Join-Path $root "apps\desktop")
try {
    Start-Sleep -Seconds 2
    Write-Host "Starting Pentest Memory Desktop UI on http://127.0.0.1:5173 ..."
    Write-Host "Open http://127.0.0.1:5173 in your browser."
    npm run dev
}
finally {
    Pop-Location
    if ($backend -and -not $backend.HasExited) {
        Write-Host "Stopping Pentest Memory Backend..."
        Stop-Process -Id $backend.Id -Force -ErrorAction SilentlyContinue
    }
}
