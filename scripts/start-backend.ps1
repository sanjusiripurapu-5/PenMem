$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$env:PYTHONPATH = $root
$python = Join-Path $root ".venv\Scripts\python.exe"
if (-not (Test-Path $python)) {
    throw "Python virtualenv not found at $python. Run 'uv sync --extra dev' in $root first."
}
if (-not $env:PENTEST_MEMORY_API_TOKEN) {
    $bytes = New-Object byte[] 32
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $env:PENTEST_MEMORY_API_TOKEN = [Convert]::ToBase64String($bytes).Replace("+", "-").Replace("/", "_").TrimEnd("=")
}
Write-Host "Generated session API token (X-PM-Local-Token): $($env:PENTEST_MEMORY_API_TOKEN)"
Write-Host "Starting Pentest Memory Backend on http://127.0.0.1:8742 from $root ..."
& $python -m backend.api.main
