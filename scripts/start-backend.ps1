$ErrorActionPreference = "Stop"
if (-not $env:PENTEST_MEMORY_API_TOKEN) {
    $bytes = New-Object byte[] 32
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $env:PENTEST_MEMORY_API_TOKEN = [Convert]::ToBase64String($bytes).Replace("+", "-").Replace("/", "_").TrimEnd("=")
}
Write-Host "Generated session API token (X-PM-Local-Token): $($env:PENTEST_MEMORY_API_TOKEN)"
Write-Host "Starting Pentest Memory Backend on http://127.0.0.1:8742 ..."
uv run python -m backend.api.main
