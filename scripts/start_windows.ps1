$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
$Backend = Join-Path $Root 'backend'
$Frontend = Join-Path $Root 'frontend'
$Python = Join-Path $Backend '.venv-windows\Scripts\python.exe'
$DataDir = Join-Path $env:LOCALAPPDATA 'CyberSentinelX'
if (-not (Test-Path -LiteralPath $Python) -or -not (Test-Path -LiteralPath (Join-Path $Frontend 'node_modules'))) {
    throw 'Setup is incomplete. Run .\scripts\setup_windows.ps1 first.'
}
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
$backendCommand = "`$env:CSX_WINDOWS_COLLECTION_MODE='native'; `$env:CSX_ENABLE_DEMO_DATA='false'; `$env:CYBERSENTINEL_DB_PATH='$DataDir\cybersentinel.db'; Set-Location -LiteralPath '$Backend'; & '$Python' -m uvicorn app.main:app --host 127.0.0.1 --port 8010"
Start-Process powershell -ArgumentList @('-NoExit', '-Command', $backendCommand) | Out-Null
Start-Sleep -Seconds 2
$env:VITE_API_BASE_URL = 'http://127.0.0.1:8010'
Set-Location -LiteralPath $Frontend
Write-Host 'CyberSentinel-X is starting at http://127.0.0.1:5173'
Write-Host 'Close this Vite window and the separate backend PowerShell window to stop the application.'
npm run dev -- --host 127.0.0.1 --port 5173
