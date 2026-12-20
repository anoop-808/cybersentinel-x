$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
$Backend = Join-Path $Root 'backend'
$Frontend = Join-Path $Root 'frontend'
$Venv = Join-Path $Backend '.venv-windows'
$Python = Join-Path $Venv 'Scripts\python.exe'
$DataDir = Join-Path $env:LOCALAPPDATA 'CyberSentinelX'

function Require-Command([string]$Name) {
    if (-not (Get-Command $Name -ErrorAction SilentlyContinue)) { throw "$Name is required but was not found on PATH." }
}

Require-Command python
Require-Command npm
$PythonVersion = [version](& python -c "import sys; print('.'.join(map(str, sys.version_info[:2])))")
if ($PythonVersion -lt [version]'3.11') { throw "Python 3.11 or later is required; found $PythonVersion." }
$NodeVersion = (& node --version).TrimStart('v')
if ([version]$NodeVersion -lt [version]'20.0') { throw "Node.js 20 or later is required; found v$NodeVersion." }

if (-not (Test-Path -LiteralPath $Python)) {
    Write-Host 'Creating Windows-specific backend virtual environment...'
    & python -m venv $Venv
}
Write-Host 'Installing backend dependencies...'
& $Python -m pip install --upgrade pip
& $Python -m pip install -r (Join-Path $Backend 'requirements.txt')

Write-Host 'Installing frontend dependencies...'
Push-Location $Frontend
try { if (Test-Path -LiteralPath 'package-lock.json') { npm ci } else { npm install } } finally { Pop-Location }

New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
Write-Host "Setup complete. Local data will be stored in $DataDir"
Write-Host 'Run .\scripts\start_windows.ps1. For Security-log access, open PowerShell as Administrator first.'
