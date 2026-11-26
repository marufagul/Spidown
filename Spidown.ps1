<#
.SYNOPSIS
  Spidown Entrypoint Launcher (No Administrator Rights Required to Scan)
#>
$ErrorActionPreference = "Stop"
Set-Location -LiteralPath $PSScriptRoot

$py = Get-Command python -ErrorAction SilentlyContinue
if (-not $py) {
    $py = Get-Command python3 -ErrorAction SilentlyContinue
}
if (-not $py) {
    Write-Host "[!] Python 3.10+ is required to run the Spidown local server." -ForegroundColor Red
    Write-Host "    Install quickly via: winget install Python.Python.3.13" -ForegroundColor Yellow
    Pause
    exit 1
}

& $py.Source "backend\server.py"
