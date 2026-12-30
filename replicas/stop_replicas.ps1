<#
.SYNOPSIS
    Stops the breach-replica FastAPI apps (9101, 9102) using the PID
    files written by start_replicas.ps1, then confirms the ports are released.
#>
$ErrorActionPreference = "SilentlyContinue"

$root = $PSScriptRoot
$apps = @("tmobile_api", "facebook_api")

foreach ($name in $apps) {
    $pidFile = Join-Path (Join-Path $root $name) "server.pid"

    if (-not (Test-Path -LiteralPath $pidFile)) {
        Write-Host "  [none ] $name (no pid file)"
        continue
    }

    $procId = Get-Content -LiteralPath $pidFile -ErrorAction SilentlyContinue
    if ($procId -and (Get-Process -Id $procId -ErrorAction SilentlyContinue)) {
        Stop-Process -Id $procId -Force -ErrorAction SilentlyContinue
        Write-Host "  [stop ] $name (pid $procId)"
    } else {
        Write-Host "  [gone ] $name"
    }
    Remove-Item -LiteralPath $pidFile -Force -ErrorAction SilentlyContinue
}

Start-Sleep -Seconds 2

foreach ($port in 9101, 9102) {
    $busy = Test-NetConnection -ComputerName 127.0.0.1 -Port $port -InformationLevel Quiet -WarningAction SilentlyContinue
    if ($busy) {
        Write-Host "  [WARN ] port $port still listening"
    } else {
        Write-Host "  [free ] port $port"
    }
}
