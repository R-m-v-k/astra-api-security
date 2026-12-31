$ErrorActionPreference = "Stop"

$root = $PSScriptRoot
$apps = @(
    @{ Name = "tmobile_api";   Port = 9101 },
    @{ Name = "facebook_api"; Port = 9102 }
)

foreach ($app in $apps) {
    $dir  = Join-Path $root $app.Name
    $pidFile = Join-Path $dir "server.pid"

    if (Test-Path -LiteralPath $pidFile) {
        $existing = Get-Content -LiteralPath $pidFile -ErrorAction SilentlyContinue
        if ($existing -and (Get-Process -Id $existing -ErrorAction SilentlyContinue)) {
            Write-Host "  [skip] $($app.Name) already running (pid $existing)"
            continue
        }
    }

    $proc = Start-Process -FilePath "python" `
                          -ArgumentList "main.py" `
                          -WorkingDirectory $dir `
                          -WindowStyle Hidden `
                          -RedirectStandardOutput (Join-Path $dir "server.log") `
                          -RedirectStandardError  (Join-Path $dir "server.err") `
                          -PassThru

    Set-Content -LiteralPath $pidFile -Value $proc.Id
    Write-Host "  [start] $($app.Name) on port $($app.Port) (pid $($proc.Id))"
}

Start-Sleep -Seconds 6

foreach ($app in $apps) {
    try {
        $resp = Invoke-WebRequest -Uri "http://127.0.0.1:$($app.Port)/health" `
                                  -UseBasicParsing -TimeoutSec 10
        Write-Host "  [ready] port $($app.Port) HTTP $($resp.StatusCode)"
    } catch {
        Write-Host "  [FAIL ] port $($app.Port) - $($_.Exception.Message)"
    }
}
