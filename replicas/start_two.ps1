# Start tmobile (9101) and facebook (9102).
$ErrorActionPreference = "Stop"

$apps = @(
    @{ Name = "tmobile_api";   Port = 9101 },
    @{ Name = "facebook_api";  Port = 9102 }
)

foreach ($app in $apps) {
    $dir = Join-Path $PSScriptRoot $app.Name
    $proc = Start-Process -FilePath "python" `
                          -ArgumentList "main.py" `
                          -WorkingDirectory $dir `
                          -WindowStyle Hidden `
                          -RedirectStandardOutput (Join-Path $dir "server.log") `
                          -RedirectStandardError  (Join-Path $dir "server.err") `
                          -PassThru
    Set-Content -LiteralPath (Join-Path $dir "server.pid") -Value $proc.Id
    Write-Host "  [start] $($app.Name) on port $($app.Port) (pid $($proc.Id))"
}

Start-Sleep -Seconds 6

foreach ($app in $apps) {
    try {
        $resp = Invoke-WebRequest -Uri "http://127.0.0.1:$($app.Port)/health" `
                                  -UseBasicParsing -TimeoutSec 10
        Write-Host "  [ready] $($app.Name) port $($app.Port) HTTP $($resp.StatusCode)"
    } catch {
        Write-Host "  [FAIL ] $($app.Name) port $($app.Port) - $($_.Exception.Message)"
    }
}
