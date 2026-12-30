param([Parameter(Mandatory)][ValidateSet("tmobile_api", "facebook_api", "custom_api")][string]$Name)

$ports = @{ tmobile_api = 9101; facebook_api = 9102; custom_api = 9104 }
$port  = $ports[$Name]
$dir   = Join-Path $PSScriptRoot "replicas\$Name"
$pyArgs = if ($Name -eq "custom_api") { "-m uvicorn main:app --host 127.0.0.1 --port $port" } else { "main.py" }

$proc = Start-Process -FilePath "python" -ArgumentList $pyArgs -WorkingDirectory $dir -WindowStyle Hidden -PassThru `
                      -RedirectStandardOutput (Join-Path $dir "server.log") `
                      -RedirectStandardError  (Join-Path $dir "server.err")
Set-Content -LiteralPath (Join-Path $dir "server.pid") -Value $proc.Id
Write-Host "[start] $Name on port $port (pid $($proc.Id))"
