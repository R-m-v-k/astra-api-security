$ErrorActionPreference = "Continue"
$root  = $PSScriptRoot
$proj  = Join-Path $root "replicas\paperless-ngx"
$comp  = Join-Path $proj "docker\compose"
$image = "ghcr.io/paperless-ngx/paperless-ngx:latest"

docker build -q -t $image $proj
if ($LASTEXITCODE -ne 0) { Write-Host "[rebuild] docker build failed"; exit 1 }

docker compose --project-directory $comp -f (Join-Path $comp "docker-compose.sqlite.yml") -p paperless `
    up -d --force-recreate --no-deps --pull never webserver
if ($LASTEXITCODE -ne 0) { Write-Host "[rebuild] compose up failed"; exit 1 }

for ($i = 0; $i -lt 50; $i++) {
    try {
        $r = Invoke-WebRequest -Uri "http://localhost:8000/" -UseBasicParsing -TimeoutSec 5
        Write-Host "[rebuild] Paperless is up (HTTP $($r.StatusCode))"; exit 0
    } catch { Start-Sleep -Seconds 2 }
}
Write-Host "[rebuild] Paperless did not come up in time"; exit 1
