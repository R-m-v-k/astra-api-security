param(
    [switch]$SkipDocker,
    [switch]$SkipSnapshot,
    [switch]$NoStart,
    [switch]$PinBaselineImages
)

$ErrorActionPreference = "Stop"
$root      = $PSScriptRoot
$original  = Join-Path $root "replicas_original"
$replicas  = Join-Path $root "replicas"
$snapshots = Join-Path $root "replicas_snapshots"
$testbeds  = "tmobile_api", "facebook_api", "custom_api", "crapi", "paperless-ngx"

$pythonApps = @(
    @{ Name = "tmobile_api";  Port = 9101; Args = "main.py" },
    @{ Name = "facebook_api"; Port = 9102; Args = "main.py" },
    @{ Name = "custom_api";   Port = 9104; Args = "-m uvicorn main:app --host 127.0.0.1 --port 9104" }
)

# Images the mitigation step may rebuild. Each gets a safe "astra-baseline" tag.
$dockerImages = @(
    "ghcr.io/paperless-ngx/paperless-ngx:latest",
    "crapi/crapi-identity:latest",
    "crapi/crapi-community:latest",
    "crapi/crapi-workshop:latest",
    "crapi/crapi-chatbot:latest",
    "crapi/crapi-web:latest",
    "crapi/gateway-service:latest"
)
function Get-BaselineTag([string]$image) { "astra-baseline:" + ($image -replace '[/:]', '__') }

function Write-Step([string]$text) { Write-Host ""; Write-Host "== $text" -ForegroundColor Cyan }

if (-not (Test-Path -LiteralPath $original)) {
    throw "replicas_original folder not found at $original"
}

# ---------------------------------------------------------------- pin images
if ($PinBaselineImages) {
    Write-Step "Pinning the current Docker images as the clean baseline"
    foreach ($img in $dockerImages) {
        docker image inspect $img *> $null
        if ($LASTEXITCODE -ne 0) { Write-Host "  [skip ] $img (not present)"; continue }
        docker tag $img (Get-BaselineTag $img)
        Write-Host "  [pin  ] $img -> $(Get-BaselineTag $img)"
    }
    Write-Host "Done. From now on a normal reset restores these images."
    return
}

# ---------------------------------------------------------- 1. stop Python
Write-Step "1. Stopping the Python replicas"
foreach ($app in $pythonApps) {
    $owners = Get-NetTCPConnection -LocalPort $app.Port -State Listen -ErrorAction SilentlyContinue |
              Select-Object -ExpandProperty OwningProcess -Unique
    if (-not $owners) { Write-Host "  [idle ] $($app.Name) (port $($app.Port) free)"; continue }
    foreach ($procId in $owners) {
        # uvicorn/multiprocessing workers can keep the socket after the parent dies
        Get-CimInstance Win32_Process -Filter "ParentProcessId=$procId" -ErrorAction SilentlyContinue |
            ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
        Stop-Process -Id $procId -Force -ErrorAction SilentlyContinue
        Write-Host "  [stop ] $($app.Name) pid $procId"
    }
}
Start-Sleep -Seconds 2

# --------------------------------------------------------- 2. snapshot
if (-not $SkipSnapshot -and (Test-Path -LiteralPath $replicas)) {
    $stamp = Get-Date -Format "yyyyMMdd_HHmmss"
    $dest  = Join-Path $snapshots "before_reset_$stamp"
    Write-Step "2. Saving the current replicas to $dest"
    robocopy $replicas $dest /E /XD __pycache__ /NFL /NDL /NJH /NJS /NP | Out-Null
    if ($LASTEXITCODE -ge 8) { throw "snapshot copy failed (robocopy $LASTEXITCODE)" }
    Write-Host "  [saved] $dest"
} else {
    Write-Step "2. Snapshot skipped"
}

# ------------------------------------------------------ 3. restore code
Write-Step "3. Restoring clean code from replicas_original"
foreach ($tb in $testbeds) {
    $from = Join-Path $original $tb
    $to   = Join-Path $replicas $tb
    # /MIR makes the folder identical; /A-:R drops the read-only flag on the
    # copies so ASTRA can patch them. Runtime folders are left alone.
    $keep = @("__pycache__", ".gradle")
    foreach ($runtimeDir in "crapi\services\identity\bin",
                            "paperless-ngx\docker\compose\consume",
                            "paperless-ngx\docker\compose\export") {
        $keep += Join-Path $replicas $runtimeDir
        $keep += Join-Path $original $runtimeDir
    }
    robocopy $from $to /MIR /A-:R /XD $keep `
             /XF server.pid server.log server.err /NFL /NDL /NJH /NJS /NP | Out-Null
    if ($LASTEXITCODE -ge 8) { throw "restore of $tb failed (robocopy $LASTEXITCODE)" }
    Write-Host "  [clean] $tb"
}
# ASTRA's own tooling for Paperless (not vulnerable code): overlay Dockerfile
# used to rebuild the container after a patch, and the route map for mitigation.
$tooling = Join-Path $original "_astra_tooling\paperless-ngx"
foreach ($f in Get-ChildItem -LiteralPath $tooling -File) {
    Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $replicas "paperless-ngx\$($f.Name)") -Force
    Set-ItemProperty -LiteralPath (Join-Path $replicas "paperless-ngx\$($f.Name)") -Name IsReadOnly -Value $false
}
foreach ($s in "start_replicas.ps1", "start_two.ps1", "stop_replicas.ps1") {
    Copy-Item -LiteralPath (Join-Path $original $s) -Destination (Join-Path $replicas $s) -Force
    Set-ItemProperty -LiteralPath (Join-Path $replicas $s) -Name IsReadOnly -Value $false
}
New-Item -ItemType Directory -Force (Join-Path $replicas "paperless-ngx\docker\compose\consume") | Out-Null
New-Item -ItemType Directory -Force (Join-Path $replicas "paperless-ngx\docker\compose\export")  | Out-Null

# Check: every source file now matches the golden copy.
$bad = 0
foreach ($rel in "tmobile_api\main.py", "facebook_api\main.py", "custom_api\main.py", "custom_api\auth.py",
                 "paperless-ngx\src\paperless\views.py", "paperless-ngx\src\documents\views.py") {
    $a = (Get-FileHash -LiteralPath (Join-Path $original $rel)).Hash
    $b = (Get-FileHash -LiteralPath (Join-Path $replicas $rel)).Hash
    if ($a -ne $b) { Write-Host "  [DIFF ] $rel" -ForegroundColor Red; $bad++ }
}
if ($bad) { throw "$bad file(s) still differ from replicas_original" }
Write-Host "  [check] source files match replicas_original" -ForegroundColor Green

# ---------------------------------------------------- 4. Docker test beds
if (-not $SkipDocker) {
    Write-Step "4. Restoring baseline Docker images and recreating containers"
    foreach ($img in $dockerImages) {
        $base = Get-BaselineTag $img
        docker image inspect $base *> $null
        if ($LASTEXITCODE -ne 0) {
            Write-Host "  [WARN ] no baseline for $img - run once with -PinBaselineImages" -ForegroundColor Yellow
            continue
        }
        docker tag $base $img
        Write-Host "  [image] $img <- baseline"
    }

    # docker compose prints progress on stderr; don't treat that as a failure.
    $ErrorActionPreference = "Continue"
    $crapiDir = Join-Path $replicas "crapi\deploy\docker"
    Write-Host "  [crapi] recreating containers (this takes a minute)"
    docker compose --project-directory $crapiDir -f (Join-Path $crapiDir "docker-compose.yml") -p docker up -d --force-recreate --pull never
    if ($LASTEXITCODE -ne 0) { throw "crAPI compose up failed" }

    $plDir = Join-Path $replicas "paperless-ngx\docker\compose"
    Write-Host "  [paperless] recreating containers"
    docker compose --project-directory $plDir -f (Join-Path $plDir "docker-compose.sqlite.yml") -p paperless up -d --force-recreate --pull never
    if ($LASTEXITCODE -ne 0) { throw "Paperless compose up failed" }
    $ErrorActionPreference = "Stop"
} else {
    Write-Step "4. Docker skipped"
}

# ------------------------------------------------------ 5. start Python
if ($NoStart) { Write-Step "5. Not starting the Python replicas (-NoStart)"; return }
Write-Step "5. Starting the Python replicas"
foreach ($app in $pythonApps) {
    $dir  = Join-Path $replicas $app.Name
    $proc = Start-Process -FilePath "python" -ArgumentList $app.Args -WorkingDirectory $dir `
                          -WindowStyle Hidden -PassThru `
                          -RedirectStandardOutput (Join-Path $dir "server.log") `
                          -RedirectStandardError  (Join-Path $dir "server.err")
    Set-Content -LiteralPath (Join-Path $dir "server.pid") -Value $proc.Id
    Write-Host "  [start] $($app.Name) on port $($app.Port) (pid $($proc.Id))"
}

Write-Step "Waiting for every target to answer"
$checks = @(
    @{ Name = "tmobile_api";  Url = "http://127.0.0.1:9101/health" },
    @{ Name = "facebook_api"; Url = "http://127.0.0.1:9102/health" },
    @{ Name = "custom_api";   Url = "http://127.0.0.1:9104/health" }
)
if (-not $SkipDocker) {
    $checks += @{ Name = "crapi";     Url = "http://127.0.0.1:8888/" }
    $checks += @{ Name = "paperless"; Url = "http://localhost:8000/" }
}
foreach ($c in $checks) {
    $ok = $false
    for ($i = 0; $i -lt 40 -and -not $ok; $i++) {
        try {
            $r = Invoke-WebRequest -Uri $c.Url -UseBasicParsing -TimeoutSec 5 -MaximumRedirection 5
            $ok = $true; Write-Host "  [ready] $($c.Name) HTTP $($r.StatusCode)" -ForegroundColor Green
        } catch {
            if ($_.Exception.Response) { $ok = $true; Write-Host "  [ready] $($c.Name) (answers)" -ForegroundColor Green }
            else { Start-Sleep -Seconds 3 }
        }
    }
    if (-not $ok) { Write-Host "  [FAIL ] $($c.Name) did not answer at $($c.Url)" -ForegroundColor Red }
}
Write-Host ""
Write-Host "All test beds are back to the clean VULNERABLE baseline." -ForegroundColor Green
