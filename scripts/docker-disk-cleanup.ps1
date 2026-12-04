#requires -Version 5.1
<#
Reclaim disk space used by Docker Desktop on Windows (WSL2 backend).

Docker keeps images, containers and build cache in docker_data.vhdx. The file
only grows: pruning frees space inside the VHDX, but Windows does not get it
back until the virtual disk is compacted.

This script:
  1. prunes dangling images and build cache older than -CacheAgeHours;
  2. runs fstrim inside the Docker VM so freed blocks are marked empty;
  3. with -Compact, stops Docker, compacts the VHDX with diskpart and starts
     Docker plus the containers that were running before. Requires admin.

Examples (from the repository root):
  powershell -ExecutionPolicy Bypass -File scripts/docker-disk-cleanup.ps1
  powershell -ExecutionPolicy Bypass -File scripts/docker-disk-cleanup.ps1 -Compact

Run -Compact from an elevated PowerShell window. Expect a short Docker outage
(typically a few minutes; the first build after a prune is slower).
#>
param(
    [int]$CacheAgeHours = 168,
    [switch]$Compact
)

$ErrorActionPreference = 'Continue'

$docker = (Get-Command docker -ErrorAction SilentlyContinue | Select-Object -First 1).Source
if (-not $docker) {
    $docker = 'C:\Program Files\Docker\Docker\resources\bin\docker.exe'
}
$dockerBin = Split-Path $docker -Parent
if ($env:PATH -notlike "*$dockerBin*") { $env:PATH = "$dockerBin;$env:PATH" }

$vhdx = Join-Path $env:LOCALAPPDATA 'Docker\wsl\disk\docker_data.vhdx'

function Write-Step($message) {
    Write-Host ("[{0:HH:mm:ss}] {1}" -f (Get-Date), $message)
}

function Get-SizeGB($path) {
    if (Test-Path $path) { return [math]::Round((Get-Item $path).Length / 1GB, 2) }
    return $null
}

function Test-DockerUp {
    & $docker info *> $null
    return ($LASTEXITCODE -eq 0)
}

if (-not (Test-DockerUp)) {
    Write-Host 'Docker is not running. Start Docker Desktop and retry.' -ForegroundColor Red
    exit 1
}

$before = Get-SizeGB $vhdx
Write-Step ("Docker disk before: {0} GB" -f $before)

Write-Step "Pruning dangling images ..."
& $docker image prune -f | Select-Object -Last 1 | ForEach-Object { Write-Host "  $_" }

Write-Step ("Pruning build cache older than {0} h ..." -f $CacheAgeHours)
& $docker builder prune -f --filter "until=$($CacheAgeHours)h" | Select-Object -Last 1 | ForEach-Object { Write-Host "  $_" }

Write-Step "Trimming free blocks inside the Docker VM ..."
$env:MSYS_NO_PATHCONV = '1'
& $docker run --rm --privileged --pid=host alpine:3 nsenter -t 1 -m -- fstrim -v /var/lib/docker 2>&1 |
    ForEach-Object { Write-Host "  $_" }

if (-not $Compact) {
    $afterPrune = Get-SizeGB $vhdx
    Write-Step ("VHDX is still {0} GB. Run again with -Compact from an elevated shell to return free space to Windows." -f $afterPrune)
    exit 0
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host 'Compaction needs administrator rights. Re-run from an elevated PowerShell.' -ForegroundColor Red
    exit 1
}
if (-not (Test-Path $vhdx)) {
    Write-Host "Docker disk not found: $vhdx" -ForegroundColor Red
    exit 1
}

$running = @(& $docker ps --format '{{.Names}}' | Where-Object { $_ })

if ($running.Count -gt 0) {
    Write-Step "Stopping containers: $($running -join ', ')"
    & $docker stop -t 60 @running | Out-Null
}

Write-Step "Stopping Docker Desktop ..."
& $docker desktop stop --timeout 300 | Out-Null
Start-Sleep -Seconds 5
wsl.exe --shutdown

Write-Step "Waiting for the VHDX file to be released ..."
$deadline = (Get-Date).AddMinutes(3)
$released = $false
while ((Get-Date) -lt $deadline) {
    try {
        $stream = [IO.File]::Open($vhdx, 'Open', 'Read', 'None')
        $stream.Close()
        $released = $true
        break
    } catch {
        Start-Sleep -Seconds 5
        wsl.exe --shutdown
    }
}
if (-not $released) {
    Write-Host 'The VHDX is still locked by another process; compaction skipped.' -ForegroundColor Red
    & $docker desktop start --timeout 600 | Out-Null
    exit 1
}

Write-Step "Compacting the VHDX with diskpart ..."
$diskpartScript = Join-Path $env:TEMP 'docker-compact-diskpart.txt'
@(
    "select vdisk file=`"$vhdx`"",
    'attach vdisk readonly',
    'compact vdisk',
    'detach vdisk',
    'exit'
) | Set-Content -Path $diskpartScript -Encoding ASCII
& diskpart /s $diskpartScript 2>&1 | ForEach-Object { Write-Host "  $_" }

$after = Get-SizeGB $vhdx
Write-Step ("Docker disk after: {0} GB (freed {1} GB)" -f $after, [math]::Round($before - $after, 2))

Write-Step "Starting Docker Desktop ..."
& $docker desktop start --timeout 600 | Out-Null
$deadline = (Get-Date).AddMinutes(10)
while ((Get-Date) -lt $deadline -and -not (Test-DockerUp)) {
    Start-Sleep -Seconds 5
}

if (-not (Test-DockerUp)) {
    Write-Host 'Docker did not start within 10 minutes. Start Docker Desktop manually.' -ForegroundColor Red
    exit 1
}

if ($running.Count -gt 0) {
    Write-Step "Starting previous containers ..."
    & $docker start @running | Out-Null
}

Write-Step "Done."
