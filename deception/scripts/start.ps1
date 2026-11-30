param([switch]$AppOnly,[switch]$Offline)
. "$PSScriptRoot\common.ps1"
Set-Location -LiteralPath $Root
if (!(Test-Path -LiteralPath $Python)) { throw 'Run scripts\setup.ps1 first.' }
Initialize-Runtime
New-Item -ItemType Directory -Force data\cowrie\log\cowrie,data\cowrie\lib\cowrie | Out-Null
& $Python -c "from warden.settings import Settings; from warden.storage import Store; Store(Settings.local().db)"
Assert-NativeSuccess 'Database migration and atomic control snapshot'
if (!$AppOnly) {
    $Docker = Find-Docker
    $engine = & $Docker info --format '{{.ServerVersion}}' 2>$null
    if ($LASTEXITCODE -ne 0) {
        $desktop=@("$env:LOCALAPPDATA\Programs\DockerDesktop\Docker Desktop.exe", "$env:ProgramFiles\Docker\Docker\Docker Desktop.exe") | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
        if (!$desktop) { throw 'Docker Desktop is missing; install it from the official Docker Windows guide.' }
        Start-Process -FilePath $desktop -WindowStyle Hidden
        for($i=0;$i -lt 60;$i++) {
            $engine=& $Docker info --format '{{.ServerVersion}}' 2>$null
            if($LASTEXITCODE -eq 0) { break }
            Start-Sleep -Seconds 2
        }
    }
    Assert-NativeSuccess 'Docker engine readiness (start Docker Desktop / check WSL prerequisites)'
    Write-Output "Docker Engine $engine"
    $version = & $Docker version --format '{{.Server.Version}}'
    if ([version](($version -split '-')[0]) -lt [version]'28.0.0') { throw 'Docker Engine 28+ required for localhost port isolation.' }
    & $Docker compose version
    Assert-NativeSuccess 'Compose dependency'
    & $Docker compose config --quiet
    Assert-NativeSuccess 'Compose validation'
    if ($Offline) {
        & $Docker compose up -d --wait --wait-timeout 90 --pull never
    } else {
        & $Docker compose up -d --wait --wait-timeout 90
    }
    Assert-NativeSuccess 'Cowrie deployment'
    $binding = & $Docker compose port ssh-relay 2222
    Assert-NativeSuccess 'Localhost SSH relay mapping'
    if ($binding.Trim() -ne "127.0.0.1:$SshPort") { throw 'Expected localhost SSH mapping is missing.' }
}
$pidFile = Join-Path $Root 'data\api-process.json'
if (Test-Path -LiteralPath $pidFile) {
    $saved = Get-Content -LiteralPath $pidFile -Raw | ConvertFrom-Json
    $running = Get-Process -Id $saved.Id -ErrorAction SilentlyContinue
    if ($running -and $saved.StartedTicks -and $running.StartTime.ToUniversalTime().Ticks -eq [long]$saved.StartedTicks) {
        Write-Output 'WARDEN API is already running.'
        return
    }
}
# Refuse to mistake a different listener (including an orphan) for a successful start.
$listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback,$ApiPort)
try { $listener.Start() } finally { $listener.Stop() }
$process = Start-Process -FilePath $Python -ArgumentList '-m','uvicorn','warden.api:app','--host','127.0.0.1','--port',([string]$ApiPort),'--no-proxy-headers','--no-access-log' -WorkingDirectory $Root -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $Root 'data\api.out.log') -RedirectStandardError (Join-Path $Root 'data\api.err.log')
@{Id=$process.Id; StartedTicks=$process.StartTime.ToUniversalTime().Ticks} | ConvertTo-Json | Set-Content -LiteralPath $pidFile
for ($i=0; $i -lt 40; $i++) {
    if ($process.HasExited) { throw 'API exited. Check data\api.err.log.' }
    try {
        $health = Invoke-RestMethod "http://127.0.0.1:$ApiPort/health" -TimeoutSec 1
        if ($health.controller_mode -in @('adaptive','simulation')) {
            Write-Output "WARDEN API ready at http://127.0.0.1:$ApiPort; key in data\api.key"
            return
        }
    } catch { Start-Sleep -Milliseconds 250 }
}
throw 'API startup timed out. Check data\api.err.log.'
