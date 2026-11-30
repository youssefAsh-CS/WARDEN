$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
$Python = Join-Path $Root '.venv\Scripts\python.exe'
function Find-Docker {
    $found = Get-Command docker -ErrorAction SilentlyContinue
    if ($found) {
        $env:PATH = (Split-Path -Parent $found.Source) + ';' + $env:PATH
        return $found.Source
    }
    foreach ($candidate in @(
        "$env:LOCALAPPDATA\Programs\DockerDesktop\resources\bin\docker.exe",
        "$env:LOCALAPPDATA\Programs\Docker\Docker\resources\bin\docker.exe",
        "$env:ProgramFiles\Docker\Docker\resources\bin\docker.exe")) {
        if (Test-Path -LiteralPath $candidate) {
            $env:PATH = (Split-Path -Parent $candidate) + ';' + $env:PATH
            return $candidate
        }
    }
    throw 'Docker Desktop is missing. See IMPLEMENTATION_STATUS.md.'
}
function Assert-NativeSuccess([string]$Action) {
    if ($LASTEXITCODE -ne 0) { throw "$Action failed (exit $LASTEXITCODE)" }
}

# Scope configuration to this module's .env; no shared/root Compose file is modified.
$localConfig = @{}
$envFile = Join-Path $Root '.env'
if (Test-Path -LiteralPath $envFile) {
    foreach ($line in Get-Content -LiteralPath $envFile) {
        if ($line -match '^(WARDEN_API_PORT|WARDEN_SSH_PORT|COMPOSE_PROJECT_NAME)=(.*)$') {
            $localConfig[$matches[1]] = $matches[2].Trim()
        }
    }
}
$ApiPort = 8010
$SshPort = 2224
if ($localConfig.ContainsKey('WARDEN_API_PORT')) { $ApiPort = [int]$localConfig['WARDEN_API_PORT'] }
if ($localConfig.ContainsKey('WARDEN_SSH_PORT')) { $SshPort = [int]$localConfig['WARDEN_SSH_PORT'] }
if ($env:WARDEN_API_PORT) { $ApiPort = [int]$env:WARDEN_API_PORT }
if ($env:WARDEN_SSH_PORT) { $SshPort = [int]$env:WARDEN_SSH_PORT }
if ($ApiPort -lt 1024 -or $ApiPort -gt 65535 -or $SshPort -lt 1024 -or $SshPort -gt 65535) { throw 'Use non-privileged local ports (1024-65535).' }
$env:WARDEN_API_PORT = [string]$ApiPort
$env:WARDEN_SSH_PORT = [string]$SshPort
$env:COMPOSE_PROJECT_NAME = 'warden-deception'
if ($localConfig.ContainsKey('COMPOSE_PROJECT_NAME')) { $env:COMPOSE_PROJECT_NAME = $localConfig['COMPOSE_PROJECT_NAME'] }
if ($env:COMPOSE_PROJECT_NAME -notmatch '^warden-deception(?:-[a-z0-9-]+)?$') { throw 'Use a dedicated warden-deception Compose project name.' }
function Initialize-Runtime {
    $account = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    if ($account -match '\\CodexSandbox') { throw 'Run under your normal Windows account.' }
    New-Item -ItemType Directory -Force (Join-Path $Root 'data') | Out-Null
    & icacls.exe (Join-Path $Root 'data') '/inheritance:r' '/grant:r' "${account}:(OI)(CI)F" 'SYSTEM:(OI)(CI)F' | Out-Null
    Assert-NativeSuccess 'Local data ACL'
    & $Python (Join-Path $Root 'scripts\init_runtime.py')
    Assert-NativeSuccess 'Local runtime generation'
}
