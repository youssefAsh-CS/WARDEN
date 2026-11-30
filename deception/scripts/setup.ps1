param([switch]$Offline,[string]$Wheelhouse='offline\wheels')
. "$PSScriptRoot\common.ps1"
Set-Location -LiteralPath $Root
if (!(Test-Path -LiteralPath $Python)) {
    $candidates = @(Get-ChildItem "$env:LOCALAPPDATA\Programs\Python" -Directory -Filter 'Python3*' -ErrorAction SilentlyContinue | Sort-Object Name -Descending | ForEach-Object { Join-Path $_.FullName 'python.exe' })
    $onPath=Get-Command python -ErrorAction SilentlyContinue
    if ($onPath -and $onPath.Source -notlike '*WindowsApps*') { $candidates += $onPath.Source }
    $basePython=$null
    foreach ($candidate in $candidates) {
        if (!(Test-Path -LiteralPath $candidate)) { continue }
        & $candidate -c "import sys; sys.exit(0 if sys.version_info >= (3,11) else 1)" 2>$null
        if ($LASTEXITCODE -eq 0) { $basePython=$candidate; break }
    }
    if (!$basePython) { throw 'Install Python 3.11+ from https://www.python.org/downloads/windows/ then rerun.' }
    & $basePython -c "import sys; assert sys.version_info >= (3,11), 'Python 3.11+ is required'"
    Assert-NativeSuccess 'Supported Python version'
    & $basePython -m venv .venv
    Assert-NativeSuccess 'Virtual environment'
}
if ($Offline) {
    & $Python -m pip install --no-index --find-links $Wheelhouse -r requirements.lock.txt
} else {
    & $Python -m pip install --index-url https://pypi.org/simple -r requirements.lock.txt
}
Assert-NativeSuccess 'Python dependencies'
& $Python -m pip check
Assert-NativeSuccess 'Package consistency'
try {
    $Docker=Find-Docker
    & $Docker compose version
    Assert-NativeSuccess 'Docker Compose'
} catch { Write-Warning 'Docker Desktop/Compose is missing. Install from https://docs.docker.com/desktop/setup/install/windows-install/' }
Initialize-Runtime
Write-Output 'Setup complete. Run scripts\test.ps1 and scripts\start.ps1.'
