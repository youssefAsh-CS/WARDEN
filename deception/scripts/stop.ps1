param([switch]$AppOnly)
. "$PSScriptRoot\common.ps1"
Set-Location -LiteralPath $Root
$pidFile = Join-Path $Root 'data\api-process.json'
if (Test-Path -LiteralPath $pidFile) {
    $saved = Get-Content -LiteralPath $pidFile -Raw | ConvertFrom-Json
    $running = Get-Process -Id $saved.Id -ErrorAction SilentlyContinue
    if ($running -and $saved.StartedTicks -and $running.StartTime.ToUniversalTime().Ticks -eq [long]$saved.StartedTicks) {
        # Windows virtualenv launchers own an interpreter child; stop the tracked tree.
        & taskkill.exe /PID $saved.Id /T /F | Out-Null
        Assert-NativeSuccess 'API process tree shutdown'
    }
    Remove-Item -LiteralPath $pidFile
}
if (!$AppOnly) {
    $Docker = Find-Docker
    & $Docker compose down
    Assert-NativeSuccess 'Cowrie shutdown'
}
Write-Output 'Stopped WARDEN. Persistent data retained.'
