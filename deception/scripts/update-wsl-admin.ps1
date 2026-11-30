# Run only after the user explicitly approves administrator-level WSL installation.
. "$PSScriptRoot\common.ps1"
$installer = Join-Path $Root 'installers\wsl.x64.msi'
if (!(Test-Path -LiteralPath $installer)) { throw 'Official Microsoft WSL MSI has not been staged.' }
$signature = Get-AuthenticodeSignature -LiteralPath $installer
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {
    throw 'Microsoft WSL signature validation failed.'
}
$logPath = Join-Path $Root 'installers\wsl-install.log'
$arguments = @('/i', ('"' + $installer + '"'), '/qn', '/norestart', '/L*v', ('"' + $logPath + '"'))
$taskProcess = Start-Process -FilePath msiexec.exe -ArgumentList $arguments -Wait -PassThru -WindowStyle Hidden
if ($taskProcess.ExitCode -eq 3010) { Write-Output 'WSL installed; restart required. No restart was performed.'; exit 3010 }
if ($taskProcess.ExitCode -ne 0) { throw "WSL installer failed ($($taskProcess.ExitCode)); inspect installers\wsl-install.log" }
& wsl.exe --version
Write-Output 'WSL update finished. No restart was requested by the installer.'
