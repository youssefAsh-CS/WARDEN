param([switch]$NoBrowser)
. "$PSScriptRoot\common.ps1"
Set-Location -LiteralPath $Root
& "$PSScriptRoot\start.ps1"
& $Python scripts\live_demo.py
Assert-NativeSuccess 'Live adaptive demonstration'
if (!$NoBrowser) { Start-Process "http://127.0.0.1:$ApiPort" }
Write-Output "Dashboard: http://127.0.0.1:$ApiPort. Choose data\api.key to authenticate."
