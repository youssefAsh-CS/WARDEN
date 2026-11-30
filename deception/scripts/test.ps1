param([switch]$Live,[switch]$Experiments)
. "$PSScriptRoot\common.ps1"
Set-Location -LiteralPath $Root
if (!(Test-Path -LiteralPath $Python)) { throw 'Run scripts\setup.ps1 first.' }
& $Python -m pytest -q --junitxml=reports\tests.xml
Assert-NativeSuccess 'Regression tests'
if ($Live) {
    & $Python scripts\live_check.py
    Assert-NativeSuccess 'Real SSH capture check'
    & $Python scripts\live_demo.py
    Assert-NativeSuccess 'Independent adaptation verification'
    & $Python scripts\verify_security.py
    Assert-NativeSuccess 'Runtime isolation'
}
if ($Experiments) {
    & $Python scripts\evaluate.py
    Assert-NativeSuccess 'Controlled experiments'
}
