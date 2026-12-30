<#
NetScaler cleanup for DEV.

Runs NetScalerCleanup.ps1 (the same cleanup and log archiving as Prod) with the Dev
settings filled in, so the Dev run can never pick up a Prod appliance or the Prod share:
    Appliances   10.9.210.114, 10.9.210.119
    Log archive  \\10.9.210.241\SoftwareRepository\NetScaler\Logs   (kept 365 days)
    Settings     NetScalerCleanup.dev.settings.json (separate from Prod's settings file)

    .\NetScalerCleanup-Dev.ps1                  test run, deletes nothing
    .\NetScalerCleanup-Dev.ps1 -Real            real run
    .\NetScalerCleanup-Dev.ps1 -Real -NslogKeep 8 -MinVarMB 7168
Any other NetScalerCleanup.ps1 option can be added and is passed through.
The password comes from NS_PASSWORD_DEV, then NS_PASSWORD, or is asked for.
Exit codes are the same as NetScalerCleanup.ps1.
#>
[CmdletBinding()]
param(
    [switch]$Real,
    [string]$Appliances = '10.9.210.114,10.9.210.119',
    [string]$ArchiveRoot = '\\10.9.210.241\SoftwareRepository\NetScaler\Logs',
    [Parameter(ValueFromRemainingArguments = $true)][string[]]$Rest
)

$main = Join-Path $PSScriptRoot 'NetScalerCleanup.ps1'
if (-not (Test-Path -LiteralPath $main)) { Write-Host "ERROR: $main not found; keep both scripts in the same folder"; exit 2 }

# Dev guard: refuse anything that is not a Dev appliance or the Dev share
$list = @($Appliances -split '[,\s]+' | Where-Object { $_ })
$notDev = @($list | Where-Object { $_ -notlike '10.9.*' })
if ($notDev.Count) { Write-Host "ERROR: not Dev appliances (10.9.x.x expected): $($notDev -join ', ')"; exit 2 }
if ($ArchiveRoot -notlike '\\10.9.*') { Write-Host "ERROR: '$ArchiveRoot' is not the Dev log share"; exit 2 }
if (@($Rest) -contains '-ArchiveRoot' -or @($Rest) -contains '-Appliances') { Write-Host 'ERROR: give -Appliances / -ArchiveRoot once'; exit 2 }

if ($env:NS_PASSWORD_DEV) { $env:NS_PASSWORD = $env:NS_PASSWORD_DEV }

$a = @('-Cli', '-Appliances', ($list -join ','), '-ArchiveRoot', $ArchiveRoot,
       '-SettingsPath', (Join-Path $PSScriptRoot 'NetScalerCleanup.dev.settings.json'))
if ($Real) { $a += '-Real' }
if ($Rest) { $a += $Rest }

Write-Host "DEV cleanup: $($list -join ', ')  ->  log archive $ArchiveRoot"
& (Get-Process -Id $PID).Path -NoProfile -ExecutionPolicy Bypass -File $main @a
exit $LASTEXITCODE
