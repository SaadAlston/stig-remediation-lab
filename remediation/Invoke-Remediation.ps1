<#
.SYNOPSIS
    Runs every remediation script in this directory and reports the outcome.

.DESCRIPTION
    Wrapper so the lab is reproducible in one command. Each script is
    idempotent, so a rerun is safe.

.PARAMETER WhatIf
    Passes through to each script. Run this first.

.EXAMPLE
    .\Invoke-Remediation.ps1 -WhatIf
    .\Invoke-Remediation.ps1 -Verbose
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param()

$ErrorActionPreference = 'Stop'

$scripts = @(
    'Set-EventLogSize.ps1',
    'Set-GuestAccount.ps1'
)

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$results = @()

foreach ($script in $scripts) {
    $path = Join-Path $root $script
    if (-not (Test-Path $path)) {
        Write-Warning "Missing script: $script"
        continue
    }

    Write-Output ""
    Write-Output "=== $script ==="
    try {
        if ($WhatIfPreference) {
            & $path -WhatIf
        } else {
            & $path
        }
        $results += [pscustomobject]@{ Script = $script; Status = 'OK' }
    } catch {
        Write-Warning "$script failed: $_"
        $results += [pscustomobject]@{ Script = $script; Status = 'FAILED' }
    }
}

Write-Output ""
Write-Output "=== Summary ==="
$results | Format-Table -AutoSize

if ($results.Status -contains 'FAILED') { exit 1 }
