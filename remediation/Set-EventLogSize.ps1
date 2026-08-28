<#
.SYNOPSIS
    Remediates STIG WN10-AU-000505. Sets the Security event log maximum size.

.DESCRIPTION
    The Windows 10 STIG requires the Security event log be configured to a
    minimum size of 1024000 KB. An undersized log rolls over and destroys the
    audit record before anyone reads it, which defeats the audit control the
    log exists to satisfy.

    Idempotent. Running it twice produces the same state.

.PARAMETER SizeKB
    Maximum log size in kilobytes. Defaults to the STIG minimum.

.PARAMETER WhatIf
    Reports what would change without writing.

.EXAMPLE
    .\Set-EventLogSize.ps1 -WhatIf
    .\Set-EventLogSize.ps1
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [ValidateRange(1024000, 4194240)]
    [int]$SizeKB = 1024000
)

$ErrorActionPreference = 'Stop'

$path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security'
$name = 'MaxSize'

if (-not (Test-Path $path)) {
    if ($PSCmdlet.ShouldProcess($path, 'Create registry key')) {
        New-Item -Path $path -Force | Out-Null
        Write-Verbose "Created $path"
    }
}

$current = (Get-ItemProperty -Path $path -Name $name -ErrorAction SilentlyContinue).$name

if ($current -eq $SizeKB) {
    Write-Output "WN10-AU-000505 already compliant. MaxSize is $current KB."
    return
}

if ($PSCmdlet.ShouldProcess($name, "Set to $SizeKB KB (currently $current)")) {
    Set-ItemProperty -Path $path -Name $name -Value $SizeKB -Type DWord
    Write-Output "WN10-AU-000505 remediated. MaxSize set to $SizeKB KB (was $current)."
}
