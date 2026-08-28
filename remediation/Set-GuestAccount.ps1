<#
.SYNOPSIS
    Remediates STIG WN10-SO-000010 and WN10-SO-000025. Disables and renames
    the built in Guest account.

.DESCRIPTION
    WN10-SO-000010 requires the Guest account be disabled.
    WN10-SO-000025 requires it be renamed from the default.

    The account is identified by its well known relative identifier (RID 501)
    rather than by name, because a partially remediated host may already have a
    renamed account and looking it up by "Guest" would miss it.

    Idempotent.

.PARAMETER NewName
    Replacement account name. Avoid anything that signals what the account is.

.EXAMPLE
    .\Set-GuestAccount.ps1 -NewName 'svc_legacy01' -WhatIf
    .\Set-GuestAccount.ps1 -NewName 'svc_legacy01'
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [ValidatePattern('^[A-Za-z0-9_-]{3,20}$')]
    [string]$NewName = 'svc_legacy01'
)

$ErrorActionPreference = 'Stop'

# RID 501 is the built in Guest account regardless of its current name.
$guest = Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' }

if (-not $guest) {
    Write-Warning 'No account with RID 501 found. Nothing to remediate.'
    return
}

Write-Verbose "Found RID 501 account: $($guest.Name), enabled=$($guest.Enabled)"

if ($guest.Enabled) {
    if ($PSCmdlet.ShouldProcess($guest.Name, 'Disable account')) {
        Disable-LocalUser -SID $guest.SID
        Write-Output "WN10-SO-000010 remediated. Account $($guest.Name) disabled."
    }
} else {
    Write-Output "WN10-SO-000010 already compliant. Account is disabled."
}

if ($guest.Name -eq 'Guest') {
    if ($PSCmdlet.ShouldProcess($guest.Name, "Rename to $NewName")) {
        Rename-LocalUser -SID $guest.SID -NewName $NewName
        Write-Output "WN10-SO-000025 remediated. Renamed Guest to $NewName."
    }
} else {
    Write-Output "WN10-SO-000025 already compliant. Account name is $($guest.Name)."
}
