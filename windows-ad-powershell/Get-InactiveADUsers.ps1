<#
.SYNOPSIS
    Audits Active Directory for inactive / stale user accounts and optionally disables them.

.DESCRIPTION
    Finds enabled user accounts whose lastLogonTimestamp is older than -DaysInactive days
    (or that have never logged on and were created more than -DaysInactive days ago).

    Produces CSV + HTML reports. With -DisableAccounts the script disables matching accounts,
    stamps the description with the audit date and (optionally) moves them to a quarantine OU.
    Supports -WhatIf / -Confirm for safe dry runs.

    NOTE: lastLogonTimestamp replicates every 9-14 days by design, so treat results as
    accurate to roughly two weeks. Use a threshold of 60+ days.

.PARAMETER DaysInactive
    Inactivity threshold in days. Default 90.

.PARAMETER SearchBase
    Distinguished name to scope the search, e.g. "OU=Users,OU=Corp,DC=corp,DC=example,DC=com".
    Defaults to the whole domain.

.PARAMETER ExcludeGroup
    Members of these groups are never reported/disabled (service accounts, break-glass admins...).

.PARAMETER ExcludeNamePattern
    Regex of sAMAccountNames to exclude. Default excludes common service/system accounts.

.PARAMETER DisableAccounts
    Disable the inactive accounts found (honours -WhatIf).

.PARAMETER QuarantineOU
    DN of an OU to move disabled accounts into.

.PARAMETER ReportPath
    Folder for CSV/HTML reports. Default .\Reports

.EXAMPLE
    .\Get-InactiveADUsers.ps1 -DaysInactive 90

.EXAMPLE
    .\Get-InactiveADUsers.ps1 -DaysInactive 120 -DisableAccounts -QuarantineOU "OU=Disabled,DC=corp,DC=example,DC=com" -WhatIf

.NOTES
    Requires: RSAT ActiveDirectory module, read access to AD (write access for -DisableAccounts).
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [ValidateRange(14, 3650)]
    [int]$DaysInactive = 90,

    [string]$SearchBase,

    [string]$Server,

    [string[]]$ExcludeGroup = @('Domain Admins', 'Service Accounts'),

    [string]$ExcludeNamePattern = '^(krbtgt|Administrator|Guest|DefaultAccount|svc[-_].*|sa[-_].*|MSOL_.*|AAD_.*|HealthMailbox.*)$',

    [switch]$DisableAccounts,

    [string]$QuarantineOU,

    [string]$ReportPath = (Join-Path -Path $PSScriptRoot -ChildPath 'Reports')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Import-Module ActiveDirectory -ErrorAction Stop

$adParams = @{}
if ($Server) { $adParams['Server'] = $Server }

$cutoff    = (Get-Date).AddDays(-$DaysInactive)
$timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$domain    = (Get-ADDomain @adParams).DNSRoot
New-Item -Path $ReportPath -ItemType Directory -Force | Out-Null

Write-Verbose "Domain: $domain | Cutoff: $($cutoff.ToString('yyyy-MM-dd')) | Threshold: $DaysInactive days"

# ---------------------------------------------------------------- exclusions
$excludedDNs = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($group in $ExcludeGroup) {
    try {
        Get-ADGroupMember -Identity $group -Recursive @adParams |
            Where-Object objectClass -eq 'user' |
            ForEach-Object { [void]$excludedDNs.Add($_.distinguishedName) }
    }
    catch {
        Write-Warning "Exclusion group '$group' not found or not readable - skipping."
    }
}

# ---------------------------------------------------------------- query
$properties = 'lastLogonTimestamp', 'whenCreated', 'pwdLastSet', 'PasswordNeverExpires',
              'Description', 'Department', 'Title', 'Manager', 'mail', 'CanonicalName'

$getParams = @{
    Filter     = 'Enabled -eq $true'
    Properties = $properties
}
if ($SearchBase) { $getParams['SearchBase'] = $SearchBase }

Write-Host "Querying enabled users in $domain ..." -ForegroundColor Cyan
$users = Get-ADUser @getParams @adParams

$inactive = foreach ($u in $users) {
    if ($u.SamAccountName -match $ExcludeNamePattern) { continue }
    if ($excludedDNs.Contains($u.DistinguishedName)) { continue }

    $lastLogon = if ($u.lastLogonTimestamp) { [DateTime]::FromFileTime($u.lastLogonTimestamp) } else { $null }
    $pwdSet    = if ($u.pwdLastSet -gt 0)   { [DateTime]::FromFileTime($u.pwdLastSet) }        else { $null }

    $isStale = if ($lastLogon) { $lastLogon -lt $cutoff } else { $u.whenCreated -lt $cutoff }
    if (-not $isStale) { continue }

    $managerName = if ($u.Manager) {
        try { (Get-ADUser -Identity $u.Manager @adParams).Name } catch { $u.Manager }
    } else { '' }

    [PSCustomObject]@{
        SamAccountName       = $u.SamAccountName
        DisplayName          = $u.Name
        Department           = $u.Department
        Title                = $u.Title
        Manager              = $managerName
        LastLogon            = if ($lastLogon) { $lastLogon.ToString('yyyy-MM-dd') } else { 'Never' }
        DaysInactive         = if ($lastLogon) { [int]((Get-Date) - $lastLogon).TotalDays } else { [int]((Get-Date) - $u.whenCreated).TotalDays }
        Created              = $u.whenCreated.ToString('yyyy-MM-dd')
        PasswordLastSet      = if ($pwdSet) { $pwdSet.ToString('yyyy-MM-dd') } else { 'Never' }
        PasswordNeverExpires = $u.PasswordNeverExpires
        OU                   = ($u.CanonicalName -replace '/[^/]+$', '')
        Action               = 'Reported'
        DistinguishedName    = $u.DistinguishedName
    }
}
$inactive = @($inactive | Sort-Object DaysInactive -Descending)

Write-Host ("Found {0} inactive account(s) out of {1} enabled users." -f $inactive.Count, $users.Count) -ForegroundColor Yellow

# ---------------------------------------------------------------- remediation
if ($DisableAccounts -and $inactive.Count -gt 0) {
    foreach ($entry in $inactive) {
        $target = $entry.DistinguishedName
        if ($PSCmdlet.ShouldProcess($entry.SamAccountName, "Disable account (inactive $($entry.DaysInactive) days)")) {
            try {
                Disable-ADAccount -Identity $target @adParams
                $note = "Disabled by inactivity audit $(Get-Date -Format 'yyyy-MM-dd') (last logon: $($entry.LastLogon))"
                Set-ADUser -Identity $target -Description $note @adParams
                $entry.Action = 'Disabled'

                if ($QuarantineOU) {
                    Move-ADObject -Identity $target -TargetPath $QuarantineOU @adParams
                    $entry.Action = 'Disabled + Moved'
                }
            }
            catch {
                $entry.Action = "Error: $($_.Exception.Message)"
                Write-Warning "Failed to process $($entry.SamAccountName): $($_.Exception.Message)"
            }
        }
        else {
            $entry.Action = 'WhatIf'
        }
    }
}

# ---------------------------------------------------------------- reports
$csvPath  = Join-Path $ReportPath "InactiveADUsers_$timestamp.csv"
$htmlPath = Join-Path $ReportPath "InactiveADUsers_$timestamp.html"

$inactive | Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8

$style = @'
<style>
 body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#1f2937}
 h1{font-size:20px} .meta{color:#6b7280;margin-bottom:16px}
 table{border-collapse:collapse;width:100%;font-size:13px}
 th{background:#1e3a5f;color:#fff;text-align:left;padding:8px}
 td{padding:6px 8px;border-bottom:1px solid #e5e7eb} tr:nth-child(even){background:#f9fafb}
</style>
'@
$pre = "<h1>Inactive AD Users - $domain</h1><div class='meta'>Threshold: $DaysInactive days | Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm') | Accounts: $($inactive.Count)</div>"

$inactive |
    Select-Object SamAccountName, DisplayName, Department, Manager, LastLogon, DaysInactive, PasswordLastSet, PasswordNeverExpires, OU, Action |
    ConvertTo-Html -Head $style -PreContent $pre -Title "Inactive AD Users - $domain" |
    Out-File -FilePath $htmlPath -Encoding UTF8

Write-Host "CSV report : $csvPath"  -ForegroundColor Green
Write-Host "HTML report: $htmlPath" -ForegroundColor Green

$inactive
