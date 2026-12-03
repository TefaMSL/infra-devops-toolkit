<#
.SYNOPSIS
    Endpoint compliance report: Group Policy, BitLocker and Windows Update (WSUS) status.

.DESCRIPTION
    Collects compliance data from domain computers over WinRM (Invoke-Command) in parallel:

      Group Policy : last successful computer policy refresh, applied GPO count, errors in last 24h
      BitLocker    : protection status, encryption method/percentage, key protectors for OS drive,
                     whether a recovery password protector exists
      Windows Update / WSUS : configured WSUS server, target group, last update install date,
                     days since last patch, pending reboot

    Each computer is scored as Compliant / NonCompliant / Unreachable against configurable
    thresholds and exported to CSV + colour-coded HTML.

.PARAMETER ComputerName
    One or more computers. If omitted, enabled Windows computers are queried from AD (see -SearchBase).

.PARAMETER SearchBase
    OU distinguished name used when -ComputerName is not specified.

.PARAMETER MaxPatchAgeDays
    Maximum days since last update install before a computer is non-compliant. Default 35.

.PARAMETER MaxGpoAgeHours
    Maximum hours since last successful GPO refresh. Default 24.

.PARAMETER ExpectedWsusServer
    Optional. If set, the configured WUServer must match (e.g. https://wsus.corp.example.com:8531).

.PARAMETER ThrottleLimit
    Parallel WinRM sessions. Default 32.

.EXAMPLE
    .\Get-ComplianceReport.ps1 -SearchBase "OU=Workstations,DC=corp,DC=example,DC=com"

.EXAMPLE
    .\Get-ComplianceReport.ps1 -ComputerName PC-001,PC-002 -ExpectedWsusServer "https://wsus.corp.example.com:8531"

.NOTES
    Requires WinRM enabled on targets and local admin rights. ActiveDirectory module only needed
    when discovering computers from AD. Works with Windows PowerShell 5.1 and PowerShell 7+.
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName,
    [string]$SearchBase,
    [ValidateRange(1, 365)][int]$MaxPatchAgeDays = 35,
    [ValidateRange(1, 720)][int]$MaxGpoAgeHours = 24,
    [string]$ExpectedWsusServer,
    [int]$ThrottleLimit = 32,
    [pscredential]$Credential,
    [string]$ReportPath = (Join-Path -Path $PSScriptRoot -ChildPath 'Reports')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
New-Item -Path $ReportPath -ItemType Directory -Force | Out-Null

# ---------------------------------------------------------------- targets
if (-not $ComputerName) {
    Import-Module ActiveDirectory -ErrorAction Stop
    $adFilter = @{ Filter = 'Enabled -eq $true -and OperatingSystem -like "Windows*"'; Properties = 'OperatingSystem' }
    if ($SearchBase) { $adFilter['SearchBase'] = $SearchBase }
    $ComputerName = Get-ADComputer @adFilter | Select-Object -ExpandProperty DNSHostName | Where-Object { $_ }
}
Write-Host "Collecting compliance data from $($ComputerName.Count) computer(s)..." -ForegroundColor Cyan

# ---------------------------------------------------------------- remote collector
$collector = {
    $ErrorActionPreference = 'SilentlyContinue'
    $result = [ordered]@{}

    # --- OS
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $result.OS          = $os.Caption
    $result.Build       = $os.BuildNumber
    $result.LastBoot    = $os.LastBootUpTime

    # --- Group Policy: last successful machine policy processing time (FILETIME in registry)
    $gpKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\State\Machine\Extension-List\{00000000-0000-0000-0000-000000000000}'
    $gp = Get-ItemProperty -Path $gpKey
    if ($gp -and $gp.EndTimeHi) {
        $fileTime = ([int64]$gp.EndTimeHi -shl 32) -bor [uint32]$gp.EndTimeLo
        $result.GpoLastApplied = [DateTime]::FromFileTimeUtc($fileTime).ToLocalTime()
    } else { $result.GpoLastApplied = $null }

    $result.GpoCount = @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\State\Machine\GPO-List' -ErrorAction SilentlyContinue).Count
    $result.GpoErrors24h = @(Get-WinEvent -FilterHashtable @{
        LogName = 'Microsoft-Windows-GroupPolicy/Operational'; Level = 2; StartTime = (Get-Date).AddDays(-1)
    } -MaxEvents 50 -ErrorAction SilentlyContinue).Count

    # --- BitLocker (OS volume)
    $bl = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction SilentlyContinue
    if ($bl) {
        $result.BitLockerStatus     = [string]$bl.ProtectionStatus
        $result.EncryptionMethod    = [string]$bl.EncryptionMethod
        $result.EncryptionPercent   = $bl.EncryptionPercentage
        $result.KeyProtectors       = ($bl.KeyProtector.KeyProtectorType | ForEach-Object { [string]$_ }) -join ','
        $result.HasRecoveryPassword = [bool]($bl.KeyProtector | Where-Object { [string]$_.KeyProtectorType -eq 'RecoveryPassword' })
    } else {
        # Fallback for systems without the BitLocker module (e.g. Server Core without feature)
        $vol = Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -Filter "DriveLetter='$env:SystemDrive'"
        $result.BitLockerStatus     = if ($vol) { @('Off', 'On', 'Unknown')[$vol.ProtectionStatus] } else { 'NotAvailable' }
        $result.EncryptionMethod    = ''
        $result.EncryptionPercent   = $null
        $result.KeyProtectors       = ''
        $result.HasRecoveryPassword = $false
    }

    # --- Windows Update / WSUS configuration
    $wu   = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
    $wuAU = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
    $result.WsusServer    = if ($wu)   { $wu.WUServer } else { $null }
    $result.WsusTarget    = if ($wu)   { $wu.TargetGroup } else { $null }
    $result.UseWsus       = if ($wuAU) { [bool]$wuAU.UseWUServer } else { $false }

    # Last successful update install - Windows Update Agent COM API is the most reliable source
    $lastInstall = $null
    try {
        $session  = New-Object -ComObject Microsoft.Update.Session
        $searcher = $session.CreateUpdateSearcher()
        $count    = $searcher.GetTotalHistoryCount()
        if ($count -gt 0) {
            $lastInstall = $searcher.QueryHistory(0, [Math]::Min($count, 100)) |
                Where-Object { $_.Operation -eq 1 -and $_.ResultCode -eq 2 } |
                Sort-Object Date -Descending | Select-Object -First 1 -ExpandProperty Date
        }
    } catch { }
    if (-not $lastInstall) {
        $lastInstall = Get-HotFix | Where-Object InstalledOn | Sort-Object InstalledOn -Descending |
            Select-Object -First 1 -ExpandProperty InstalledOn
    }
    $result.LastPatchInstalled = $lastInstall

    # --- Pending reboot
    $pending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
               (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or
               [bool](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue)
    $result.PendingReboot = $pending

    [PSCustomObject]$result
}

# ---------------------------------------------------------------- run in parallel
$icmParams = @{
    ComputerName  = $ComputerName
    ScriptBlock   = $collector
    ThrottleLimit = $ThrottleLimit
    ErrorAction   = 'SilentlyContinue'
    ErrorVariable = 'remoteErrors'
}
if ($Credential) { $icmParams['Credential'] = $Credential }

$raw = Invoke-Command @icmParams
$now = Get-Date

# ---------------------------------------------------------------- evaluate
$report = foreach ($r in $raw) {
    $issues = [System.Collections.Generic.List[string]]::new()

    $gpoAge = if ($r.GpoLastApplied) { [math]::Round(($now - $r.GpoLastApplied).TotalHours, 1) } else { $null }
    if ($null -eq $gpoAge)               { $issues.Add('GPO never applied') }
    elseif ($gpoAge -gt $MaxGpoAgeHours) { $issues.Add("GPO stale ($gpoAge h)") }
    if ($r.GpoErrors24h -gt 0)           { $issues.Add("$($r.GpoErrors24h) GPO error(s) 24h") }

    if ($r.BitLockerStatus -ne 'On')     { $issues.Add("BitLocker $($r.BitLockerStatus)") }
    elseif (-not $r.HasRecoveryPassword) { $issues.Add('No BitLocker recovery password') }

    $patchAge = if ($r.LastPatchInstalled) { [int]($now - [datetime]$r.LastPatchInstalled).TotalDays } else { $null }
    if ($null -eq $patchAge)               { $issues.Add('No patch history') }
    elseif ($patchAge -gt $MaxPatchAgeDays) { $issues.Add("Last patch $patchAge days ago") }

    if (-not $r.UseWsus -or -not $r.WsusServer) { $issues.Add('WSUS not configured') }
    elseif ($ExpectedWsusServer -and $r.WsusServer -ne $ExpectedWsusServer) { $issues.Add("Unexpected WSUS: $($r.WsusServer)") }
    if ($r.PendingReboot) { $issues.Add('Reboot pending') }

    [PSCustomObject]@{
        Computer          = $r.PSComputerName
        Status            = if ($issues.Count) { 'NonCompliant' } else { 'Compliant' }
        Issues            = $issues -join '; '
        OS                = $r.OS
        Build             = $r.Build
        GpoLastApplied    = $r.GpoLastApplied
        GpoAgeHours       = $gpoAge
        GpoCount          = $r.GpoCount
        BitLocker         = $r.BitLockerStatus
        EncryptionMethod  = $r.EncryptionMethod
        EncryptionPercent = $r.EncryptionPercent
        RecoveryPassword  = $r.HasRecoveryPassword
        WsusServer        = $r.WsusServer
        WsusTargetGroup   = $r.WsusTarget
        LastPatch         = $r.LastPatchInstalled
        PatchAgeDays      = $patchAge
        PendingReboot     = $r.PendingReboot
        LastBoot          = $r.LastBoot
    }
}

$reached = @($raw | ForEach-Object PSComputerName)
$unreachable = $ComputerName | Where-Object { $reached -notcontains $_ } | ForEach-Object {
    $target = $_
    $err = $remoteErrors | Where-Object { $_.TargetObject -eq $target } | Select-Object -First 1
    [PSCustomObject]@{ Computer = $target; Status = 'Unreachable'; Issues = if ($err) { $err.Exception.Message } else { 'WinRM connection failed' } }
}
$report = @($report) + @($unreachable) | Sort-Object Status, Computer

# ---------------------------------------------------------------- output
$stamp    = Get-Date -Format 'yyyyMMdd-HHmmss'
$csvPath  = Join-Path $ReportPath "ComplianceReport_$stamp.csv"
$htmlPath = Join-Path $ReportPath "ComplianceReport_$stamp.html"
$report | Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8

$total = $report.Count
$ok    = @($report | Where-Object Status -eq 'Compliant').Count
$bad   = @($report | Where-Object Status -eq 'NonCompliant').Count
$down  = @($report | Where-Object Status -eq 'Unreachable').Count
$pct   = if ($total) { [math]::Round($ok / $total * 100, 1) } else { 0 }

$style = @'
<style>
 body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#1f2937}
 .cards{display:flex;gap:12px;margin:12px 0 20px} .card{padding:12px 18px;border-radius:8px;background:#f3f4f6;min-width:140px}
 .card b{display:block;font-size:22px}
 table{border-collapse:collapse;width:100%;font-size:12px}
 th{background:#1e3a5f;color:#fff;text-align:left;padding:7px}
 td{padding:6px 7px;border-bottom:1px solid #e5e7eb}
 tr.Compliant td:nth-child(2){color:#15803d;font-weight:600}
 tr.NonCompliant td:nth-child(2){color:#b91c1c;font-weight:600}
 tr.Unreachable td:nth-child(2){color:#92400e;font-weight:600}
</style>
'@
$pre = @"
<h1>Endpoint Compliance Report</h1>
<div>Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm') | Patch age limit: $MaxPatchAgeDays d | GPO age limit: $MaxGpoAgeHours h</div>
<div class='cards'>
 <div class='card'>Compliance<b>$pct %</b></div><div class='card'>Compliant<b>$ok</b></div>
 <div class='card'>Non-compliant<b>$bad</b></div><div class='card'>Unreachable<b>$down</b></div>
</div>
"@

$html = $report |
    Select-Object Computer, Status, Issues, OS, BitLocker, RecoveryPassword, GpoAgeHours, PatchAgeDays, WsusServer, PendingReboot |
    ConvertTo-Html -Head $style -PreContent $pre -Title 'Endpoint Compliance Report'
# tag rows with their status for CSS colouring
$html = $html -replace '<tr><td>([^<]*)</td><td>(Compliant|NonCompliant|Unreachable)</td>', '<tr class="$2"><td>$1</td><td>$2</td>'
$html | Out-File -FilePath $htmlPath -Encoding UTF8

Write-Host ("Compliance: {0}% ({1} compliant, {2} non-compliant, {3} unreachable)" -f $pct, $ok, $bad, $down) -ForegroundColor Yellow
Write-Host "CSV : $csvPath"  -ForegroundColor Green
Write-Host "HTML: $htmlPath" -ForegroundColor Green

$report
