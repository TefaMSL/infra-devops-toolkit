<#
.SYNOPSIS
    Hyper-V host and virtual machine health check with CSV/HTML reporting.

.DESCRIPTION
    For each Hyper-V host (local or remote) the script checks:

      Host  : free memory, logical processors vs. assigned vCPUs (over-commit ratio),
              free space on volumes holding VM files, vmms service state
      VM    : state, uptime, heartbeat / integration services, CPU usage,
              assigned vs. demand memory, replication health,
              checkpoints older than -MaxCheckpointAgeDays,
              dynamic VHD(X) files near their maximum size, VM generation & config version

    Every finding is classified as OK / Warning / Critical and exported to CSV + HTML.

.PARAMETER ComputerName
    Hyper-V hosts to check. Defaults to the local machine.
    For a failover cluster: -ComputerName (Get-ClusterNode -Cluster HV-CLUSTER01).Name

.PARAMETER MaxCheckpointAgeDays
    Checkpoints older than this are flagged. Default 7.

.PARAMETER MinHostFreeMemoryPercent
    Warn when host free memory falls below this percentage. Default 10.

.PARAMETER MinVolumeFreePercent
    Warn when a VM storage volume has less free space than this. Default 15.

.EXAMPLE
    .\Get-HyperVHealth.ps1

.EXAMPLE
    .\Get-HyperVHealth.ps1 -ComputerName HV-NODE01,HV-NODE02 -MaxCheckpointAgeDays 3

.NOTES
    Requires the Hyper-V PowerShell module and administrative rights on each host.
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName = $env:COMPUTERNAME,
    [ValidateRange(1, 365)][int]$MaxCheckpointAgeDays = 7,
    [ValidateRange(1, 90)][int]$MinHostFreeMemoryPercent = 10,
    [ValidateRange(1, 90)][int]$MinVolumeFreePercent = 15,
    [ValidateRange(1, 32)][double]$MaxVcpuRatio = 4,
    [string]$ReportPath = (Join-Path -Path $PSScriptRoot -ChildPath 'Reports')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module Hyper-V -ErrorAction Stop
New-Item -Path $ReportPath -ItemType Directory -Force | Out-Null

$findings = [System.Collections.Generic.List[object]]::new()
$vmRows   = [System.Collections.Generic.List[object]]::new()

function Add-Finding {
    param(
        [string]$HostName,
        [string]$Target,
        [ValidateSet('OK', 'Warning', 'Critical')][string]$Severity,
        [string]$Check,
        [string]$Detail
    )
    $findings.Add([PSCustomObject]@{
        Host = $HostName; Target = $Target; Severity = $Severity; Check = $Check; Detail = $Detail
    })
}

foreach ($hvHost in $ComputerName) {
    Write-Host "Checking Hyper-V host $hvHost ..." -ForegroundColor Cyan
    try {
        $vmHost = Get-VMHost -ComputerName $hvHost
    }
    catch {
        Add-Finding $hvHost $hvHost 'Critical' 'Connectivity' "Cannot query host: $($_.Exception.Message)"
        continue
    }

    # ------------------------------------------------------------ host checks
    $cimParams = @{ ComputerName = $hvHost }
    $os = Get-CimInstance -ClassName Win32_OperatingSystem @cimParams
    $freeMemPct = [math]::Round($os.FreePhysicalMemory / $os.TotalVisibleMemorySize * 100, 1)
    $sev = if ($freeMemPct -lt ($MinHostFreeMemoryPercent / 2)) { 'Critical' } elseif ($freeMemPct -lt $MinHostFreeMemoryPercent) { 'Warning' } else { 'OK' }
    Add-Finding $hvHost $hvHost $sev 'Host free memory' "$freeMemPct % free of $([math]::Round($os.TotalVisibleMemorySize / 1MB, 1)) GB"

    # Get-Service -ComputerName was removed in PowerShell 7, so query via CIM instead
    $vmms = Get-CimInstance -ClassName Win32_Service -Filter "Name='vmms'" @cimParams -ErrorAction SilentlyContinue
    $vmmsState = if ($vmms) { [string]$vmms.State } else { 'NotInstalled' }
    if ($vmmsState -ne 'Running') {
        Add-Finding $hvHost $hvHost 'Critical' 'vmms service' "Hyper-V Virtual Machine Management service is $vmmsState"
    }

    $vms = @(Get-VM -ComputerName $hvHost)
    $assignedVcpu = ($vms | Where-Object State -eq 'Running' | Measure-Object -Property ProcessorCount -Sum).Sum
    $ratio = if ($vmHost.LogicalProcessorCount) { [math]::Round($assignedVcpu / $vmHost.LogicalProcessorCount, 2) } else { 0 }
    $sev = if ($ratio -gt $MaxVcpuRatio) { 'Warning' } else { 'OK' }
    Add-Finding $hvHost $hvHost $sev 'vCPU over-commit' "$assignedVcpu vCPU on $($vmHost.LogicalProcessorCount) LP (ratio $ratio : 1)"

    # Volumes that hold VM configuration or disks
    $vmPaths = @($vms | ForEach-Object { $_.Path }) + @($vmHost.VirtualHardDiskPath, $vmHost.VirtualMachinePath)
    $driveLetters = $vmPaths | Where-Object { $_ -match '^[A-Za-z]:' } | ForEach-Object { $_.Substring(0, 2).ToUpper() } | Sort-Object -Unique
    foreach ($dl in $driveLetters) {
        $vol = Get-CimInstance -ClassName Win32_LogicalDisk -Filter "DeviceID='$dl'" @cimParams
        if ($vol -and $vol.Size) {
            $freePct = [math]::Round($vol.FreeSpace / $vol.Size * 100, 1)
            $sev = if ($freePct -lt ($MinVolumeFreePercent / 2)) { 'Critical' } elseif ($freePct -lt $MinVolumeFreePercent) { 'Warning' } else { 'OK' }
            Add-Finding $hvHost $dl $sev 'VM volume free space' "$freePct % free ($([math]::Round($vol.FreeSpace / 1GB)) GB of $([math]::Round($vol.Size / 1GB)) GB)"
        }
    }
    # Cluster Shared Volumes are reported under C:\ClusterStorage\
    if ($vmPaths -match 'ClusterStorage') {
        try {
            Get-CimInstance -Namespace root\MSCluster -ClassName MSCluster_DiskPartition @cimParams |
                Where-Object { $_.Path -match 'ClusterStorage' } | ForEach-Object {
                    $freePct = [math]::Round($_.FreeSpace / $_.TotalSize * 100, 1)
                    $sev = if ($freePct -lt $MinVolumeFreePercent) { 'Warning' } else { 'OK' }
                    Add-Finding $hvHost $_.Path $sev 'CSV free space' "$freePct % free"
                }
        } catch { Write-Verbose "CSV query skipped on ${hvHost}: $($_.Exception.Message)" }
    }

    # ------------------------------------------------------------ VM checks
    foreach ($vm in $vms) {
        $name = $vm.Name

        if ($vm.State -ne 'Running') {
            $sev = if ($vm.State -in 'Saved', 'Paused', 'Off') { 'Warning' } else { 'Critical' }
            Add-Finding $hvHost $name $sev 'VM state' "State is $($vm.State)"
        }

        # Heartbeat & integration services
        $heartbeat = $null
        if ($vm.State -eq 'Running') {
            $hb = Get-VMIntegrationService -VM $vm -Name 'Heartbeat' -ErrorAction SilentlyContinue
            $heartbeat = if ($hb) { [string]$hb.PrimaryStatusDescription } else { 'N/A' }
            if ($hb -and $hb.Enabled -and $heartbeat -ne 'OK') {
                Add-Finding $hvHost $name 'Critical' 'Heartbeat' "Heartbeat status: $heartbeat (guest unresponsive or IC outdated)"
            }
            $icDown = Get-VMIntegrationService -VM $vm | Where-Object { $_.Enabled -and $_.PrimaryStatusDescription -notin 'OK', $null, '' -and $_.Name -ne 'Heartbeat' }
            foreach ($ic in $icDown) {
                Add-Finding $hvHost $name 'Warning' 'Integration service' "$($ic.Name): $($ic.PrimaryStatusDescription)"
            }

            if ($vm.MemoryDemand -gt 0 -and $vm.MemoryAssigned -gt 0 -and ($vm.MemoryDemand / $vm.MemoryAssigned) -gt 0.95) {
                Add-Finding $hvHost $name 'Warning' 'Memory pressure' ("Demand {0:N1} GB vs assigned {1:N1} GB" -f ($vm.MemoryDemand / 1GB), ($vm.MemoryAssigned / 1GB))
            }
        }

        # Replication
        if ($vm.ReplicationState -and $vm.ReplicationState -ne 'Disabled') {
            $repHealth = [string]$vm.ReplicationHealth
            if ($repHealth -ne 'Normal') {
                $sev = if ($repHealth -eq 'Critical') { 'Critical' } else { 'Warning' }
                Add-Finding $hvHost $name $sev 'Replication' "Replication health: $repHealth (state $($vm.ReplicationState))"
            }
        }

        # Old checkpoints
        $snaps = @(Get-VMSnapshot -VM $vm -ErrorAction SilentlyContinue)
        $oldSnaps = @($snaps | Where-Object { $_.CreationTime -lt (Get-Date).AddDays(-$MaxCheckpointAgeDays) })
        if ($oldSnaps.Count) {
            $oldest = ($oldSnaps | Sort-Object CreationTime | Select-Object -First 1).CreationTime
            Add-Finding $hvHost $name 'Warning' 'Old checkpoints' "$($oldSnaps.Count) checkpoint(s) older than $MaxCheckpointAgeDays d (oldest $($oldest.ToString('yyyy-MM-dd')))"
        }

        # Virtual disks
        $totalDiskGB = 0
        foreach ($disk in Get-VMHardDiskDrive -VM $vm) {
            try {
                $vhd = Get-VHD -Path $disk.Path -ComputerName $hvHost
                $totalDiskGB += [math]::Round($vhd.FileSize / 1GB, 1)
                if ($vhd.VhdType -eq 'Dynamic' -and $vhd.Size -gt 0 -and ($vhd.FileSize / $vhd.Size) -gt 0.9) {
                    Add-Finding $hvHost $name 'Warning' 'VHD near max size' ("{0}: {1:N0}/{2:N0} GB" -f (Split-Path $disk.Path -Leaf), ($vhd.FileSize / 1GB), ($vhd.Size / 1GB))
                }
                if ($vhd.ParentPath -and -not $snaps.Count) {
                    Add-Finding $hvHost $name 'Warning' 'Orphaned differencing disk' "$(Split-Path $disk.Path -Leaf) has a parent but no checkpoints exist"
                }
            }
            catch {
                Add-Finding $hvHost $name 'Critical' 'VHD access' "Cannot read $($disk.Path): $($_.Exception.Message)"
            }
        }

        $vmRows.Add([PSCustomObject]@{
            Host            = $hvHost
            VM              = $name
            State           = [string]$vm.State
            Uptime          = if ($vm.State -eq 'Running') { "$($vm.Uptime.Days)d $($vm.Uptime.Hours)h" } else { '-' }
            vCPU            = $vm.ProcessorCount
            CPUUsagePct     = $vm.CPUUsage
            MemAssignedGB   = [math]::Round($vm.MemoryAssigned / 1GB, 1)
            MemDemandGB     = [math]::Round($vm.MemoryDemand / 1GB, 1)
            DynamicMemory   = $vm.DynamicMemoryEnabled
            Heartbeat       = $heartbeat
            Replication     = [string]$vm.ReplicationHealth
            Checkpoints     = $snaps.Count
            DiskUsedGB      = $totalDiskGB
            Generation      = $vm.Generation
            ConfigVersion   = $vm.Version
        })
    }
}

# ---------------------------------------------------------------- output
$stamp     = Get-Date -Format 'yyyyMMdd-HHmmss'
$vmCsv     = Join-Path $ReportPath "HyperV_VMs_$stamp.csv"
$findCsv   = Join-Path $ReportPath "HyperV_Findings_$stamp.csv"
$htmlPath  = Join-Path $ReportPath "HyperV_Health_$stamp.html"

$vmRows   | Export-Csv -Path $vmCsv   -NoTypeInformation -Encoding UTF8
$findings | Sort-Object @{ e = { @{ Critical = 0; Warning = 1; OK = 2 }[$_.Severity] } }, Host, Target |
    Export-Csv -Path $findCsv -NoTypeInformation -Encoding UTF8

$crit = @($findings | Where-Object Severity -eq 'Critical').Count
$warn = @($findings | Where-Object Severity -eq 'Warning').Count

$style = @'
<style>
 body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#1f2937} h2{margin-top:28px}
 table{border-collapse:collapse;width:100%;font-size:12px}
 th{background:#1e3a5f;color:#fff;text-align:left;padding:7px} td{padding:6px 7px;border-bottom:1px solid #e5e7eb}
 tr.Critical td{background:#fee2e2} tr.Warning td{background:#fef3c7}
</style>
'@
$findHtml = $findings | Where-Object Severity -ne 'OK' | Sort-Object Severity, Host, Target |
    ConvertTo-Html -Fragment -Property Severity, Host, Target, Check, Detail
$findHtml = $findHtml -replace '<tr><td>(Critical|Warning)</td>', '<tr class="$1"><td>$1</td>'
$vmHtml = $vmRows | ConvertTo-Html -Fragment

ConvertTo-Html -Head $style -Title 'Hyper-V Health Report' -Body @"
<h1>Hyper-V Health Report</h1>
<div>Hosts: $($ComputerName -join ', ') | VMs: $($vmRows.Count) | Critical: $crit | Warning: $warn | $(Get-Date -Format 'yyyy-MM-dd HH:mm')</div>
<h2>Findings</h2>$findHtml
<h2>Virtual machines</h2>$vmHtml
"@ | Out-File -FilePath $htmlPath -Encoding UTF8

$color = if ($crit) { 'Red' } elseif ($warn) { 'Yellow' } else { 'Green' }
Write-Host "Hyper-V health: $crit critical, $warn warning finding(s) across $($vmRows.Count) VM(s)" -ForegroundColor $color
Write-Host "Report: $htmlPath" -ForegroundColor Green

# exit code for schedulers / monitoring
if ($crit) { exit 2 } elseif ($warn) { exit 1 } else { exit 0 }
