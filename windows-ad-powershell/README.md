# Windows / Active Directory PowerShell

Audit and compliance scripts for Active Directory, endpoint security, and Hyper-V. Each script writes **CSV + HTML reports** to `.\Reports\` and also returns objects to the pipeline.

| Script | What it checks |
|---|---|
| `Get-InactiveADUsers.ps1` | Finds enabled users with no logon for X days or who never logged on. Supports excluded groups and name patterns. Can **disable** accounts and move them to a quarantine OU, with `-WhatIf` / `-Confirm` support. |
| `Get-ComplianceReport.ps1` | Checks computers in parallel over WinRM for **GPO** refresh age and errors, **BitLocker** protection and recovery key, **WSUS** server, patch age and pending reboot. Calculates a compliance percentage. |
| `Get-HyperVHealth.ps1` | **Hyper-V** host memory, vCPU over-commit and VM storage free space. For each VM: state, heartbeat, integration services, memory pressure, replication health, old checkpoints and VHD capacity. Returns exit code 0/1/2. |

## Requirements

- Windows PowerShell 5.1 or PowerShell 7+
- **RSAT: Active Directory** module (`Get-InactiveADUsers.ps1`, and computer discovery in the compliance report)
- WinRM enabled on target computers, plus local admin rights (`Get-ComplianceReport.ps1`)
- **Hyper-V** PowerShell module and admin rights on the hosts (`Get-HyperVHealth.ps1`)

```powershell
# One-time install of the RSAT AD tools on Windows 10/11
Add-WindowsCapability -Online -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0
```

## Examples

```powershell
# Inactive users: report only
.\Get-InactiveADUsers.ps1 -DaysInactive 90 -SearchBase "OU=Staff,DC=corp,DC=example,DC=com"

# Preview what would be disabled and moved, without changing anything
.\Get-InactiveADUsers.ps1 -DaysInactive 120 -DisableAccounts `
    -QuarantineOU "OU=Disabled Users,DC=corp,DC=example,DC=com" -WhatIf

# Compliance across all workstations, enforcing the corporate WSUS server
.\Get-ComplianceReport.ps1 -SearchBase "OU=Workstations,DC=corp,DC=example,DC=com" `
    -ExpectedWsusServer "https://wsus.corp.example.com:8531" -MaxPatchAgeDays 30

# Hyper-V cluster health
.\Get-HyperVHealth.ps1 -ComputerName (Get-ClusterNode -Cluster HV-CLUSTER01).Name -MaxCheckpointAgeDays 3
```

## Scheduling

Run these as a scheduled task under a **gMSA** (group managed service account). That way no password is stored:

```powershell
$action  = New-ScheduledTaskAction -Execute 'powershell.exe' `
           -Argument '-NoProfile -ExecutionPolicy Bypass -File C:\Scripts\Get-HyperVHealth.ps1'
$trigger = New-ScheduledTaskTrigger -Daily -At 6am
$principal = New-ScheduledTaskPrincipal -UserId 'CORP\gmsa-audit$' -LogonType Password
Register-ScheduledTask -TaskName 'HyperV Health' -Action $action -Trigger $trigger -Principal $principal
```

## Notes

- `lastLogonTimestamp` only replicates every 9 to 14 days. Use inactivity thresholds of **60 days or more**.
- The compliance script reads the GPO refresh time from the registry (a FILETIME value). It does **not** parse `gpresult` text, so it works on any Windows display language.
- Reports may contain user and computer names. Store them in a restricted share. `Reports/` is git-ignored.
