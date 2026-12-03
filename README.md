# Infrastructure, Network Security & DevOps Automation Toolkit

[![Lint](https://github.com/TefaMSL/infra-devops-toolkit/actions/workflows/lint.yml/badge.svg)](https://github.com/TefaMSL/infra-devops-toolkit/actions/workflows/lint.yml)
![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?logo=python&logoColor=white)
![Bash](https://img.shields.io/badge/Bash-4.4%2B-4EAA25?logo=gnubash&logoColor=white)
![PowerShell](https://img.shields.io/badge/PowerShell-5.1%20%7C%207-5391FE?logo=powershell&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-green)

A set of automation scripts for **network, Linux, Windows/Active Directory and monitoring** work. They cover the routine jobs of running infrastructure: config backups, hardening, compliance audits, health checks and observability.

> [!NOTE]
> Everything in this repository is **sanitized**. There are no real credentials, hostnames or internal IP addresses. Example addresses use the RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and domains use `example.com`. Secrets are always read from environment variables, `.env` files that git ignores, or interactive prompts.

## Contents

| Folder | Stack | Highlights |
|---|---|---|
| [`cisco-backup-python/`](./cisco-backup-python) | Python 3, Netmiko, Paramiko, PyYAML | Backs up Cisco IOS/XE/NX-OS/ASA configs from many devices at once. Diffs each config against the previous one with secrets masked, applies retention, keeps rotating logs and writes a JSON run summary. Includes a drift checker against golden configs. |
| [`linux-bash-scripts/`](./linux-bash-scripts) | Bash | Server hardening (SSH, sysctl, UFW/firewalld, fail2ban, auditd), firewall and exposed-port audit, disk/memory/service health checks with webhook alerts, and GFS backup rotation. |
| [`windows-ad-powershell/`](./windows-ad-powershell) | PowerShell 5.1 / 7 | Finds and cleans up inactive AD users (`-WhatIf` safe). GPO, BitLocker and WSUS compliance reporting over WinRM. Hyper-V host and VM health checks with HTML reports. |
| [`docker-monitoring/`](./docker-monitoring) | Docker, Compose | Prometheus, Grafana, Alertmanager and node-exporter, plus a custom **syslog-exporter** built with a hardened **multi-stage Dockerfile**. Data sources, dashboards and alert rules are set up automatically. |

## Repository layout

```text
infra-devops-toolkit/
├── cisco-backup-python/
│   ├── cisco_backup.py          # concurrent config backup + diff + retention
│   ├── config_diff.py           # file/device/baseline diff, HTML report
│   ├── common.py                # logging, normalisation, secret masking
│   ├── inventory.example.yaml
│   └── requirements.txt
├── linux-bash-scripts/
│   ├── harden_server.sh         # Ubuntu/Debian + RHEL family
│   ├── firewall_audit.sh        # ufw / firewalld / nftables / iptables
│   ├── health_monitor.sh        # disk, inode, memory, load, services
│   └── backup_rotate.sh         # tar + sha256 + GFS rotation + rsync
├── windows-ad-powershell/
│   ├── Get-InactiveADUsers.ps1
│   ├── Get-ComplianceReport.ps1 # GPO / BitLocker / WSUS
│   └── Get-HyperVHealth.ps1
├── docker-monitoring/
│   ├── Dockerfile               # multi-stage syslog-exporter
│   ├── docker-compose.yml
│   ├── prometheus/  alertmanager/  grafana/  syslog-exporter/
│   └── .env.example
└── .github/workflows/lint.yml   # ShellCheck, Python, PSScriptAnalyzer, hadolint, compose
```

## Quick start

```bash
git clone https://github.com/TefaMSL/infra-devops-toolkit.git
cd infra-devops-toolkit
```

**Cisco backups**
```bash
cd cisco-backup-python && pip install -r requirements.txt
cp inventory.example.yaml inventory.yaml
export NET_USERNAME=netbackup NET_PASSWORD='***'
python3 cisco_backup.py -i inventory.yaml -w 8 -k 30
```

**Linux**
```bash
sudo ./linux-bash-scripts/harden_server.sh --dry-run
sudo ./linux-bash-scripts/firewall_audit.sh -o /tmp/fw_audit.txt
```

**Windows / AD**
```powershell
.\windows-ad-powershell\Get-InactiveADUsers.ps1 -DaysInactive 90 -WhatIf
.\windows-ad-powershell\Get-ComplianceReport.ps1 -SearchBase "OU=Workstations,DC=corp,DC=example,DC=com"
```

**Monitoring stack**
```bash
cd docker-monitoring && cp .env.example .env   # set GRAFANA_ADMIN_PASSWORD
docker compose up -d --build
```

Each folder has its own README with full options, examples and scheduling notes for cron, Task Scheduler and gMSA accounts.

## Design principles

- **Safe by default.** Scripts that change things support `--dry-run` or `-WhatIf`, back up files before editing them and validate configs before applying them (`sshd -t`). They avoid locking you out.
- **No secrets in code.** Credentials come from environment variables, `.env` files, `~/.my.cnf` or gMSA accounts. Backups, reports and `.env` files are git-ignored.
- **Monitoring-friendly.** Consistent exit codes (`0` OK / `1` warning / `2` critical), structured logs, and CSV/HTML/JSON output.
- **Idempotent.** You can safely re-run every script; nothing gets duplicated.
- **Minimal dependencies.** Standard tooling only. Images and Python packages are pinned.

## Security

These scripts are meant to be run by authorised administrators on systems they manage. Review and test them in a lab before using them in production. If you find a security issue, please open a private security advisory on this repository instead of a public issue.

## License

[MIT](./LICENSE)
