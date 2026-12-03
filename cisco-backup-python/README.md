# Cisco Config Backup (Python)

These scripts back up Cisco IOS / IOS-XE / NX-OS / ASA configurations over SSH using **Netmiko**, which runs on **Paramiko**. They also track changes with diffs and write rotating logs.

| File | Purpose |
|---|---|
| `cisco_backup.py` | Backs up many devices at once from a YAML inventory. It normalises each config, diffs it against the previous backup, applies retention and writes a JSON run summary. |
| `config_diff.py` | Compares two backups, the latest two backups of one device, or a device against a golden baseline. It can also write an HTML report. |
| `common.py` | Shared logging setup, removal of lines that change on every run, and secret masking. |
| `inventory.example.yaml` | Example inventory. All addresses are RFC 5737 documentation ranges, not real devices. |
| `requirements.txt` | Pinned dependencies. |

## Setup

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp inventory.example.yaml inventory.yaml      # inventory.yaml is git-ignored
```

The scripts read credentials **only from environment variables**. They are never stored in files or passed as command-line arguments:

```bash
export NET_USERNAME=netbackup
export NET_PASSWORD='use-a-vault-or-secret-manager'
export NET_SECRET='enable-secret'              # optional
```

> Use a dedicated read-only account (`privilege 15` with `view` restrictions, or TACACS+ command authorisation). It only needs `show running-config`.

## Usage

```bash
# Back up every device, 8 at a time, keeping the last 30 versions per device
python3 cisco_backup.py -i inventory.yaml -o backups -w 8 -k 30

# Back up one group or a single device
python3 cisco_backup.py --group core
python3 cisco_backup.py --device branch-rtr-01 --prompt   # prompts for missing credentials

# Check the inventory without connecting to anything
python3 cisco_backup.py --dry-run

# Diff the two newest backups of a device
python3 config_diff.py --device core-sw-01 --backup-dir backups --html core-sw-01.html

# Compare a device against a golden baseline, ignoring description lines
python3 config_diff.py --baseline golden/access.cfg backups/core/core-sw-01/core-sw-01_*.cfg --ignore '^ description'
```

### Output layout

```text
backups/
├── last_run_summary.json
└── core/
    └── core-sw-01/
        ├── core-sw-01_20260101T020000Z.cfg
        ├── core-sw-01_20260102T020000Z.cfg
        └── core-sw-01_20260102T020000Z.diff   # secrets masked
logs/cisco_backup.log                           # rotates at 5 MB, keeps 10 files
```

### Exit codes

| Script | 0 | 1 | 2 |
|---|---|---|---|
| `cisco_backup.py` | all devices OK | one or more devices failed | inventory error |
| `config_diff.py` | identical | differences found | error |

## Scheduling

Example cron entry that runs daily at 02:00. Credentials come from a root-only environment file:

```cron
0 2 * * * cd /opt/infra-devops-toolkit/cisco-backup-python && . /etc/netbackup.env && .venv/bin/python cisco_backup.py -w 8 -k 60 >> logs/cron.log 2>&1
```

## Security notes

- Lines that change on every `show run`, such as `ntp clock-period`, timestamps and ASA checksums, are removed. This means a backup is only saved when the configuration really changed.
- Diff files and `config_diff.py` output **mask** secrets, keys and SNMP communities by default.
- Backup files are written with `0600` permissions. Keep the `backups/` folder out of public repositories; it is already in `.gitignore`.
