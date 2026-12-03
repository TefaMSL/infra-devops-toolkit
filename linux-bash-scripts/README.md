# Linux Bash Scripts

Scripts for hardening, firewall auditing, health monitoring and backup rotation on Linux servers. Tested targets are **Ubuntu 22.04/24.04**, **Debian 12**, and **RHEL / Rocky / Alma 9**.

| Script | Purpose | Exit codes |
|---|---|---|
| `harden_server.sh` | Baseline hardening: patching, SSH, sysctl, UFW/firewalld, fail2ban, auditd, file permissions and legacy services. | 0 ok / 1 error |
| `firewall_audit.sh` | Detects UFW, firewalld, nftables or iptables. Audits default policy, rules, externally exposed sockets and risky ports. | 0 / 1 warn / 2 crit |
| `health_monitor.sh` | Checks disk, inodes, memory, swap, load per core, required services and failed units. Can alert by webhook or mail. | 0 / 1 warn / 2 crit |
| `backup_rotate.sh` | Creates tar.gz/zst backups with SHA-256 checksums, optional DB dumps, GFS rotation and rsync off-site copy. | 0 ok / 1 error |

## Quick start

```bash
chmod +x *.sh

# 1. Preview hardening first, then apply it (keep a second SSH session open!)
sudo ./harden_server.sh --dry-run
sudo ./harden_server.sh --ssh-port 22 --allow-port 443/tcp

# 2. Audit the firewall and write a report
sudo ./firewall_audit.sh -o /var/log/firewall_audit_$(date +%F).txt

# 3. Health check with Slack/Teams webhook alerts
./health_monitor.sh -s "sshd cron nginx docker" -w 80 -c 90 --webhook "https://hooks.example.com/services/XXX"

# 4. Nightly backup: 7 daily / 4 weekly / 12 monthly, plus off-site copy
sudo ./backup_rotate.sh -s "/etc /var/www /home" -d /backup \
     --exclude '*.log' --pg-dump all --remote backup@backup.example.com:/srv/backups
```

## Safety features

- **`harden_server.sh`**
  - Backs up every file it touches to `/var/backups/hardening/<timestamp>/`.
  - Validates the new SSH config with `sshd -t` before reloading, and rolls back if it fails.
  - Keeps password authentication on if no `authorized_keys` file exists, so you are never locked out.
- **`backup_rotate.sh`**
  - Uses `flock` so two runs cannot overlap.
  - Tests each archive after creating it.
  - Hard-links promoted copies to save space.
  - Reads DB credentials only from `~/.my.cnf` or peer authentication, never from the command line.
- **All scripts**
  - Use `set -Euo pipefail` and print clear log lines.
  - Return monitoring-friendly exit codes (Nagios/Icinga/Zabbix compatible).

## Scheduling (cron)

```cron
*/5 * * * *  /opt/infra-devops-toolkit/linux-bash-scripts/health_monitor.sh -s "sshd nginx" >/dev/null
0 6 * * 1    /opt/infra-devops-toolkit/linux-bash-scripts/firewall_audit.sh -q -o /var/log/fw_audit.txt
30 2 * * *   /opt/infra-devops-toolkit/linux-bash-scripts/backup_rotate.sh -s "/etc /var/www" -d /backup >> /var/log/backup_rotate.log 2>&1
```

`health_monitor.sh` can also read its settings from `/etc/default/health_monitor`, for example `SERVICES="sshd nginx"`, `DISK_WARN=85` or `WEBHOOK_URL=...`.
