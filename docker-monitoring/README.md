# Docker Monitoring Stack

A small, self-contained monitoring stack for small and mid-size infrastructure:

| Service | Image | Purpose |
|---|---|---|
| **Prometheus** | `prom/prometheus` (pinned) | Collects metrics, evaluates alert rules, keeps data for 15 days / 10 GB |
| **Grafana** | `grafana/grafana-oss` (pinned) | Dashboards. The data source and the *Infrastructure Overview* dashboard are set up automatically. |
| **Alertmanager** | `prom/alertmanager` (pinned) | Groups, routes and suppresses duplicate alerts, then sends them to webhooks (Slack/Teams/ntfy) |
| **node-exporter** | `prom/node-exporter` (pinned) | Metrics for the Docker host itself |
| **syslog-exporter** | built from the **multi-stage `Dockerfile`** | Receives syslog from switches, routers, firewalls and servers. Counts messages per host, severity and facility for Prometheus, and keeps a rotating message log. |

```mermaid
flowchart LR
  devices["Cisco / Firewalls / Linux"] -- "syslog 514 udp/tcp" --> syslog[syslog-exporter]
  servers["node_exporter / windows_exporter"] --> prom[Prometheus]
  syslog -- /metrics --> prom
  node[node-exporter] --> prom
  prom --> am[Alertmanager] --> hooks["Slack / Teams / Webhook"]
  prom --> grafana[Grafana]
```

## Quick start

```bash
cd docker-monitoring
cp .env.example .env                       # set GRAFANA_ADMIN_PASSWORD (required)
docker compose up -d --build
docker compose ps                          # all services should show "healthy"
```

- Grafana: `http://<docker-host>:3000`. Open **Dashboards → Infrastructure → Infrastructure Overview**.
- Prometheus and Alertmanager only listen on `127.0.0.1`. Reach them through an SSH tunnel or a reverse proxy.

### Send syslog to the stack

```text
! Cisco IOS
logging host 192.0.2.50 transport udp port 514
logging trap informational
service timestamps log datetime msec localtime show-timezone
```

```bash
# Linux (rsyslog): /etc/rsyslog.d/90-forward.conf
*.* @@192.0.2.50:514        # @@ = TCP, @ = UDP
```

```bash
# Test from any machine
logger -n 192.0.2.50 -P 514 -p local7.err "test message from $(hostname)"
```

## Multi-stage Dockerfile

1. **builder**: creates a Python virtualenv, installs the pinned dependencies and compiles the app with `py_compile`.
2. **runtime**: a clean `python:3.12-slim` image that receives only the virtualenv and the app. It has no build tools, runs as **non-root user `syslog` (UID 10001)**, includes a `HEALTHCHECK`, and adds OCI labels.

Compose then adds more hardening:
- `read_only: true` file system
- `cap_drop: [ALL]` and `no-new-privileges`
- CPU/memory limits
- Log rotation
- An unprivileged container port (5514) mapped to host port 514

## Files

```text
docker-monitoring/
├── Dockerfile                     # multi-stage build for syslog-exporter
├── docker-compose.yml
├── .env.example                   # copy to .env (git-ignored)
├── syslog-exporter/               # app.py + requirements.txt
├── prometheus/
│   ├── prometheus.yml             # scrape config (RFC 5737 example targets)
│   └── alert.rules.yml            # host + syslog alert rules
├── alertmanager/alertmanager.yml  # routing and receivers
└── grafana/
    ├── provisioning/              # data source + dashboard provider
    └── dashboards/infra-overview.json
```

## Common operations

```bash
docker compose logs -f syslog-exporter                     # live syslog-exporter logs
docker compose exec syslog-exporter tail -f /var/log/syslog-exporter/messages.log
curl -X POST http://127.0.0.1:9090/-/reload                # reload Prometheus config
docker compose pull && docker compose up -d                # upgrade the pinned images
```

## Alerts included

`TargetDown`, `HostHighCpu`, `HostLowMemory`, `HostDiskSpaceLow`, `HostDiskWillFillIn24h`, `SyslogCriticalMessages`, `SyslogErrorBurst`, `SyslogSourceSilent`.
