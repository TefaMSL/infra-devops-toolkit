#!/usr/bin/env python3
"""
syslog-exporter - receive syslog (RFC 3164 / RFC 5424) over UDP+TCP and expose Prometheus metrics.

Metrics (port 9105, /metrics)
  syslog_messages_total{host, severity, facility}   counter
  syslog_last_message_timestamp_seconds{host}        gauge
  syslog_bytes_received_total{transport}             counter
  syslog_parse_errors_total                          counter

Every message is also appended to a size-rotated log file (one line per message) so that
network devices, firewalls and servers can be searched without a full ELK stack.

Configuration (environment variables)
  SYSLOG_PORT        listen port for UDP and TCP (default 5514, unprivileged)
  METRICS_PORT       Prometheus metrics port (default 9105)
  LOG_DIR            directory for the message log (default /var/log/syslog-exporter)
  LOG_MAX_MB         size before rotation (default 50)
  LOG_BACKUPS        rotated files to keep (default 10)
  MAX_HOST_LABELS    cap on distinct host label values to protect Prometheus (default 500)
"""

from __future__ import annotations

import logging
import os
import re
import signal
import socketserver
import sys
import threading
import time
from logging.handlers import RotatingFileHandler
from pathlib import Path

from prometheus_client import Counter, Gauge, start_http_server

SEVERITIES = ["emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"]
FACILITIES = [
    "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron",
    "authpriv", "ftp", "ntp", "security", "console", "solaris-cron",
    "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7",
]

# <PRI>VERSION TIMESTAMP HOSTNAME ...         (RFC 5424)
RFC5424 = re.compile(r"^<(?P<pri>\d{1,3})>(?P<ver>\d)\s+(?P<ts>\S+)\s+(?P<host>\S+)\s+(?P<rest>.*)$", re.S)
# <PRI>Mmm dd hh:mm:ss HOSTNAME ...           (RFC 3164 / BSD)
RFC3164 = re.compile(r"^<(?P<pri>\d{1,3})>(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<rest>.*)$", re.S)
# <PRI>seq: *Mmm dd ... : %FAC-SEV-MNEMONIC   (Cisco IOS without hostname)
PRI_ONLY = re.compile(r"^<(?P<pri>\d{1,3})>(?P<rest>.*)$", re.S)

SYSLOG_PORT = int(os.getenv("SYSLOG_PORT", "5514"))
METRICS_PORT = int(os.getenv("METRICS_PORT", "9105"))
LOG_DIR = Path(os.getenv("LOG_DIR", "/var/log/syslog-exporter"))
LOG_MAX_MB = int(os.getenv("LOG_MAX_MB", "50"))
LOG_BACKUPS = int(os.getenv("LOG_BACKUPS", "10"))
MAX_HOST_LABELS = int(os.getenv("MAX_HOST_LABELS", "500"))

MESSAGES = Counter("syslog_messages_total", "Syslog messages received", ["host", "severity", "facility"])
LAST_SEEN = Gauge("syslog_last_message_timestamp_seconds", "Unix time of last message per host", ["host"])
BYTES = Counter("syslog_bytes_received_total", "Raw syslog bytes received", ["transport"])
PARSE_ERRORS = Counter("syslog_parse_errors_total", "Messages that could not be parsed")

_known_hosts: set[str] = set()
_hosts_lock = threading.Lock()

console = logging.getLogger("syslog-exporter")
message_log = logging.getLogger("syslog-messages")


def setup_logging() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s", stream=sys.stdout)
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    handler = RotatingFileHandler(
        LOG_DIR / "messages.log", maxBytes=LOG_MAX_MB * 1024 * 1024, backupCount=LOG_BACKUPS, encoding="utf-8"
    )
    handler.setFormatter(logging.Formatter("%(message)s"))
    message_log.addHandler(handler)
    message_log.setLevel(logging.INFO)
    message_log.propagate = False


def host_label(host: str) -> str:
    """Bound label cardinality: unknown hosts beyond the cap are grouped as 'other'."""
    host = host.lower()[:64]
    with _hosts_lock:
        if host in _known_hosts:
            return host
        if len(_known_hosts) < MAX_HOST_LABELS:
            _known_hosts.add(host)
            return host
    return "other"


def handle_message(raw: bytes, peer_ip: str, transport: str) -> None:
    BYTES.labels(transport).inc(len(raw))
    text = raw.decode("utf-8", errors="replace").strip()
    if not text:
        return

    match = RFC5424.match(text) or RFC3164.match(text)
    host = match.group("host") if match else peer_ip
    if not match:
        match = PRI_ONLY.match(text)
    if not match:
        PARSE_ERRORS.inc()
        message_log.info("%s %s unparsed %s", time.strftime("%Y-%m-%dT%H:%M:%S"), peer_ip, text)
        return

    pri = int(match.group("pri"))
    if pri > 191:
        PARSE_ERRORS.inc()
        return
    facility = FACILITIES[pri // 8] if pri // 8 < len(FACILITIES) else str(pri // 8)
    severity = SEVERITIES[pri % 8]
    if host in ("-", ""):
        host = peer_ip

    label = host_label(host)
    MESSAGES.labels(label, severity, facility).inc()
    LAST_SEEN.labels(label).set(time.time())
    message_log.info(
        "%s %s %s.%s %s", time.strftime("%Y-%m-%dT%H:%M:%S"), host, facility, severity, match.group("rest")
    )


class UDPHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        data = self.request[0]
        handle_message(data, self.client_address[0], "udp")


class TCPHandler(socketserver.StreamRequestHandler):
    """Supports newline-delimited framing and RFC 6587 octet-counting."""

    timeout = 300

    def handle(self) -> None:
        peer = self.client_address[0]
        while True:
            first = self.rfile.peek(1)[:1] if hasattr(self.rfile, "peek") else b""
            if first.isdigit():
                length_bytes = b""
                while (ch := self.rfile.read(1)) and ch != b" ":
                    length_bytes += ch
                if not length_bytes.isdigit():
                    return
                data = self.rfile.read(int(length_bytes))
            else:
                data = self.rfile.readline(65536)
            if not data:
                return
            handle_message(data, peer, "tcp")


class ThreadedUDPServer(socketserver.ThreadingMixIn, socketserver.UDPServer):
    daemon_threads = True
    allow_reuse_address = True


class ThreadedTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True


def main() -> int:
    setup_logging()
    start_http_server(METRICS_PORT)
    udp = ThreadedUDPServer(("0.0.0.0", SYSLOG_PORT), UDPHandler)
    tcp = ThreadedTCPServer(("0.0.0.0", SYSLOG_PORT), TCPHandler)

    for server in (udp, tcp):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    console.info("Listening for syslog on udp/tcp %d, metrics on :%d/metrics", SYSLOG_PORT, METRICS_PORT)

    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    stop.wait()

    console.info("Shutting down")
    udp.shutdown()
    tcp.shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main())
