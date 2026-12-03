"""Shared helpers for the Cisco backup toolkit: logging and config normalisation."""

from __future__ import annotations

import logging
import re
import sys
from logging.handlers import RotatingFileHandler
from pathlib import Path

LOG_FORMAT = "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"

# Lines that change on every "show run" without a real configuration change.
# Removing them keeps diffs meaningful.
VOLATILE_PATTERNS = [
    re.compile(r"^Building configuration\.\.\.\s*$"),
    re.compile(r"^Current configuration\s*:\s*\d+ bytes\s*$"),
    re.compile(r"^! Last configuration change at .*$"),
    re.compile(r"^! NVRAM config last updated at .*$"),
    re.compile(r"^! No configuration change since last restart\s*$"),
    re.compile(r"^ntp clock-period \d+\s*$"),
    re.compile(r"^: Saved\s*$"),                       # ASA
    re.compile(r"^: Written by .* at .*$"),            # ASA
    re.compile(r"^Cryptochecksum:[0-9a-f]+\s*$"),      # ASA
]

# Secrets that must never be written to logs or diffs in clear text.
SECRET_PATTERNS = [
    (re.compile(r"^(\s*(?:enable )?secret \d+ ).*$"), r"\1<removed>"),
    (re.compile(r"^(\s*(?:enable )?password(?: \d+)? ).*$"), r"\1<removed>"),
    (re.compile(r"^(\s*username \S+ (?:privilege \d+ )?(?:secret|password) \d+ ).*$"), r"\1<removed>"),
    (re.compile(r"^(\s*snmp-server community )\S+(.*)$"), r"\1<removed>\2"),
    (re.compile(r"^(\s*(?:tacacs|radius)-server key(?: \d+)? ).*$"), r"\1<removed>"),
    (re.compile(r"^(\s*key \d+ ).*$"), r"\1<removed>"),
    (re.compile(r"^(\s*pre-shared-key(?: \d+)? ).*$"), r"\1<removed>"),
]


def setup_logging(log_dir: Path, name: str = "cisco_backup", verbose: bool = False) -> logging.Logger:
    """Configure console + size-rotated file logging and return the root toolkit logger."""
    log_dir.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger(name)
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)
    logger.handlers.clear()

    formatter = logging.Formatter(LOG_FORMAT)

    console = logging.StreamHandler(sys.stdout)
    console.setFormatter(formatter)
    logger.addHandler(console)

    file_handler = RotatingFileHandler(
        log_dir / f"{name}.log", maxBytes=5 * 1024 * 1024, backupCount=10, encoding="utf-8"
    )
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)

    # Netmiko/Paramiko are very chatty at DEBUG level.
    logging.getLogger("paramiko").setLevel(logging.WARNING)
    logging.getLogger("netmiko").setLevel(logging.WARNING)
    return logger


def normalize_config(raw: str) -> str:
    """Strip volatile lines and trailing whitespace so identical configs compare equal."""
    lines = []
    for line in raw.replace("\r\n", "\n").split("\n"):
        line = line.rstrip()
        if any(p.match(line) for p in VOLATILE_PATTERNS):
            continue
        lines.append(line)
    # Drop leading/trailing blank lines
    return "\n".join(lines).strip("\n") + "\n"


def mask_secrets(text: str) -> str:
    """Replace secrets/keys/communities with a placeholder (used for diffs and reports)."""
    out = []
    for line in text.split("\n"):
        for pattern, repl in SECRET_PATTERNS:
            if pattern.match(line):
                line = pattern.sub(repl, line)
                break
        out.append(line)
    return "\n".join(out)
