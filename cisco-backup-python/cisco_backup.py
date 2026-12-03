#!/usr/bin/env python3
"""
cisco_backup.py - Automated Cisco IOS / IOS-XE / NX-OS / ASA configuration backup.

Features
  * YAML inventory with defaults, groups and per-device overrides
  * Credentials from environment variables only (never from files or CLI args)
  * Concurrent SSH sessions (Netmiko over Paramiko) with a configurable worker pool
  * Volatile-line normalisation so unchanged configs are not stored twice
  * Unified diff against the previous backup (secrets masked) for change tracking
  * Retention: keeps the newest N backups per device
  * Rotating log file + JSON run summary, non-zero exit code on any failure

Usage
  export NET_USERNAME=netbackup
  export NET_PASSWORD='********'
  export NET_SECRET='********'          # optional enable secret
  python3 cisco_backup.py -i inventory.yaml -o backups --workers 8 --keep 30

  python3 cisco_backup.py -i inventory.yaml --group core --dry-run
"""

from __future__ import annotations

import argparse
import difflib
import getpass
import json
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from common import mask_secrets, normalize_config, setup_logging

try:
    from netmiko import ConnectHandler
    from netmiko.exceptions import NetmikoAuthenticationException, NetmikoTimeoutException
except ImportError:  # pragma: no cover - allows --help / --dry-run without netmiko installed
    ConnectHandler = None
    NetmikoAuthenticationException = NetmikoTimeoutException = Exception

DEFAULT_CRED_ENV = {"username": "NET_USERNAME", "password": "NET_PASSWORD", "secret": "NET_SECRET"}


@dataclass
class Device:
    name: str
    host: str
    device_type: str = "cisco_ios"
    port: int = 22
    timeout: int = 30
    command: str = "show running-config"
    enable: bool = True
    group: str = "ungrouped"
    credential_env: dict[str, str] = field(default_factory=lambda: dict(DEFAULT_CRED_ENV))


@dataclass
class Result:
    device: str
    host: str
    status: str                 # changed | unchanged | new | failed | skipped
    message: str = ""
    backup_file: str | None = None
    diff_file: str | None = None
    lines_added: int = 0
    lines_removed: int = 0
    duration_s: float = 0.0


# --------------------------------------------------------------------------- inventory
def load_inventory(path: Path, group_filter: list[str] | None, device_filter: list[str] | None) -> list[Device]:
    with path.open(encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}

    defaults: dict[str, Any] = data.get("defaults", {})
    devices: list[Device] = []
    for group_name, group in (data.get("groups") or {}).items():
        if group_filter and group_name not in group_filter:
            continue
        cred_env = {**DEFAULT_CRED_ENV, **(group.get("credential_env") or {})}
        for entry in group.get("devices", []):
            merged = {**defaults, **{k: v for k, v in group.items() if k not in ("devices", "credential_env")}, **entry}
            if device_filter and merged["name"] not in device_filter:
                continue
            devices.append(
                Device(
                    name=merged["name"],
                    host=merged["host"],
                    device_type=merged.get("device_type", "cisco_ios"),
                    port=int(merged.get("port", 22)),
                    timeout=int(merged.get("timeout", 30)),
                    command=merged.get("command", "show running-config"),
                    enable=bool(merged.get("enable", True)),
                    group=group_name,
                    credential_env=cred_env,
                )
            )
    names = [d.name for d in devices]
    duplicates = {n for n in names if names.count(n) > 1}
    if duplicates:
        raise ValueError(f"Duplicate device names in inventory: {', '.join(sorted(duplicates))}")
    return devices


def resolve_credentials(device: Device, allow_prompt: bool) -> dict[str, str]:
    env = device.credential_env
    username = os.environ.get(env["username"])
    password = os.environ.get(env["password"])
    secret = os.environ.get(env.get("secret", ""), "") or ""

    if not username or not password:
        if not allow_prompt:
            raise RuntimeError(
                f"Missing credentials: set {env['username']} and {env['password']} environment variables"
            )
        username = username or input(f"Username for group '{device.group}': ")
        password = password or getpass.getpass(f"Password for {username}: ")
        # Cache for the remaining devices of this run only (process memory).
        os.environ[env["username"]], os.environ[env["password"]] = username, password
    return {"username": username, "password": password, "secret": secret}


# --------------------------------------------------------------------------- storage
def device_dir(base: Path, device: Device) -> Path:
    path = base / device.group / device.name
    path.mkdir(parents=True, exist_ok=True)
    return path


def latest_backup(folder: Path, name: str) -> Path | None:
    files = sorted(folder.glob(f"{name}_*.cfg"))
    return files[-1] if files else None


def apply_retention(folder: Path, name: str, keep: int, logger) -> None:
    if keep <= 0:
        return
    for pattern in (f"{name}_*.cfg", f"{name}_*.diff"):
        files = sorted(folder.glob(pattern))
        for old in files[:-keep]:
            old.unlink(missing_ok=True)
            logger.debug("Retention: removed %s", old)


# --------------------------------------------------------------------------- core
def fetch_config(device: Device, creds: dict[str, str]) -> str:
    if ConnectHandler is None:
        raise RuntimeError("netmiko is not installed - run: pip install -r requirements.txt")

    params = {
        "device_type": device.device_type,
        "host": device.host,
        "port": device.port,
        "username": creds["username"],
        "password": creds["password"],
        "secret": creds["secret"],
        "conn_timeout": device.timeout,
        "auth_timeout": device.timeout,
        "banner_timeout": device.timeout,
        "fast_cli": False,
    }
    with ConnectHandler(**params) as conn:
        if device.enable and creds["secret"]:
            conn.enable()
        # read_timeout raised for large configs (e.g. core switches / ASAs)
        return conn.send_command(device.command, read_timeout=120)


def backup_device(device: Device, out_dir: Path, keep: int, dry_run: bool, allow_prompt: bool, logger) -> Result:
    start = time.monotonic()
    result = Result(device=device.name, host=device.host, status="failed")
    try:
        if dry_run:
            result.status, result.message = "skipped", "dry-run: connection not attempted"
            return result

        creds = resolve_credentials(device, allow_prompt)
        logger.info("[%s] connecting to %s:%s (%s)", device.name, device.host, device.port, device.device_type)
        config = normalize_config(fetch_config(device, creds))

        if len(config.strip().splitlines()) < 5:
            raise RuntimeError("received suspiciously short configuration - not saved")

        folder = device_dir(out_dir, device)
        previous = latest_backup(folder, device.name)
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")

        if previous is not None:
            old = previous.read_text(encoding="utf-8")
            if old == config:
                result.status, result.message = "unchanged", f"identical to {previous.name}"
                return result

            diff = list(
                difflib.unified_diff(
                    mask_secrets(old).splitlines(),
                    mask_secrets(config).splitlines(),
                    fromfile=previous.name,
                    tofile=f"{device.name}_{timestamp}.cfg",
                    lineterm="",
                )
            )
            result.lines_added = sum(1 for l in diff if l.startswith("+") and not l.startswith("+++"))
            result.lines_removed = sum(1 for l in diff if l.startswith("-") and not l.startswith("---"))
            diff_path = folder / f"{device.name}_{timestamp}.diff"
            diff_path.write_text("\n".join(diff) + "\n", encoding="utf-8")
            result.diff_file = str(diff_path)
            result.status = "changed"
        else:
            result.status = "new"

        backup_path = folder / f"{device.name}_{timestamp}.cfg"
        backup_path.write_text(config, encoding="utf-8")
        try:
            os.chmod(backup_path, 0o600)  # configs contain hashed secrets - restrict access
        except OSError:
            pass
        result.backup_file = str(backup_path)
        result.message = (
            f"+{result.lines_added}/-{result.lines_removed} lines" if result.status == "changed" else "first backup"
        )
        apply_retention(folder, device.name, keep, logger)
        return result

    except NetmikoAuthenticationException:
        result.message = "authentication failed"
    except NetmikoTimeoutException:
        result.message = "connection timed out"
    except Exception as exc:  # noqa: BLE001 - one device must never stop the whole run
        result.message = f"{type(exc).__name__}: {exc}"
    finally:
        result.duration_s = round(time.monotonic() - start, 2)
    return result


# --------------------------------------------------------------------------- cli
def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Back up Cisco device configurations over SSH.")
    p.add_argument("-i", "--inventory", type=Path, default=Path("inventory.yaml"), help="YAML inventory file")
    p.add_argument("-o", "--output", type=Path, default=Path("backups"), help="backup root directory")
    p.add_argument("-l", "--log-dir", type=Path, default=Path("logs"), help="log directory")
    p.add_argument("-g", "--group", action="append", help="only back up this group (repeatable)")
    p.add_argument("-d", "--device", action="append", help="only back up this device name (repeatable)")
    p.add_argument("-w", "--workers", type=int, default=5, help="concurrent SSH sessions (default 5)")
    p.add_argument("-k", "--keep", type=int, default=30, help="backups to keep per device, 0 = unlimited")
    p.add_argument("--prompt", action="store_true", help="prompt for missing credentials (interactive runs)")
    p.add_argument("--dry-run", action="store_true", help="parse inventory and list targets only")
    p.add_argument("-v", "--verbose", action="store_true", help="debug logging")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    logger = setup_logging(args.log_dir, verbose=args.verbose)

    try:
        devices = load_inventory(args.inventory, args.group, args.device)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        logger.error("Inventory error: %s", exc)
        return 2
    if not devices:
        logger.warning("No devices matched the given filters.")
        return 0

    logger.info("Starting backup of %d device(s) with %d worker(s)", len(devices), args.workers)
    args.output.mkdir(parents=True, exist_ok=True)
    results: list[Result] = []

    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        futures = {
            pool.submit(backup_device, d, args.output, args.keep, args.dry_run, args.prompt, logger): d for d in devices
        }
        for fut in as_completed(futures):
            res = fut.result()
            results.append(res)
            level = logger.error if res.status == "failed" else logger.info
            level("[%s] %s - %s (%.1fs)", res.device, res.status.upper(), res.message, res.duration_s)

    summary = {
        "run_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "total": len(results),
        "counts": {s: sum(1 for r in results if r.status == s) for s in ("new", "changed", "unchanged", "failed", "skipped")},
        "results": [asdict(r) for r in sorted(results, key=lambda r: r.device)],
    }
    summary_path = args.output / "last_run_summary.json"
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    logger.info("Summary: %s  ->  %s", summary["counts"], summary_path)

    return 1 if summary["counts"]["failed"] else 0


if __name__ == "__main__":
    sys.exit(main())
