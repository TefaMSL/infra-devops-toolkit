#!/usr/bin/env python3
"""
config_diff.py - Compare Cisco configuration backups and report drift.

Modes
  1. Two explicit files:
       python3 config_diff.py old.cfg new.cfg
  2. Latest two backups of one device:
       python3 config_diff.py --device core-sw-01 --backup-dir backups
  3. Drift against a golden/baseline config:
       python3 config_diff.py --baseline golden/access-switch.cfg backups/core/core-sw-01/core-sw-01_20260101T000000Z.cfg

Options
  --html report.html   also write a side-by-side HTML report
  --ignore REGEX       ignore lines matching REGEX (repeatable), e.g. --ignore '^ description'
  --show-secrets       do not mask secrets in output (use with care)

Exit codes: 0 = identical, 1 = differences found, 2 = error  (handy for CI / cron alerts)
"""

from __future__ import annotations

import argparse
import difflib
import re
import sys
from pathlib import Path

from common import mask_secrets, normalize_config

RED, GREEN, CYAN, RESET = "\033[31m", "\033[32m", "\033[36m", "\033[0m"


def find_latest_two(backup_dir: Path, device: str) -> tuple[Path, Path]:
    files = sorted(backup_dir.rglob(f"{device}_*.cfg"))
    if len(files) < 2:
        raise FileNotFoundError(f"Need at least two backups for '{device}' under {backup_dir}, found {len(files)}")
    return files[-2], files[-1]


def load(path: Path, ignore: list[re.Pattern], show_secrets: bool) -> list[str]:
    text = normalize_config(path.read_text(encoding="utf-8", errors="replace"))
    if not show_secrets:
        text = mask_secrets(text)
    return [line for line in text.splitlines() if not any(p.search(line) for p in ignore)]


def colorize(line: str, enabled: bool) -> str:
    if not enabled:
        return line
    if line.startswith("+") and not line.startswith("+++"):
        return f"{GREEN}{line}{RESET}"
    if line.startswith("-") and not line.startswith("---"):
        return f"{RED}{line}{RESET}"
    if line.startswith("@@"):
        return f"{CYAN}{line}{RESET}"
    return line


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Diff Cisco configuration backups.")
    p.add_argument("files", nargs="*", type=Path, help="OLD NEW config files")
    p.add_argument("--device", help="compare the two most recent backups of this device")
    p.add_argument("--backup-dir", type=Path, default=Path("backups"))
    p.add_argument("--baseline", type=Path, help="golden config to compare a single file against")
    p.add_argument("--ignore", action="append", default=[], help="regex of lines to ignore (repeatable)")
    p.add_argument("--context", type=int, default=3, help="unified diff context lines")
    p.add_argument("--html", type=Path, help="write side-by-side HTML report to this path")
    p.add_argument("--show-secrets", action="store_true")
    p.add_argument("--no-color", action="store_true")
    args = p.parse_args(argv)

    try:
        if args.device:
            old_path, new_path = find_latest_two(args.backup_dir, args.device)
        elif args.baseline and len(args.files) == 1:
            old_path, new_path = args.baseline, args.files[0]
        elif len(args.files) == 2:
            old_path, new_path = args.files
        else:
            p.error("provide OLD NEW files, --device NAME, or --baseline FILE TARGET")
            return 2  # unreachable, keeps type-checkers happy

        ignore = [re.compile(rx) for rx in args.ignore]
        old = load(old_path, ignore, args.show_secrets)
        new = load(new_path, ignore, args.show_secrets)
    except (OSError, re.error) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    diff = list(difflib.unified_diff(old, new, str(old_path), str(new_path), n=args.context, lineterm=""))
    use_color = sys.stdout.isatty() and not args.no_color

    if not diff:
        print(f"No differences: {old_path.name} == {new_path.name}")
        return 0

    for line in diff:
        print(colorize(line, use_color))

    added = sum(1 for l in diff if l.startswith("+") and not l.startswith("+++"))
    removed = sum(1 for l in diff if l.startswith("-") and not l.startswith("---"))
    print(f"\nSummary: {added} line(s) added, {removed} line(s) removed")

    if args.html:
        html = difflib.HtmlDiff(wrapcolumn=100).make_file(
            old, new, old_path.name, new_path.name, context=True, numlines=args.context
        )
        args.html.write_text(html, encoding="utf-8")
        print(f"HTML report written to {args.html}")

    return 1


if __name__ == "__main__":
    sys.exit(main())
