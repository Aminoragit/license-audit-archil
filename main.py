#!/usr/bin/env python3
"""Scan a project for license risk and keep an audit log on Archil.

Usage:
  python main.py scan <project-dir> [--store archil|local]
  python main.py history            [--store archil|local]
  python main.py verify             [--store archil|local]

Default store is `archil` when ARCHIL_API_KEY is set, else `local`.
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import sys

from license_audit.scanner import scan_project
from license_audit.store import make_store


def cmd_scan(args) -> int:
    findings = scan_project(args.path)
    entry = {
        "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "project": os.path.abspath(args.path),
        "findings": findings,
        "risky": sum(1 for f in findings if f["class"] != "permissive"),
    }
    store = make_store(args.store)
    store.append(entry)
    for f in findings:
        flag = "OK  " if f["class"] == "permissive" else "FLAG"
        print(f"[{flag}] {f['source']}: {f['license']} ({f['class']})")
        if f["class"] != "permissive":
            print(f"       -> {f['recommendation']}")
    print(f"\n{len(findings)} license(s), {entry['risky']} flagged. "
          f"Audit entry appended to the {args.store} store.")
    return 1 if entry["risky"] else 0


def cmd_history(args) -> int:
    for entry in make_store(args.store).read_all():
        print(f"{entry['ts']}  {entry['project']}  "
              f"findings={len(entry['findings'])} risky={entry['risky']}")
    return 0


def cmd_verify(args) -> int:
    print(make_store(args.store).verify())
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    default_store = "archil" if os.environ.get("ARCHIL_API_KEY") else "local"
    for name, fn in (("scan", cmd_scan), ("history", cmd_history),
                     ("verify", cmd_verify)):
        p = sub.add_parser(name)
        p.add_argument("--store", choices=("archil", "local"),
                       default=default_store)
        p.set_defaults(fn=fn)
        if name == "scan":
            p.add_argument("path")
    args = parser.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
