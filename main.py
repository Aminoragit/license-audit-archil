#!/usr/bin/env python3
"""Audit declared licenses. All commands default to local; remote use is explicit."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hmac
import json
from pathlib import Path
import re
import sys
import uuid

from license_audit.scanner import scan_project
from license_audit.store import make_store, entry_digest, StoreError


def text(value):
    """Escape terminal and bidirectional controls without changing stored metadata."""
    return "".join(ch if ch.isprintable() else ascii(ch)[1:-1] for ch in str(value))


def label(value):
    if not isinstance(value,str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}",value):
        raise ValueError("Use --project with a short public alias (A-Z, a-z, digits, . _ -).")
    return value


def identifier(value):
    if not re.fullmatch("[0-9a-f]{32}",value):
        raise argparse.ArgumentTypeError("Expected a 32-character lowercase scan ID.")
    return value


def fingerprint(value):
    if not re.fullmatch("[0-9a-f]{64}",value):
        raise argparse.ArgumentTypeError("Expected a lowercase SHA-256 digest.")
    return value


def cmd_scan(args):
    if not args.path.strip():
        raise ValueError("Please supply an explicit project path.")
    root = Path(args.path)
    if not root.is_dir():
        raise ValueError("Project not found or not a directory. No audit record written.")
    project = label(args.project if args.project is not None else root.resolve().name)
    findings = scan_project(root)
    if not findings:
        raise ValueError("No supported license declarations. Coverage unknown; no record written.")
    entry = {"ts":datetime.now(timezone.utc).isoformat(), "project":project,
             "scan_id":uuid.uuid4().hex, "findings":findings,
             "risky":sum(item["class"] != "permissive" for item in findings)}
    digest = entry_digest(entry)
    make_store(args.store).append(entry)
    if args.json:
        print(json.dumps({"store":args.store,"sha256":digest,**entry},ensure_ascii=True))
    else:
        for item in findings:
            flag = "OK  " if item["class"]=="permissive" else "FLAG"
            print(f"[{flag}] {text(item['source'])}: {text(item['license'])} ({text(item['class'])})")
            if flag=="FLAG":
                print("       -> "+text(item["recommendation"]))
        print(f"\nstore={args.store} project={project} findings={len(findings)} review={entry['risky']}")
        print(f"scan_id={entry['scan_id']} sha256={digest}")
    return int(entry["risky"]>0)


def cmd_history(args):
    entries = make_store(args.store).read_all()
    for entry in entries:
        # Older builds may have stored an absolute path. Never print the full path.
        name = str(entry["project"]).replace("\\","/").rstrip("/").split("/")[-1]
        print(f"{text(entry['ts'])}  {text(name)}  findings={len(entry['findings'])} "
              f"review={entry['risky']}  scan_id={text(entry.get('scan_id','legacy'))}")
    return 0


def cmd_verify(args):
    if args.expect and not args.scan_id:
        raise ValueError("--expect requires --scan-id.")
    receipt = make_store(args.store).verify(args.scan_id)
    if args.expect:
        match = re.search(r"(?:^|\s)sha256=([0-9a-f]{64})(?=\s|$)",receipt)
        if not match or not hmac.compare_digest(match.group(1),args.expect):
            raise ValueError("Stored record does not match the scan receipt.")
    print(text(receipt))
    return 0


def cmd_compare(args):
    result = make_store(args.store).compare(args.before,args.after)
    if args.json:
        print(json.dumps(result,ensure_ascii=True))
    else:
        print(f"project={text(result['project'])}  declarations: "
              f"{result['before_findings']} -> {result['after_findings']}")
        for key,title in (("added","NEW"),("still_flagged","STILL FLAGGED"),
                          ("no_longer_observed","NO LONGER OBSERVED")):
            for row in result[key]:
                print(f"[{title}] {text(row['source'])}: {text(row['license'])} x{row['count']}")
        print(f"Review flags in the second scan: {result['review']}")
        print("A missing declaration is not proof of remediation. Check the code change.")
    return int(result["review"]>0)


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest="cmd",required=True)
    for name,fn in (("scan",cmd_scan),("history",cmd_history),("verify",cmd_verify),("compare",cmd_compare)):
        p=sub.add_parser(name)
        p.add_argument("--store",choices=("local","archil"),default="local")
        p.set_defaults(fn=fn)
        if name=="scan":
            p.add_argument("path")
            p.add_argument("--project",help="Stable alias across checkouts; defaults to the folder name.")
        if name=="verify":
            p.add_argument("--scan-id",type=identifier)
            p.add_argument("--expect",type=fingerprint,help="SHA-256 from a separately retained receipt.")
        if name=="compare":
            p.add_argument("before",type=identifier)
            p.add_argument("after",type=identifier)
        if name in ("scan","compare"):
            p.add_argument("--json",action="store_true")
    args=parser.parse_args(argv)
    try:
        return args.fn(args)
    except (ValueError,RuntimeError,OSError,KeyError,TypeError,AttributeError,ImportError) as exc:
        # Never relay SDK exception text: it can contain request details.
        msg = str(exc) if type(exc) in (ValueError, StoreError) else (
            "Cannot finish the audit. Check store configuration, input files and record integrity.")
        print(f"ERROR ({type(exc).__name__}): {text(msg)}",file=sys.stderr)
        return 2


if __name__=="__main__":
    raise SystemExit(main())
