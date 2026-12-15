#!/usr/bin/env python3
"""Capture a real, two-checkout demo rather than rendering scripted output."""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import uuid

ROOT = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--store", choices=["local","archil"], default="local")
    parser.add_argument("--allow-remote-write",action="store_true",
                        help="Consent to two persistent sample scans and serverless calls.")
    parser.add_argument("--out",type=Path,help="New file for the actual receipts and difference.")
    args = parser.parse_args()
    if args.store=="archil":
        if not args.allow_remote_write:
            parser.error("Archil writes records and may consume credits; pass --allow-remote-write only on an approved test disk.")
        if not all(os.environ.get(k) for k in ("ARCHIL_API_KEY","ARCHIL_DISK_ID","ARCHIL_REGION")):
            parser.error("Set ARCHIL_API_KEY, ARCHIL_DISK_ID and ARCHIL_REGION explicitly.")
    if args.out and (args.out.exists() or not args.out.parent.is_dir()):
        parser.error("--out must be a new file in an existing directory.")
    project = "audit-demo-" + uuid.uuid4().hex[:10]
    trace = {"store":args.store, "project":project, "steps":[]}
    print(f"Backend: {args.store.upper()} | Synthetic project: {project}",flush=True)
    if args.store=="local":
        print("Offline rehearsal. No Archil operations or credentials used.",flush=True)
    def call(cwd, expected, *cmd):
        # Each invocation starts a separate Python process. Never print environment values.
        result=subprocess.run([sys.executable,"-B",str(ROOT/"main.py"),*cmd,"--store",args.store],
            cwd=cwd, capture_output=True,encoding="utf-8",
            env={**os.environ,"PYTHONUTF8":"1"}, timeout=150)
        if result.returncode!=expected:
            raise RuntimeError(f"{cmd[0]} returned {result.returncode}; expected {expected}. "
                               "No demo result asserted. Check permissions and the selected store.")
        payload=json.loads(result.stdout) if "--json" in cmd else result.stdout.strip()
        trace["steps"].append({"operation":cmd[0],"exit":result.returncode,"result":payload})
        return payload

    with tempfile.TemporaryDirectory(prefix="license-audit-demo-") as td:
        work=Path(td)
        # Create both samples from an explicit file list. Never edit the real checkout.
        for stage in ("before","after"):
            (work/stage).mkdir()
            for name in ("LICENSE","package.json"):
                shutil.copyfile(ROOT/"sample-project"/name, work/stage/name)
        vendor="vendor/gpl-lib/LICENSE"
        (work/"before"/vendor).parent.mkdir(parents=True)
        shutil.copyfile(ROOT/"sample-project"/vendor, work/"before"/vendor)
        records=[]
        for stage,code in (("before",1),("after",0)):
            entry=call(work,code,"scan",stage,"--project",project,"--json")
            records.append(entry)
            print(f"{stage:6s} | {len(entry['findings'])} declarations | {entry['risky']} review flag(s) | exit {code}")
            print("         scan_id="+entry["scan_id"])
        for entry in records:
            checked=call(work,0,"verify","--scan-id",entry["scan_id"],"--expect",entry["sha256"])
            print("Matched receipt:",checked)
        delta=call(work,0,"compare",records[0]["scan_id"],records[1]["scan_id"],"--json")
        gone=delta["no_longer_observed"]
        if not (len(gone)==1 and gone[0]["source"]==vendor and gone[0]["license"]=="GPL-3.0"
                and not delta["added"] and not delta["still_flagged"] and not delta["review"]):
            raise RuntimeError("Unexpected comparison; inspect both checkouts.")
        print("No longer observed:",gone[0]["license"],"at",gone[0]["source"])
        print("This fixture omits a vendor folder. Missing evidence is not a legal clearance.")
        if args.out:
            with args.out.open("x",encoding="utf-8") as out:
                json.dump(trace,out,indent=2,ensure_ascii=True)
                out.write("\n")
            print("Saved real process outputs:",args.out.name)
    return 0


if __name__=="__main__":
    try:
        raise SystemExit(main())
    except (RuntimeError, OSError, subprocess.TimeoutExpired, ValueError) as exc:
        print("DEMO INCOMPLETE:",str(exc) if type(exc) is RuntimeError else type(exc).__name__, file=sys.stderr)
        raise SystemExit(2)
