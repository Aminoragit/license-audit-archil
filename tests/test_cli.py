"""Black-box regression suite: independent processes, no network or credentials."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from license_audit.diff import compare


ROOT = Path(__file__).resolve().parents[1]


class Cli(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.repo = self.work / "client-private-checkout"
        self.repo.mkdir()
        self.manifest = self.repo / "package.json"
        self.write("MIT")

    def write(self, license_id):
        self.manifest.write_text(json.dumps({"license":license_id}),encoding="utf-8")

    def invoke(self, *args, rc=0, demo=False):
        env = {k:os.environ[k] for k in ("PATH","SYSTEMROOT","TMP","TEMP","WINDIR") if k in os.environ}
        env.update(PYTHONUTF8="1",PYTHONDONTWRITEBYTECODE="1",HOME=str(self.work))
        cmd = [sys.executable,"-B",str(ROOT / ("make_demo.py" if demo else "main.py")),*args]
        result = subprocess.run(cmd,cwd=self.work,env=env,capture_output=True,timeout=30,encoding="utf-8")
        self.assertEqual(result.returncode,rc,(result.stdout,result.stderr))
        return result.stdout

    def scan(self, alias="shop", flag=False):
        value = json.loads(self.invoke("scan",str(self.repo),"--project",alias,"--json",rc=int(flag)))
        self.assertEqual(value["project"],alias)
        self.assertEqual(value["store"],"local")
        self.assertNotIn(str(self.work),json.dumps(value))
        return value

    def test_local_receipt_and_wrong_digest(self):
        r = self.scan()
        key = r["scan_id"]
        self.assertIn(key,self.invoke("history"))
        self.assertIn(r["sha256"],self.invoke("verify","--scan-id",key,"--expect",r["sha256"]))
        self.invoke("verify","--scan-id",key,"--expect","0"*64,rc=2)
        self.invoke("verify","--scan-id","bad-id",rc=2)
        self.invoke("verify","--expect","0"*64,rc=2)
        self.invoke("verify","--scan-id","0"*32,rc=2)

    def test_zero_coverage_cannot_pass(self):
        self.invoke("scan","not-a-directory",rc=2)
        self.invoke("scan","",rc=2)
        self.invoke("scan"," ",rc=2)
        (self.work/"empty").mkdir()
        self.invoke("scan","empty",rc=2)
        self.assertFalse((self.work/".audit-local").exists())

    def test_no_evidence_is_review_not_clearance(self):
        for raw in ('{"license":','{"license":"MIT","license":"GPL-3.0"}','{}','[]'):
            with self.subTest(raw=raw):
                self.manifest.write_text(raw,encoding="utf-8")
                entry = self.scan(flag=True)
                self.assertEqual(entry["findings"][0]["class"],"unknown")

    def test_declarations_and_counts(self):
        self.write("GPL-3.0-only")
        before = self.scan(flag=True)
        self.write("Apache-2.0")
        after = self.scan()
        diff = json.loads(self.invoke("compare",before["scan_id"],after["scan_id"],"--json"))
        self.assertEqual(diff["no_longer_observed"][0]["source"],"package.json")
        self.assertEqual(diff["review"],0)
        self.assertIn("NEW",self.invoke("compare",after["scan_id"],before["scan_id"],rc=1))

    def test_refuse_alias_mismatch_and_ambiguous_comparison(self):
        a,b = self.scan("one"),self.scan("two")
        self.invoke("compare",a["scan_id"],b["scan_id"],rc=2)
        self.invoke("compare",a["scan_id"],a["scan_id"],rc=2)
        self.invoke("compare","0"*32,b["scan_id"],rc=2)
        self.invoke("scan",str(self.repo),"--project","secret/folder",rc=2)

    def test_no_silent_remote_fallback(self):
        self.invoke("scan",str(self.repo),"--store","archil",rc=2)
        self.invoke("verify","--store","archil",rc=2)
        self.invoke("history","--store","archil",rc=2)
        self.assertFalse((self.work/".audit-local").exists())

    def test_replayed_sample_is_measured_not_scripted(self):
        original = {p:p.read_bytes() for p in (ROOT/"sample-project").rglob("*") if p.is_file()}
        for i in range(2):
            out = self.work/f"demo-{i}.json"
            self.invoke("--out",str(out),demo=True)
            trace=json.loads(out.read_bytes())
            self.assertEqual(trace["store"],"local")
            self.assertEqual([s["exit"] for s in trace["steps"]],[1,0,0,0,0])
            self.assertEqual(trace["steps"][4]["result"]["review"],0)
            a,b = trace["steps"][:2]
            if i==0:
                first = a["result"]["scan_id"]
            else:
                self.assertNotEqual(first,a["result"]["scan_id"])
            self.assertEqual(trace["steps"][4]["result"]["before"],a["result"]["scan_id"])
            self.assertEqual(trace["steps"][4]["result"]["after"],b["result"]["scan_id"])
            self.assertNotIn(str(self.work),out.read_text(encoding="utf-8"))
        self.assertEqual({p:p.read_bytes() for p in original},original)
        self.invoke("--out",str(out),demo=True,rc=2)
        self.invoke("--store","archil",demo=True,rc=2)

    def test_multiset_keeps_duplicate_findings(self):
        row={"source":"notice","license":"GPL-3.0","class":"copyleft"}
        a=dict(project="a",scan_id="a"*32,findings=[row,row])
        b=dict(project="a",scan_id="b"*32,findings=[row])
        r=compare([a,b],a["scan_id"],b["scan_id"])
        self.assertEqual(r["still_flagged"][0]["count"],1)
        self.assertEqual(r["no_longer_observed"][0]["count"],1)
        self.assertEqual(r["review"],1)
        with self.assertRaises(ValueError):
            compare([a,b,a],a["scan_id"],b["scan_id"])


if __name__=="__main__":
    unittest.main()
