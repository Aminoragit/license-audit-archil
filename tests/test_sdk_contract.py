"""Optional integration test: real Archil SDK with an entirely offline HTTP boundary.

No network request, account, credential or paid compute is used. The tests
validate the SDK adapter and protocol shapes, not a live Archil service.
"""
import hashlib
import json
import os
import importlib.util
from pathlib import Path
import shlex
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from license_audit.store import ArchilStore, entry_digest, StoreError

if importlib.util.find_spec("archil") is not None:
    import archil
    import httpx
else:
    archil = None


@unittest.skipIf(archil is None, "Install requirements.txt to include the offline SDK contract.")
class SDKContract(unittest.TestCase):
    def test_upload_list_verify_and_diff_through_sdk(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        disk = Path(temp.name)
        disk_id = "dsk-test-only"
        base = "/api/disks/"+disk_id
        calls = []
        done = {}
        project = "offline-sdk-test"
        example = dict(source="vendor/LICENSE",license="GPL-3.0",recommendation="Review",**{"class":"copyleft"})
        def entry(c, review):
            return {"scan_id":c*32,"project":project,"ts":"2026-12-01T00:00:00Z",
                    "findings":[dict(example)] if review else [dict(example,license="MIT",**{"class":"permissive"})],
                    "risky":int(review)}
        before, after = entry("a",True), entry("b",False)

        async def exchange(client,request,*args,**kwargs):
            # No IO to a remote host. Deliberately exercise a 202/poll round trip.
            path=request.url.path
            method=request.method
            calls.append((method,path))
            def reply(data, status=200):
                return httpx.Response(status,json={"success":True,"data":data},request=request)
            if path==base and method=="GET":
                return reply({"id":disk_id,"name":"test","organization":"example","status":"ready",
                              "provider":"aws","region":"aws-us-east-1","createdAt":"2026-12-01T00:00:00Z"})
            if path==base+"/exec" and method=="POST":
                body=json.loads(request.content)
                self.assertEqual(body["baseImage"],"python:3.13-slim")
                argv=shlex.split(body["command"])
                self.assertEqual(argv[:5],["python3","-I","-S","-B","-c"])
                result=subprocess.run([sys.executable,*argv[1:]],cwd=disk,capture_output=True,
                                      timeout=20,encoding="utf-8")
                done.update(status="completed",exitCode=result.returncode,stdout=result.stdout,
                            stderr=result.stderr,executeMs=1)
                return reply({"execId":"exec-offline"},202)
            if path=="/api/exec/exec-offline" and method=="GET":
                return reply(done)
            if path=="/"+disk_id and method=="GET":
                keys=sorted(p.relative_to(disk).as_posix() for p in disk.rglob("*.json"))
                items="".join("<Contents><Key>"+key+"</Key><Size>10</Size></Contents>" for key in keys)
                return httpx.Response(200,text="<ListBucketResult>"+items+"</ListBucketResult>",request=request)
            prefix="/"+disk_id+"/"
            if path.startswith(prefix):
                key=path[len(prefix):]
                self.assertRegex(key,r"^audit/scans/[0-9a-f]{32}-[0-9a-f]{64}\.json$")
                f=disk/key
                if method=="PUT":
                    self.assertEqual(key[-69:-5],hashlib.sha256(request.content).hexdigest())
                    f.parent.mkdir(parents=True,exist_ok=True)
                    f.write_bytes(request.content)
                    return httpx.Response(200,headers={"ETag":"example"},request=request)
                if method=="GET":
                    return httpx.Response(200,content=f.read_bytes(),request=request)
            raise AssertionError((method,path))

        config={"ARCHIL_REGION":"aws-us-east-1","ARCHIL_API_KEY":"offline-test-placeholder","ARCHIL_DISK_ID":disk_id}
        with patch.dict(os.environ,config,clear=True), patch.object(socket.socket,"connect",side_effect=AssertionError("Network prohibited")), \
             patch.object(httpx.AsyncClient,"send",exchange):
            store=ArchilStore()
            store.append(before)
            store.append(after)
            self.assertEqual(set(row["scan_id"] for row in store.read_all()),{before["scan_id"],after["scan_id"]})
            n=len(calls)
            self.assertIn(entry_digest(before),store.verify(before["scan_id"]))
            delta=store.compare(before["scan_id"],after["scan_id"])
            self.assertEqual(delta["no_longer_observed"][0]["license"],"GPL-3.0")
            self.assertEqual(delta["review"],0)
            self.assertTrue(all(path.startswith("/api/") for _,path in calls[n:]))
            with self.assertRaises(StoreError):
                store.verify("f"*32)
            self.assertEqual(calls.count(("POST",base+"/exec")),3)
            self.assertEqual(calls.count(("GET","/api/exec/exec-offline")),3)
