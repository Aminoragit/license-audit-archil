"""Exercise SDK-shaped fakes and the exact disk.exec user program, offline."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
from threading import Barrier
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import main
from license_audit import store
from license_audit.store import (
    AUDIT_PATH, ArchilStore, LocalStore, StoreError, entry_digest, make_store,
)


def record(number, *, risk=True):
    return {"scan_id": f"{number:032x}", "ts": f"2026-12-01T00:00:{number:02d}+00:00",
            "project": "product", "risky": int(risk),
            "findings": [{"source": "vendor/한글/LICENSE",
                          "class": "copyleft" if risk else "permissive",
                          "license": "GPL-3.0-only" if risk else "MIT"}]}


class Disk:
    """No network. The API and the interpreter see the same temporary disk."""

    def __init__(self, root):
        self.root = root
        self.downloads = []
        self.commands = []
        self.listings = 0
        self.barrier = None

    def put_object(self, key, body):
        target = self.root / key
        target.parent.mkdir(parents=True, exist_ok=True)
        if self.barrier is not None:
            self.barrier.wait(timeout=10)  # all independent writers in-flight
        target.write_bytes(body)

    def get_object(self, key):
        self.downloads.append(key)
        return (self.root / key).read_bytes()

    def list_objects(self, prefix, *, recursive):
        assert prefix == "audit/" and recursive
        self.listings += 1
        keys = [SimpleNamespace(key=path.relative_to(self.root).as_posix())
                for path in (self.root / prefix).rglob("*") if path.is_file()]
        return SimpleNamespace(objects=keys[::-1], is_truncated=False)

    def exec(self, command, *, base_image):
        self.commands.append(command)
        assert base_image == "python:3.13-slim"
        argv = shlex.split(command)
        assert argv[:5] == ["python3", "-I", "-S", "-B", "-c"]
        # Run only the shipped constant program with validated hexadecimal IDs.
        proc = subprocess.run([sys.executable, *argv[1:]], cwd=self.root,
                              capture_output=True, text=True, timeout=15, check=False)
        return SimpleNamespace(exit_code=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)


class StoreTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.disk = Disk(self.root)
        self.remote = ArchilStore(disk=self.disk)
        self.local = LocalStore(self.root)

    def test_existing_disk_or_fail_closed(self):
        for env in [{}, {"ARCHIL_API_KEY": "dummy"}, {"ARCHIL_DISK_ID": "dummy"}]:
            with patch.object(store, "os", SimpleNamespace(environ=env)):
                with self.assertRaisesRegex(StoreError, "ARCHIL_API_KEY and ARCHIL_DISK_ID"):
                    make_store("archil")
        with self.assertRaises(StoreError):
            make_store("arhcil")
        self.assertIsInstance(make_store("local"), LocalStore)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_parallel_remote_scans_need_no_shared_reads(self):
        n = 16
        self.disk.barrier = Barrier(n)
        with ThreadPoolExecutor(max_workers=n) as pool:
            list(pool.map(lambda i: ArchilStore(disk=self.disk).append(record(i)), range(n)))
        self.assertEqual((self.disk.downloads, self.disk.listings), ([], 0))
        self.assertEqual(self.remote.read_all(), [record(i) for i in range(n)])
        self.assertIn("entries=16 legacy=0", self.remote.verify())

    def test_parallel_local_writers_publish_complete_objects(self):
        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(lambda i: LocalStore(self.root).append(record(i)), range(32)))
        self.assertEqual(self.local.read_all(), [record(i) for i in range(32)])
        self.assertEqual(self.local.verify().split(": ")[1], self.remote.verify().split(": ")[1])

    def test_legacy_retained_read_only_and_new_records_idempotent(self):
        old = record(1)
        del old["scan_id"]
        original = (json.dumps(old) + "\n").encode()
        self.disk.put_object(AUDIT_PATH, original)
        row = record(2)
        self.remote.append(row)
        self.remote.append(dict(reversed(row.items())))
        self.assertEqual(self.remote.read_all(), [old, row])
        self.assertEqual(self.local.read_all(), [old, row])
        self.assertEqual(self.local.file.read_bytes(), original)
        self.assertIn("entries=2 legacy=1", self.remote.verify())

    def test_ambiguous_retries_do_not_overwrite_different_bytes(self):
        self.remote.append(record(1))
        self.remote.append(record(1, risk=False))
        self.assertEqual(len(list((self.root / "audit/scans").glob("*.json"))), 2)
        for backend in (self.local, self.remote):
            with self.assertRaises(StoreError):
                backend.read_all()
            with self.assertRaises(StoreError):
                backend.verify(record(1)["scan_id"])

    def test_verify_exact_utf8_bytes_without_history_or_raw_output(self):
        row = record(7)
        self.remote.append(row)
        obj = next((self.root / "audit/scans").iterdir())
        self.assertEqual(hashlib.sha256(obj.read_bytes()).hexdigest(), entry_digest(row))
        result = self.remote.verify(row["scan_id"])
        self.assertEqual(result, f"Archil disk.exec: scan_id={row['scan_id']} sha256={entry_digest(row)}")
        self.assertNotIn("vendor", self.disk.commands[-1])
        self.assertEqual((self.disk.downloads, self.disk.listings), ([], 0))
        obj.write_bytes(obj.read_bytes() + b" ")
        for backend in (self.local, self.remote):
            with self.assertRaises(StoreError):
                backend.verify(row["scan_id"])
            with self.assertRaises(StoreError):
                backend.read_all()

    def test_empty_history_is_distinct_from_missing_proof_or_corruption(self):
        for backend in (self.remote, self.local):
            self.assertEqual(backend.read_all(), [])
            with self.assertRaises(StoreError):
                backend.verify()
            with self.assertRaises(StoreError):
                backend.verify("0" * 32)
        for data in (b"{broken", b"\xff", b'{"n":1,"n":2}', b"null", b'{"n":NaN}'):
            self.disk.put_object(AUDIT_PATH, data)
            with self.assertRaises(StoreError):
                self.remote.read_all()
            with self.assertRaises(StoreError):
                self.local.verify()

    def test_errors_never_become_empty_history_or_local_success(self):
        self.remote.append(record(1))
        for method, operation in [("get_object", self.remote.read_all),
                                  ("list_objects", self.remote.read_all),
                                  ("put_object", lambda: self.remote.append(record(2))),
                                  ("exec", self.remote.verify)]:
            with patch.object(self.disk, method, side_effect=OSError("private details")) as fake:
                with self.assertRaises(StoreError) as problem:
                    operation()
                self.assertNotIn("private details", str(problem.exception))
                self.assertEqual(fake.call_count, 1)
        with patch.object(self.disk, "list_objects", return_value=SimpleNamespace(is_truncated=True)):
            with self.assertRaises(StoreError):
                self.remote.read_all()
        self.assertEqual(self.local.read_all(), [record(1)])

    def test_invalid_exec_reply_and_scan_ids(self):
        for status, output in [(1, "sensitive"), (0, "sensitive"), (0, ""), (0, "partial")]:
            reply = SimpleNamespace(exit_code=status, stdout=output, stderr="private")
            with patch.object(self.disk, "exec", return_value=reply):
                with self.assertRaises(StoreError) as problem:
                    self.remote.verify()
                self.assertNotIn(output or "private", str(problem.exception))
        for invalid in ("../audit", "0" * 32 + "\n", "0" * 31, "F" * 32, "", "; exit 0"):
            with self.assertRaises(StoreError):
                self.remote.verify(invalid)
            with self.assertRaises(StoreError):
                self.remote.append(dict(record(1), scan_id=invalid))
        self.assertFalse(self.disk.commands)

    def test_comparison_reads_only_requested_records_on_disk(self):
        a, b = record(2), record(3, risk=False)
        for entry in (a, b):
            self.remote.append(entry)
        # A corrupt unrelated scan must not be read during a targeted compare.
        self.disk.put_object("audit/scans/" + "f" * 32 + "-" + "a" * 64 + ".json", b"broken")
        self.disk.put_object(AUDIT_PATH, b"bad legacy line")
        ids = a["scan_id"], b["scan_id"]
        result = self.remote.compare(*ids)
        self.assertEqual(result, self.local.compare(*ids))
        self.assertEqual(result["review"], 0)
        self.assertEqual(result["no_longer_observed"][0]["count"], 1)
        self.assertEqual(result["added"], [])
        self.assertEqual((self.disk.downloads, self.disk.listings), ([], 0))
        self.assertEqual(len(self.disk.commands), 1)
        with self.assertRaises(StoreError):
            self.remote.verify()  # the full inventory must still fail
        with self.assertRaises(ValueError):
            self.remote.compare(ids[0], ids[0])
        with self.assertRaises(StoreError):
            self.remote.compare(ids[0], record(4)["scan_id"])

    def test_different_projects_never_compared(self):
        a, b = record(1), dict(record(2), project="different")
        self.remote.append(a)
        self.remote.append(b)
        with self.assertRaises(ValueError):
            self.local.compare(a["scan_id"], b["scan_id"])
        with self.assertRaises(StoreError):
            self.remote.compare(a["scan_id"], b["scan_id"])

    def test_broken_links_are_not_treated_as_empty_logs(self):
        self.local.file.parent.mkdir()
        try:
            self.local.file.symlink_to(self.root / "not-there")
        except (NotImplementedError, OSError):
            self.skipTest("Cannot create symlinks on this host.")
        with self.assertRaises(StoreError):
            self.local.read_all()

    def test_cli_independent_sessions_via_sdk_shape(self):
        # No credentials or network. The same disk backs multiple fresh clients.
        sdk = Mock()
        sdk.Archil.return_value.disks.get.return_value = self.disk
        config = {"ARCHIL_API_KEY": "dummy", "ARCHIL_DISK_ID": "mock-disk"}
        project = self.root / "input"
        project.mkdir()
        license_file = project / "LICENSE"

        def cli(*args, expected):
            out = io.StringIO()
            with redirect_stdout(out), redirect_stderr(out):
                status = main.main([*args, "--store", "archil"])
            self.assertEqual(status, expected, out.getvalue())
            return out.getvalue()

        with patch.dict(sys.modules, {"archil": sdk}), patch.object(
                store, "os", SimpleNamespace(environ=config)):
            license_file.write_text("SPDX-License-Identifier: GPL-3.0-only\n", encoding="utf-8")
            first = json.loads(cli("scan", str(project), "--json", expected=1))
            license_file.write_text("SPDX-License-Identifier: MIT\n", encoding="utf-8")
            second = json.loads(cli("scan", str(project), "--json", expected=0))
            for entry in (first, second):
                proof = cli("verify", "--scan-id", entry["scan_id"],
                            "--expect", entry["sha256"], expected=0)
                self.assertIn(entry["sha256"], proof)
            cli("verify", "--scan-id", first["scan_id"], "--expect", "0" * 64, expected=2)
            result = json.loads(cli("compare", first["scan_id"], second["scan_id"],
                                    "--json", expected=0))
            self.assertEqual(len(result["no_longer_observed"]), 1)
            self.assertEqual((self.disk.downloads, self.disk.listings), ([], 0))
            history = cli("history", expected=0)
            self.assertNotIn(str(project), history)
            self.assertEqual(len(history.splitlines()), 2)
        self.assertEqual(sdk.Archil.return_value.disks.get.call_count, 7)
        self.assertFalse(sdk.create_disk.called)


if __name__ == "__main__":
    unittest.main()
