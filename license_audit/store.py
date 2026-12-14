"""Audit-log storage: local directory (demo/tests) or an Archil disk.

The Archil backend is where this project actually uses Archil:
  * disk.put_object / disk.get_object  -> the append-only JSONL audit log
    lives on a persistent Archil disk (object API, no mount needed).
  * disk.exec(...)                     -> a serverless tool call: Archil
    starts a fresh microVM with the disk mounted at /mnt/archil, runs the
    command, and returns stdout/exit code. Used by `verify` to count and
    grep audit entries *on the disk itself*, proving the log is really
    there and queryable without downloading it.

Credentials come from the environment only: ARCHIL_API_KEY (required for
the Archil backend) and ARCHIL_REGION (default aws-us-east-1). Set
ARCHIL_DISK_ID to reuse an existing disk; otherwise a disk named
"license-audit-log" is created on first use.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

AUDIT_PATH = "audit/audit-log.jsonl"


class LocalStore:
    """Same interface, backed by a local directory. For offline demos."""

    def __init__(self, root: str | Path = ".audit-local"):
        self.file = Path(root) / AUDIT_PATH
        self.file.parent.mkdir(parents=True, exist_ok=True)

    def append(self, entry: dict) -> None:
        with self.file.open("a") as fh:
            fh.write(json.dumps(entry) + "\n")

    def read_all(self) -> list[dict]:
        if not self.file.exists():
            return []
        return [json.loads(l) for l in self.file.read_text().splitlines() if l]

    def verify(self) -> str:
        n = len(self.read_all())
        return f"local store: {n} audit entr{'y' if n == 1 else 'ies'} in {self.file}"


class ArchilStore:
    """Audit log on a persistent Archil disk."""

    def __init__(self):
        if not os.environ.get("ARCHIL_API_KEY"):
            raise SystemExit(
                "ARCHIL_API_KEY is not set. Create a key in the Archil "
                "console (console.archil.com -> API keys) and export it; "
                "never commit it.")
        os.environ.setdefault("ARCHIL_REGION", "aws-us-east-1")
        import archil  # pip install archil

        disk_id = os.environ.get("ARCHIL_DISK_ID")
        if disk_id:
            self.disk = archil.get_disk(disk_id)
        else:
            self.disk = archil.create_disk(name="license-audit-log").disk
            print(f"created Archil disk {self.disk.id} "
                  f"(export ARCHIL_DISK_ID={self.disk.id} to reuse it)")

    def _read_text(self) -> str:
        try:
            return self.disk.get_object(AUDIT_PATH).decode()
        except Exception:  # object does not exist yet
            return ""

    def append(self, entry: dict) -> None:
        # Append-only JSONL: read, append one line, write back. The log is
        # small (one line per scan), so this stays a single object write.
        self.disk.put_object(AUDIT_PATH,
                             self._read_text() + json.dumps(entry) + "\n")

    def read_all(self) -> list[dict]:
        return [json.loads(l) for l in self._read_text().splitlines() if l]

    def verify(self) -> str:
        """Serverless tool call: count + tail the log inside a microVM
        with the disk mounted at /mnt/archil."""
        command = f"wc -l < {AUDIT_PATH} && tail -n 1 {AUDIT_PATH}"
        try:
            proc = self.disk.exec(command)
            out = getattr(proc, "stdout", "") or ""
        except Exception:
            # Some HTTP/2 proxies reset the SDK's exec request; the same
            # tool call over the REST API works there.
            out = self._exec_via_rest(command)
        return f"disk.exec on Archil disk {self.disk.id}:\n{out.strip()}"

    def _exec_via_rest(self, command: str) -> str:
        import time
        import urllib.request

        region = os.environ.get("ARCHIL_REGION", "aws-us-east-1")
        hosts = {
            "aws-us-east-1": "control.green.us-east-1.aws.prod.archil.com",
            "aws-us-west-2": "control.green.us-west-2.aws.prod.archil.com",
            "aws-eu-west-1": "control.green.eu-west-1.aws.prod.archil.com",
            "gcp-us-central1": "control.blue.us-central1.gcp.prod.archil.com",
        }
        base = f"https://{hosts[region]}"
        headers = {
            "Authorization": f"Bearer {os.environ['ARCHIL_API_KEY']}",
            "Content-Type": "application/json",
        }

        def call(method: str, path: str, body: dict | None = None) -> dict:
            req = urllib.request.Request(
                base + path, method=method, headers=headers,
                data=json.dumps(body).encode() if body else None)
            with urllib.request.urlopen(req, timeout=120) as resp:
                return json.loads(resp.read() or b"{}")

        data = call("POST", f"/api/disks/{self.disk.id}/exec",
                    {"command": command}).get("data", {})
        # A command still running when the request's wait runs out comes
        # back as 202 + execId; poll until it ends.
        while "execId" in data and "stdout" not in data:
            time.sleep(2)
            data = call("GET", f"/api/exec/{data['execId']}?wait=10") \
                .get("data", {})
            if data.get("status") == "failed":
                raise RuntimeError(data.get("error") or "exec failed")
        return data.get("stdout", "")


def make_store(kind: str):
    return ArchilStore() if kind == "archil" else LocalStore()
