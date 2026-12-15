"""Append one content-addressed scan per object, never rewrite shared history.

The original audit/audit-log.jsonl remains readable. A SHA-256 detects altered
bytes; to detect replacement or deletion, keep the scan receipt outside this
disk. Object naming is not an access-control policy or a WORM guarantee.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import tempfile

from . import _proof, diff
from ._proof import AUDIT_PATH, PREFIX, StoreError, check_id


def _serialize(entry: dict) -> bytes:
    check_id(entry.get("scan_id") if isinstance(entry, dict) else None)
    line = json.dumps(entry, sort_keys=True, separators=(",", ":"),
                      allow_nan=False, ensure_ascii=False)
    return (line + "\n").encode("utf-8")


def entry_digest(entry: dict) -> str:
    """SHA-256 of the exact stored UTF-8 JSON, including its final LF."""
    return hashlib.sha256(_serialize(entry)).hexdigest()


def _object(entry: dict) -> tuple[str, bytes]:
    raw = _serialize(entry)
    digest = hashlib.sha256(raw).hexdigest()
    return f"{PREFIX}{entry['scan_id']}-{digest}.json", raw


def _selection(*ids: str) -> tuple[str, ...]:
    for value in ids:
        check_id(value)
    if len(ids) == 2 and ids[0] == ids[1]:
        raise ValueError("Choose two different scans.")
    return ids


class LocalStore:
    """Local equivalent of the disk layout. Never append to legacy JSONL."""

    def __init__(self, root: str | Path = ".audit-local"):
        self.root = Path(root)
        self.file = self.root / AUDIT_PATH  # legacy location for migrations

    def append(self, entry: dict) -> None:
        key, raw = _object(entry)
        target = self.root / key
        try:
            base = self.root / "audit"
            if not _proof.check_folder(base):
                base.mkdir(parents=True, exist_ok=True)
            if not _proof.check_folder(target.parent):
                target.parent.mkdir(exist_ok=True)
            # Stage outside scans/ so a concurrent reader sees complete objects.
            with tempfile.NamedTemporaryFile(dir=base, delete=False) as tmp:
                name = Path(tmp.name)
                try:
                    tmp.write(raw)
                    tmp.flush()
                    os.fsync(tmp.fileno())
                except OSError:
                    tmp.close()
                    name.unlink(missing_ok=True)
                    raise
            try:
                os.replace(name, target)
            finally:
                name.unlink(missing_ok=True)
        except OSError:
            raise StoreError("Unable to write the local audit object.") from None

    def read_all(self) -> list[dict]:
        return _proof.inspect_directory(self.root, collect=True)[0]

    def verify(self, scan_id: str | None = None) -> str:
        selected = () if scan_id is None else _selection(scan_id)
        return "local store: " + _proof.inspect_directory(self.root, selected)[1]

    def compare(self, before: str, after: str) -> dict:
        selected = _selection(before, after)
        records, _ = _proof.inspect_directory(self.root, selected, collect=True)
        return diff.compare(records, before, after)


def _remote_command(ids: tuple[str, ...]) -> str:
    # Send only our verifier and (for two IDs) the same pure comparison code.
    # -I -S prevents imports from the mounted disk or user site-packages.
    script = Path(_proof.__file__).read_text(encoding="utf-8")
    if len(ids) == 2:
        script += "\n" + Path(diff.__file__).read_text(encoding="utf-8")
        script += "\nremote_main(compare)\n"
    else:
        script += "\nremote_main()\n"
    command = shlex.join(["python3", "-I", "-S", "-B", "-c", script, *ids])
    if len(command.encode("utf-8")) > 100 * 1024:
        raise StoreError("Verifier exceeds Archil's 100 KiB exec input limit.")
    return command


class ArchilStore:
    """Use an existing disk. No provisioning, implicit fallback, or raw SDK errors."""

    def __init__(self, *, disk=None):
        if disk is not None:  # explicit injection for offline tests
            self.disk = disk
            return
        key = os.environ.get("ARCHIL_API_KEY", "").strip()
        disk_id = os.environ.get("ARCHIL_DISK_ID", "").strip()
        if not key or not disk_id:
            raise StoreError("Set ARCHIL_API_KEY and ARCHIL_DISK_ID for --store archil.")
        try:
            import archil
        except ImportError:
            raise StoreError("Install the Archil SDK with pip install -r requirements.txt.") from None
        try:
            self._client = archil.Archil(api_key=key,
                                         region=os.environ.get("ARCHIL_REGION", "aws-us-east-1"))
            self.disk = self._client.disks.get(disk_id)
        except Exception:
            raise StoreError("Unable to open the configured Archil disk. Check region and access.") from None

    def append(self, entry: dict) -> None:
        key, raw = _object(entry)
        try:
            # One logical PUT, no prior GET. An identical retry has the same
            # key and bytes. A conflicting ID creates two detectable objects.
            self.disk.put_object(key, raw)
        except Exception:
            raise StoreError("Archil write unconfirmed. Verify the scan ID before retrying.") from None

    def read_all(self) -> list[dict]:
        try:
            # The unbounded SDK call follows pagination; a listed object that
            # disappears or can't be read is an error, not a fresh empty disk.
            listing = self.disk.list_objects("audit/", recursive=True)
            if listing.is_truncated:
                raise StoreError("Incomplete Archil object listing.")
            keys = [item.key for item in listing.objects]
            return _proof.inspect_records(keys, self.disk.get_object, collect=True)[0]
        except StoreError:
            raise
        except Exception:
            raise StoreError("Archil audit history could not be read in full.") from None

    def _execute(self, selected: tuple[str, ...]) -> str:
        command = _remote_command(selected)
        try:
            # The SDK returns ExecResult for a blocking exec. Explicit Python
            # image avoids assuming a particular interpreter in the default VM.
            proc = self.disk.exec(command, base_image="python:3.13-slim")
            if proc.exit_code != 0 or not isinstance(proc.stdout, str):
                raise StoreError("Archil verification failed. Check IDs, project and stored records.")
            return proc.stdout.strip()
        except StoreError:
            raise
        except Exception:
            raise StoreError("Archil disk.exec unavailable. No local result was substituted.") from None

    def verify(self, scan_id: str | None = None) -> str:
        selected = () if scan_id is None else _selection(scan_id)
        result = self._execute(selected)
        expected = (rf"scan_id={scan_id} sha256=[a-f0-9]{{64}}" if selected else
                    r"entries=[1-9][0-9]* legacy=[0-9]+ inventory_sha256=[a-f0-9]{64}")
        if not re.fullmatch(expected, result):
            raise StoreError("Invalid or incomplete Archil verification response.")
        return "Archil disk.exec: " + result

    def compare(self, before: str, after: str) -> dict:
        selected = _selection(before, after)
        summary = _proof._decode(self._execute(selected).encode("utf-8"))
        fields = {"project", "before", "after", "before_findings", "after_findings",
                  "added", "still_flagged", "no_longer_observed", "review"}
        if set(summary) != fields or (summary["before"], summary["after"]) != selected:
            raise StoreError("Invalid Archil comparison response.")
        return summary


def make_store(kind: str):
    if kind == "archil":
        return ArchilStore()
    if kind == "local":
        return LocalStore()
    raise StoreError("Unknown store. Choose archil or local.")
