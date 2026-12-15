"""Read-only audit verification shared by local tools and Archil disk.exec.

The client also sends this module as source to an isolated interpreter in the
mounted disk. Only hexadecimal scan IDs are passed as arguments.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import stat
import sys

AUDIT_PATH = "audit/audit-log.jsonl"  # Original format, never rewritten.
PREFIX = "audit/scans/"
SCAN_ID = re.compile(r"[a-f0-9]{32}")
SCAN_KEY = re.compile(r"audit/scans/([a-f0-9]{32})-([a-f0-9]{64})\.json")


class StoreError(RuntimeError):
    """A failed operation or invalid log must not look like an empty history."""


def check_id(value: str) -> None:
    if not isinstance(value, str) or not SCAN_ID.fullmatch(value):
        raise StoreError("A scan ID must contain exactly 32 lowercase hexadecimal digits.")


def _unique_pairs(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise StoreError("Duplicate JSON field in audit record.")
        result[name] = value
    return result


def _reject_constant(_value):
    raise StoreError("Non-finite number in audit record.")


def _decode(data: bytes) -> dict:
    try:
        obj = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_pairs,
                         parse_constant=_reject_constant)
    except (ValueError, RecursionError):
        raise StoreError("Invalid audit JSON or UTF-8; history is incomplete.") from None
    if not isinstance(obj, dict):
        raise StoreError("An audit record must be a JSON object.")
    return obj


def check_folder(path: Path) -> bool:
    """Only a genuinely absent directory is empty. Do not follow symlinks."""
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return False
    if not stat.S_ISDIR(mode):
        raise StoreError("Expected an audit directory, not a link or file.")
    return True


def filesystem_keys(root: Path):
    if not check_folder(root / "audit"):
        return
    legacy = root / AUDIT_PATH
    try:
        legacy.lstat()
    except FileNotFoundError:
        pass
    else:
        yield AUDIT_PATH
    directory = root / PREFIX
    if check_folder(directory):
        for path in directory.iterdir():
            yield PREFIX + path.name


def read_regular(path: Path) -> bytes:
    if not stat.S_ISREG(path.lstat().st_mode):
        raise StoreError("Audit data must be regular files, not links.")
    return path.read_bytes()


def inspect_records(keys, read, selected=(), *, collect=False):
    """Hash exact stored bytes. Only history needs to retain all decoded rows."""
    for scan_id in selected:
        check_id(scan_id)
    rows, seen = [], {}
    legacy_count = 0
    inventory = hashlib.sha256()
    for key in sorted(keys):
        if key == AUDIT_PATH:
            if selected:
                continue
            raw = read(key)
            digest = hashlib.sha256(raw).hexdigest()
            for line in raw.splitlines():
                if not line.strip():
                    continue
                record = _decode(line)
                legacy_count += 1
                if collect:
                    rows.append(record)
        elif key.startswith(PREFIX) and key != PREFIX:
            match = SCAN_KEY.fullmatch(key)
            if not match:
                raise StoreError("Unexpected file in the reserved audit/scans directory.")
            ident, expected = match.groups()
            if selected and ident not in selected:
                continue
            if ident in seen:
                raise StoreError("Conflicting records share a scan ID.")
            raw = read(key)
            seen[ident] = hashlib.sha256(raw).hexdigest()
            if seen[ident] != expected:
                raise StoreError("Stored audit bytes do not match the object digest.")
            record = _decode(raw)
            if record.get("scan_id") != ident:
                raise StoreError("Stored scan ID does not match its object key.")
            if collect:
                rows.append(record)
            digest = seen[ident]
        else:
            continue
        inventory.update(f"{key}\t{digest}\n".encode("ascii"))

    if selected:
        if set(selected) != seen.keys():
            raise StoreError("No record with the requested scan ID was found.")
        proof = f"scan_id={selected[0]} sha256={seen[selected[0]]}"
    else:
        count = legacy_count + len(seen)
        if not count and not collect:
            raise StoreError("No audit entries to verify.")
        proof = f"entries={count} legacy={legacy_count} inventory_sha256={inventory.hexdigest()}"
    if collect:
        # Every CLI writer emits a UTC ISO timestamp. Tie-break by key order.
        rows.sort(key=lambda row: str(row.get("ts", "")))
    return rows, proof


def inspect_directory(root: Path, selected=(), *, collect=False):
    try:
        return inspect_records(filesystem_keys(root), lambda k: read_regular(root / k),
                               selected, collect=collect)
    except OSError:
        raise StoreError("Unable to read the audit directory or a listed file.") from None


def remote_main(compare_fn=None):
    """Only output an inventory proof or a change summary, not the audit log."""
    try:
        selected = tuple(sys.argv[1:])
        records, proof = inspect_directory(Path("."), selected, collect=compare_fn is not None)
        if compare_fn is None:
            print(proof)
        else:
            result = compare_fn(records, *selected)
            print(json.dumps(result, allow_nan=False, separators=(",", ":")))
    except (OSError, StoreError, ValueError, KeyError, TypeError):
        sys.exit(2)
