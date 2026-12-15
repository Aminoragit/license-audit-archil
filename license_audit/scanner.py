"""Scan declarations, not all dependencies or full license terms.

Adapted from https://github.com/Aminoragit/commercial-license-skill.
These are triage labels for an allowlist, not legal clearance. Retain the
existing finding schema so historical scans can still be compared.
"""
from __future__ import annotations

import configparser
import json
import re
import stat
from pathlib import Path

try:
    import tomllib
except ImportError:  # Python 3.10
    try:
        import tomli as tomllib
    except ImportError:
        tomllib = None  # report a coverage gap instead of guessing from a regex


PERMISSIVE = {
    "MIT", "APACHE-2.0", "BSD-2-CLAUSE", "BSD-3-CLAUSE", "ISC",
    "UNLICENSE", "CC0-1.0", "0BSD", "ZLIB", "PSF-2.0",
}
COPYLEFT = {"MPL-2.0", "EPL-2.0", "EUPL-1.2"} | {
    family + suffix
    for family in ("GPL-2.0", "GPL-3.0", "AGPL-3.0", "LGPL-2.0", "LGPL-2.1", "LGPL-3.0")
    for suffix in ("", "+", "-ONLY", "-OR-LATER")
}
ALIASES = {
    "APACHE 2.0": "APACHE-2.0", "APACHE LICENSE 2.0": "APACHE-2.0",
    "GPLV3": "GPL-3.0", "GPL-3": "GPL-3.0", "AGPLV3": "AGPL-3.0",
    "LGPLV3": "LGPL-3.0", "MIT LICENSE": "MIT",
}
RECOMMENDATION = {
    "copyleft": "Review source, distribution and network-use obligations for this use case.",
    "unknown": "Verify the declaration, applicable terms and any license choice manually.",
    "permissive": "Allowlisted declaration. Check notices, attribution and other terms.",
}
LICENSE_FILE = re.compile(r"(?:LICEN[CS]E|COPYING|NOTICE)(?:[._-].*)?", re.I)
SPDX_LINE = re.compile(r"^[ \t]*(?:(?:[/#;*]+|<!--)[ \t]*)?SPDX-License-Identifier[ \t]*:[ \t]*(.*)", re.I)
MANIFESTS = {"package.json", "pyproject.toml", "setup.cfg"}
MAX_BYTES = 1024 * 1024


def normalize(raw: str) -> str:
    name = raw.strip().upper().replace("_", "-")
    return ALIASES.get(name, name) or "UNKNOWN"


def classify(spdx: str) -> str:
    """Conservative subset of SPDX Annex D. AND binds more tightly than OR.

    A choice across classes needs a documented selection. Unknown terms,
    exceptions, missing operands and trailing tokens never get allowlisted.
    """
    tokens = iter(normalize(spdx).replace("(", " ( ").replace(")", " ) ").split())
    token = next(tokens, None)

    def atom(depth: int) -> str:
        nonlocal token
        current, token = token, next(tokens, None)
        if current == "(" and depth < 32:
            result = expression(depth + 1)
            if token != ")":
                return "unknown"
            token = next(tokens, None)
            return result
        if current in PERMISSIVE:
            return "permissive"
        if current in COPYLEFT:
            return "copyleft"
        return "unknown"

    def conjunction(depth: int) -> str:
        nonlocal token
        kinds = {atom(depth)}
        while token == "AND":
            token = next(tokens, None)
            kinds.add(atom(depth))
        if "unknown" in kinds:
            return "unknown"
        return "copyleft" if "copyleft" in kinds else "permissive"

    def expression(depth: int) -> str:
        nonlocal token
        kinds = {conjunction(depth)}
        while token == "OR":
            token = next(tokens, None)
            kinds.add(conjunction(depth))
        return kinds.pop() if len(kinds) == 1 else "unknown"

    kind = expression(0)
    return kind if token is None else "unknown"


def _finding(source: str, raw: object = None, reason: str = "") -> dict:
    raw = raw.strip().replace("\t", " ") if isinstance(raw, str) else ""
    if not reason and not raw:
        reason = "Missing or non-text license declaration."
    # Avoid uploading long free-text blocks or multiline log entries.
    if not reason and (len(raw) > 512 or not raw.isprintable() or not raw.isascii()):
        reason = "Non-standard or oversized declaration; inspect the source."
    name = "UNKNOWN" if reason else normalize(raw)
    kind = classify(name)
    return {"source": source, "license": name, "class": kind,
            "recommendation": reason or RECOMMENDATION[kind]}


def _unique_object(pairs: list) -> dict:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate JSON key")
    return obj


def _invalid_number(value: str):
    raise ValueError("Non-JSON number")


def _manifest(name: str, text: str) -> object:
    if name == "package.json":
        data = json.loads(text, object_pairs_hook=_unique_object, parse_constant=_invalid_number)
        if isinstance(data, dict) and "licenses" not in data:
            return data.get("license")
    elif name == "setup.cfg":
        cfg = configparser.ConfigParser(interpolation=None)
        cfg.read_string(text)
        if "license" not in cfg.defaults():
            return cfg.get("metadata", "license", fallback=None)
    else:
        if tomllib is None:
            raise ValueError("TOML parser unavailable")
        doc = tomllib.loads(text)
        project = doc.get("project")
        if isinstance(project, dict):
            raw = project.get("license")
            # Legacy PEP 621 text table. File references are not followed.
            if isinstance(raw, dict) and set(raw) == {"text"}:
                return raw["text"]
            return raw
    return None


def _license_text(source: str, text: str) -> list[dict]:
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    declarations = []
    for line in lines:
        if "spdx-license-identifier" not in line.lower():
            continue
        match = SPDX_LINE.match(line)
        if match:
            raw = match[1].strip()
            if line.lstrip().startswith("/*"):
                raw = raw.removesuffix("*/")
            elif line.lstrip().startswith("<!--"):
                raw = raw.removesuffix("-->")
            declarations.append(_finding(source, raw))
        else:
            declarations.append(_finding(source, reason="Malformed SPDX tag. Check the declaration."))
    if declarations:
        return declarations

    # Only identify leading headers. Prose mentioning MIT and a generic
    # "GNU GENERAL PUBLIC LICENSE" with no version are not sufficient.
    headings = {"MIT LICENSE", "APACHE LICENSE", "GNU GENERAL PUBLIC LICENSE",
                "GNU LESSER GENERAL PUBLIC LICENSE", "GNU AFFERO GENERAL PUBLIC LICENSE"}
    if sum(line.strip().upper() in headings for line in lines) > 1:
        return [_finding(source, reason="Several license headings. Verify the applicable terms.")]
    header = text.strip().split("\n", 3)[:3]
    title = " ".join(" ".join(header).upper().split())
    if header[0].strip().upper() == "MIT LICENSE":
        return [_finding(source, "MIT")]
    if re.match(r"APACHE LICENSE[, ]+(?:VERSION )?2\.0(?:[, ]|$)", title):
        return [_finding(source, "Apache-2.0")]
    match = re.match(r"GNU (AFFERO |LESSER )?GENERAL PUBLIC LICENSE VERSION ([\d.]+)(?:[, ]|$)", title)
    if match:
        family = {None: "GPL", "AFFERO ": "AGPL", "LESSER ": "LGPL"}[match[1]]
        version = match[2] if "." in match[2] else match[2] + ".0"
        return [_finding(source, f"{family}-{version}")]
    return [_finding(source, reason="No recognized SPDX declaration or versioned header.")]


def _scan_file(path: Path, source: str) -> list[dict]:
    try:
        with path.open("rb") as stream:
            data = stream.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            return [_finding(source, reason="File exceeds the 1 MiB inspection limit.")]
        text = data.decode("utf-8-sig")
        if path.name in MANIFESTS:
            return [_finding(source, _manifest(path.name, text))]
        return _license_text(source, text)
    except (OSError, ValueError, configparser.Error, RecursionError):
        return [_finding(source, reason="Unreadable or malformed metadata. Verify the source file.")]


def _is_link(info) -> bool:
    # Junctions on Windows can also escape a checkout or form cycles.
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def scan_project(root: str | Path) -> list[dict]:
    """Inspect a static project tree. Raise on invalid roots or traversal errors.

    Return [] for no coverage, never as a positive license decision. Report
    links and unsupported candidate files for review rather than following them.
    """
    if not str(root).strip():
        raise ValueError("Project path must not be empty.")
    root = Path(root)
    info = root.lstat()
    if _is_link(info) or not stat.S_ISDIR(info.st_mode):
        raise NotADirectoryError("Expected a project directory, not a file or link.")
    findings = []
    pending = [root]
    while pending:
        for path in pending.pop().iterdir():
            if path.name == ".git":
                continue
            info = path.lstat()
            source = path.relative_to(root).as_posix()
            if _is_link(info):
                findings.append(_finding(source, reason="Link not followed. Inspect its target separately."))
            elif stat.S_ISDIR(info.st_mode):
                pending.append(path)
            elif path.name in MANIFESTS or LICENSE_FILE.fullmatch(path.name):
                if stat.S_ISREG(info.st_mode):
                    findings.extend(_scan_file(path, source))
                else:
                    findings.append(_finding(source, reason="Not a regular file. Verify the source."))
    return sorted(findings, key=lambda f: f["source"])
