"""License scanner: find license declarations in a project tree and classify them.

Logic adapted from the author's commercial-license-skill
(https://github.com/Aminoragit/commercial-license-skill): proactively find
licenses that are risky for commercial use and flag them with a safer
alternative, instead of blocking after the fact.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

# SPDX-ish classification: permissive = safe for commercial use,
# copyleft = obligations that can conflict with closed-source products.
PERMISSIVE = {"MIT", "APACHE-2.0", "BSD-2-CLAUSE", "BSD-3-CLAUSE", "ISC",
              "UNLICENSE", "CC0-1.0", "0BSD", "ZLIB", "PSF-2.0"}
COPYLEFT = {"GPL-2.0", "GPL-3.0", "AGPL-3.0", "LGPL-2.1", "LGPL-3.0",
            "MPL-2.0", "EPL-2.0", "EUPL-1.2", "SSPL-1.0", "BUSL-1.1"}

ALIASES = {
    "APACHE 2.0": "APACHE-2.0", "APACHE LICENSE 2.0": "APACHE-2.0",
    "GPLV3": "GPL-3.0", "GPL-3": "GPL-3.0", "AGPLV3": "AGPL-3.0",
    "LGPLV3": "LGPL-3.0", "BSD": "BSD-3-CLAUSE", "MIT LICENSE": "MIT",
}

RECOMMENDATION = {
    "copyleft": "Review obligations before commercial use; consider a "
                "permissive alternative (MIT / Apache-2.0 / BSD-3-Clause).",
    "unknown": "License could not be identified; verify manually before "
               "commercial use.",
    "permissive": "OK for commercial use; keep the copyright notice.",
}

LICENSE_FILE = re.compile(r"^(LICENSE|LICENCE|COPYING|NOTICE)(\..*)?$", re.I)
SPDX_LINE = re.compile(r"SPDX-License-Identifier:\s*([A-Za-z0-9.\-+ ]+)")


def normalize(raw: str) -> str:
    name = raw.strip().upper().replace("_", "-")
    return ALIASES.get(name, name)


def classify(spdx: str) -> str:
    if spdx in PERMISSIVE:
        return "permissive"
    if spdx in COPYLEFT:
        return "copyleft"
    return "unknown"


def _finding(source: str, raw: str) -> dict:
    spdx = normalize(raw)
    kind = classify(spdx)
    return {"source": source, "license": spdx, "class": kind,
            "recommendation": RECOMMENDATION[kind]}


def scan_project(root: str | Path) -> list[dict]:
    """Return one finding per license declaration found under *root*."""
    root = Path(root)
    findings: list[dict] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or ".git" in path.parts:
            continue
        rel = str(path.relative_to(root))
        if LICENSE_FILE.match(path.name):
            text = path.read_text(errors="ignore")[:4000]
            m = SPDX_LINE.search(text)
            if m:
                findings.append(_finding(rel, m.group(1)))
            else:  # fall back to well-known license headers
                for marker, spdx in (("MIT License", "MIT"),
                                     ("Apache License", "Apache-2.0"),
                                     ("GNU GENERAL PUBLIC LICENSE", "GPL-3.0"),
                                     ("GNU AFFERO", "AGPL-3.0")):
                    if marker in text:
                        findings.append(_finding(rel, spdx))
                        break
                else:
                    findings.append(_finding(rel, "UNKNOWN"))
        elif path.name == "package.json":
            try:
                data = json.loads(path.read_text())
            except (ValueError, OSError):
                continue
            if isinstance(data.get("license"), str):
                findings.append(_finding(rel, data["license"]))
        elif path.name in ("pyproject.toml", "setup.cfg"):
            m = re.search(r'license\s*=\s*[{"]?\s*(?:text\s*=\s*)?"([^"]+)"',
                          path.read_text(errors="ignore"))
            if m:
                findings.append(_finding(rel, m.group(1)))
    return findings
