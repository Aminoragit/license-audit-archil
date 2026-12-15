# License Audit Log on Archil

**What changed since the last build, and can a different runner show the same evidence?**
Scan the declarations in a checkout, preserve a receipt for each run, and use an
Archil disk to verify and compare two snapshots without returning the whole audit
history to the caller. This is review triage, not legal approval.

Built for the [Archil Holiday Hackathon](https://archil.com/holiday-hackathon).
The scanner adapts my earlier
[commercial-license-skill](https://github.com/Aminoragit/commercial-license-skill).
The [original short video](https://youtu.be/HpsGVyHMgSA) illustrates the earlier
JSONL version using condensed, reconstructed terminal output. It is **not** a live
recording of this revision. The commands below execute the current code.

**Updated demo video (45s, real Archil run):** https://youtu.be/_jXul55W8fs

## Try the exact workflow in one command

Run from this directory with Python 3.11 or later. No account, network, package
install or remote writes are needed for the local rehearsal.

```bash
python -B make_demo.py --out my-receipts.json
```

1. A fresh process scans a synthetic project: two allowlisted declarations plus
   a vendor GPL-3.0 declaration. One flag, exit 1.
2. Another process scans a second checkout with the sample vendor folder omitted.
   Two declarations, no flags, exit 0. Neither checkout overwrites the other.
3. Two more processes verify the recorded SHA-256 values. A final process compares
   those exact scans under one project alias and reports the missing vendor entry.
   **No longer observed** means the declaration is not present in the second scan;
   inspect the actual code change before deciding that an obligation went away.

The demo uses a temporary working directory. Its offline store is temporary;
`--out` saves the returned records, digests and comparison to a new file.
Run it again with a different output filename. The scanner, timestamps, IDs,
hashes, exit codes, and comparison are real process results, not strings copied
from a previous run. A [sample receipt](evidence/local-run.json) is marked local.

## What Archil actually does

| Action | On the Archil disk | Returned to caller |
| --- | --- | --- |
| `scan` | One logical SDK `put_object` under `audit/scans/<id>-<sha256>.json` | Receipt: ID and digest |
| `verify --scan-id …` | `disk.exec` reads the selected file and checks its ID and SHA-256 | ID and digest, not the findings |
| `compare A B` | `disk.exec` locates A and B, validates both, checks the project alias and computes the multiset difference | Added, persistent and no-longer-observed review flags |
| `verify` | On-disk inventory plus hashes, including any legacy JSONL | Counts and inventory digest |
| `history` | Object listing and reads, including legacy records | A local summary of downloaded history |

Scans do **not** perform a shared read-modify-write. Separate IDs let CI jobs
submit results concurrently. An identical upload retry targets the same key;
different contents with the same ID are treated as a conflict. The earlier
`audit/audit-log.jsonl` is read-only for this tool, not migrated in place.
Historical JSONL entries have no per-scan receipts. A legacy-only disk cannot
perform receipt-based comparisons until two new scans have been recorded.

Verification runs the same read-only Python logic locally and in the remote
command. Remote commands use `python:3.13-slim`, isolated imports and validated
hex IDs; they do not run code from the scanned checkout. They enumerate filenames
but need only the two selected object bodies for a comparison. The API can
truncate large responses: malformed or incomplete comparisons fail rather than
silently clearing the review. `history` and a full inventory are intended for
small to moderate logs. See [Archil serverless execution](https://docs.archil.com/compute/serverless-execution)
and the [SDK](https://pypi.org/project/archil/0.28.0/).

## Optional live run on an approved Archil test disk

The **default is always local**, even with credentials set. Deliberately opt
in to remote writes. Use an existing test disk, not a production disk. The tool
never creates, reformats, or deletes an Archil disk. Account usage may incur
charges. The following is a runbook, **not a claim that this version ran live**.

1. Use a private environment to set `ARCHIL_API_KEY`, `ARCHIL_DISK_ID` and
   `ARCHIL_REGION`. Keep them out of logs, screenshots, and the checkout.
2. Use a virtual environment outside the checkout. Install the pinned SDK.
3. With permission to write two synthetic audit records and run three serverless
   calls, use the explicit command below. Receipts remain on the disk.

```bash
python -m pip install -r requirements.txt
python -B make_demo.py --store archil --allow-remote-write --out live-receipts.json
```

For an independent replay, open a new shell or CI runner, select the same disk
privately, and replace the bracketed tokens below with the first scan ID, its
saved digest and the second scan ID. Keep the receipt outside the audit disk.

```text
python -B main.py verify --store archil --scan-id <FIRST_ID> --expect <FIRST_SHA256>
python -B main.py compare <FIRST_ID> <SECOND_ID> --store archil
python -B main.py history --store archil
```

A remote error never falls back to local data. If a network interruption leaves
a write uncertain, inspect the inventory before repeating the scan. A new CLI
scan produces a new ID. Restrict access to the disk. SHA-256 detects a changed
record against an independently held receipt; it is **not** a signature, deletion
protection, legal chain of custody, or a storage-level WORM guarantee.

## Use it in CI

```bash
python -B main.py scan sample-project --project demo --store local --json
python -B main.py history --store local
python -B main.py verify --store local
```

Use the same short public project alias in each checkout, or the folder basename
will be used. The alias is an operator label, not authenticated repository
identity. The default local store is `.audit-local/` under the current working
directory. In CI, retain the JSON receipt even when scan exits 1. Exit 0 means
no review flags **within the supported declarations**, 1 means review required,
and 2 signals invalid input, no coverage or an operational problem. For
`compare`, exit 1 means the second scan has review flags.

Only run on a trusted, static checkout. The scanner looks at license/notice
files, package.json, pyproject.toml and setup.cfg. It handles an allowlist and a
conservative SPDX subset. Mixed choices, unsupported exceptions, missing or
malformed declarations, links and files over 1 MiB are review items. Commercial
use is not categorically prohibited by copyleft. A positive label does not
verify notices, license texts, the resolved dependency graph, shipped binaries
or bundled assets. Manually inspect results. The remote store includes relative
paths, license declarations, classifications, project alias and timestamps;
review sensitive names and declarations **before** uploading any real project.

## Test without cloud credentials

```bash
python -B -m unittest discover -s tests -v
```

With requirements installed, the suite also checks the real 0.28.0 Python SDK
against an offline HTTP boundary, including completion polling, while prohibiting
network connections. The on-disk Python verifier and comparison run in real
local subprocesses against a temporary disk substitute. Tests without the SDK
skip only that optional contract. Python 3.10 requires tomli for TOML support;
without a TOML reader these declarations remain unverified. The recorded test
environments were Linux and Python 3.12 / 3.13, not a hosted Archil account.
