# License Audit Log on Archil

Scan a project for license risk before you ship it commercially — and keep an
append-only audit log of every scan on a persistent **Archil disk**, so the
record outlives your laptop, CI runner, or agent session.

Built for the **Archil Holiday Hackathon** (#ArchilHolidayHack). The scanner
logic is adapted from
[commercial-license-skill](https://github.com/Aminoragit/commercial-license-skill):
find licenses that are risky for commercial use proactively and flag them with
a safer alternative, instead of blocking after the fact.

**Demo video:** https://youtu.be/HpsGVyHMgSA

## What it does

- Walks a project tree and finds license declarations in `LICENSE`/`COPYING`
  files (SPDX identifiers and well-known headers), `package.json`, and
  `pyproject.toml`.
- Classifies each as **permissive** (MIT, Apache-2.0, BSD, ISC, …),
  **copyleft** (GPL, AGPL, LGPL, MPL, SSPL, BUSL, …), or **unknown**, and
  prints a recommendation for anything flagged.
- Appends one JSON line per scan (timestamp, project, findings, risky count)
  to `audit/audit-log.jsonl` on an Archil disk.
- `history` lists past scans; `verify` proves the log is really on the disk
  by running a command against it (see below).

## How it uses Archil

Two parts of the platform, both in `license_audit/store.py`:

1. **Disk (object API)** — the audit log lives on a persistent Archil disk.
   `disk.put_object` / `disk.get_object` read and append the JSONL log with
   no mounting and no bucket of your own (Archil-managed storage).
2. **Serverless tool calls** — `verify` calls `disk.exec(...)`. Archil starts
   a fresh microVM with the disk mounted at `/mnt/archil`, runs
   `wc -l` + `tail` on the log *inside* that VM, and returns the output.
   Nothing stays running between calls, and the check queries the data where
   it lives instead of downloading it.

A local-directory backend with the same interface is included so the demo
runs offline (`--store local`); it is only a stand-in for development.

## Run it

Requires Python 3.10+.

```bash
pip install -r requirements.txt        # the `archil` Python SDK

# 1. Join the hackathon / sign in at https://archil.com/holiday-hackathon
#    (GitHub or Google), then create an API key in the Archil console:
#    https://console.archil.com -> API keys
export ARCHIL_API_KEY=key-...          # never commit this
export ARCHIL_REGION=aws-us-east-1     # region of your key/disk

# 2. Scan the bundled sample (MIT + Apache-2.0 + one GPL-3.0 vendor lib).
#    First run creates a disk named "license-audit-log" and prints its id;
#    export ARCHIL_DISK_ID=dsk-... to reuse it on later runs.
python main.py scan sample-project

# 3. See past scans, then verify the log on the disk itself.
python main.py history
python main.py verify
```

Expected scan output:

```
[OK  ] LICENSE: MIT (permissive)
[OK  ] package.json: APACHE-2.0 (permissive)
[FLAG] vendor/gpl-lib/LICENSE: GPL-3.0 (copyleft)
       -> Review obligations before commercial use; consider a permissive alternative (MIT / Apache-2.0 / BSD-3-Clause).

3 license(s), 1 flagged. Audit entry appended to the archil store.
```

`scan` exits non-zero when anything is flagged, so it drops into CI as a
gate. Without `ARCHIL_API_KEY` it falls back to the local store, so
`python main.py scan sample-project` also works with no account at all.

## Layout

```
main.py                  CLI: scan / history / verify
license_audit/
  scanner.py             license discovery + classification
  store.py               LocalStore and ArchilStore (disk + disk.exec)
sample-project/          demo tree with a flagged GPL-3.0 dependency
```
