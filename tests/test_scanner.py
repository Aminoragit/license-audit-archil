"""Regression tests for the declaration scanner, with no SDK or network."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from license_audit import scanner
from license_audit.scanner import classify, scan_project


class LicensePolicyTests(unittest.TestCase):
    def test_declarations(self):
        cases = {
            "permissive": (" MIT ", "isc", "Apache License 2.0", "MIT OR Apache-2.0",
                           "(MIT AND BSD-2-Clause) OR (ISC AND MIT)"),
            "copyleft": ("GPL-3.0", "GPL-2.0+", "AGPL-3.0-only", "LGPL-2.1-or-later",
                         "MPL-2.0 AND MIT", "GPL-2.0-only OR LGPL-3.0-only",
                         "(MIT OR ISC) AND GPL-3.0-or-later"),
            "unknown": ("", "BSD", "BUSL-1.1", "SSPL-1.0", "UNLICENSED", "NOASSERTION",
                        "MIT OR GPL-2.0-only", "MIT OR ISC AND GPL-3.0-only",
                        "MIT AND LicenseRef-Private", "GPL-3.0-only WITH ABC",
                        "MIT OR", "AND MIT", "MIT MIT", "(MIT", "MIT)", "()",
                        "MIT (OR GPL-3.0-only)", "MIT!", "(" * 200 + "MIT" + ")" * 200),
        }
        for kind, expressions in cases.items():
            for expression in expressions:
                with self.subTest(expression=expression):
                    self.assertEqual(classify(expression), kind)

    def test_bundled_sample_is_backwards_compatible(self):
        findings = scan_project(Path(__file__).resolve().parents[1] / "sample-project")
        self.assertEqual([(f["source"], f["license"], f["class"]) for f in findings], [
            ("LICENSE", "MIT", "permissive"),
            ("package.json", "APACHE-2.0", "permissive"),
            ("vendor/gpl-lib/LICENSE", "GPL-3.0", "copyleft"),
        ])
        for finding in findings:
            self.assertEqual(set(finding), {"source", "license", "class", "recommendation"})
            self.assertNotIn("OK for commercial use", finding["recommendation"])


class ProjectTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name) / "project"
        self.root.mkdir()

    def write(self, name, body):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body if isinstance(body, bytes) else body.encode("utf-8"))
        return path

    def single(self, name, body):
        self.write(name, body)
        [item] = scan_project(self.root)
        self.assertEqual(item["source"], name)
        self.assertTrue(item["license"].strip())
        self.assertTrue(item["recommendation"].strip())
        return item

    def test_invalid_roots_and_no_coverage(self):
        self.write(".git/LICENSE", "MIT License")
        path = self.write("README.md", "MIT")
        self.assertEqual(scan_project(self.root), [])
        with self.assertRaises(NotADirectoryError):
            scan_project(path)
        with self.assertRaises(FileNotFoundError):
            scan_project(self.root / "missing")
        with self.assertRaises(ValueError):
            scan_project("")

    def test_bad_npm_metadata_does_not_disappear(self):
        for body in ('{"license":', "[]", "null", "{}", '{"license":null}',
                     '{"license":"   "}', '{"license":{"type":"MIT"}}',
                     '{"license":"GPL-3.0-only","license":"MIT"}',
                     '{"license":"MIT","licenses":["GPL-3.0-only"]}',
                     '{"license":"MIT","x":NaN}', '{"license":"MIT\\nFLAG"}',
                     b'{"license":"MIT\xff"}'):
            with self.subTest(body=body):
                item = self.single("package.json", body)
                self.assertEqual(item["class"], "unknown")
                self.assertNotIn("\n", item["license"])

    def test_npm_with_bom_and_spaces(self):
        declaration = json.dumps({"license": "  (MIT OR ISC) AND Apache-2.0  "})
        item = self.single("package.json", "\ufeff" + declaration)
        self.assertEqual(item["class"], "permissive")

    def test_real_toml_tables_not_comments_or_unrelated_keys(self):
        text = '# license = "MIT"\n[tool.widget]\nlicense = "MIT"\n[project]\n'
        for value, kind in (
            ("'MIT'", "permissive"), ("{ text = 'GPL-3.0-only' }", "copyleft"),
            ("{ file = '../outside' }", "unknown"),
            ("{ text = 'MIT', file = 'LICENSE' }", "unknown"),
            ("17", "unknown"), ("'MIT", "unknown"),
        ):
            with self.subTest(value=value):
                item = self.single("pyproject.toml", text + "license = " + value)
                self.assertEqual(item["class"], kind)
        self.assertEqual(self.single("pyproject.toml", text)["class"], "unknown")

    def test_setup_cfg(self):
        item = self.single("setup.cfg", "[tool]\nlicense = MIT\n[metadata]\nlicense = GPL-2.0-only")
        self.assertEqual(item["class"], "copyleft")
        item = self.single("setup.cfg", "[metadata]\nlicense = MIT\nlicense = GPL-2.0")
        self.assertEqual(item["class"], "unknown")

    def test_all_spdx_lines_not_just_the_first_or_first_4k(self):
        self.write("a b/의존성/LICENCE-MIT",
                   "/* SPDX-License-Identifier: MIT */\n" + "x" * 4500 +
                   "\n# SPDX-License-Identifier: GPL-3.0-only\n")
        self.write("COPYING", "SPDX-License-Identifier: MIT (OR GPL-3.0-only)")
        self.write(".git/NOTICE", "MIT License")
        results = scan_project(self.root)
        self.assertEqual([(i["source"], i["class"]) for i in results], [
            ("COPYING", "unknown"),
            ("a b/의존성/LICENCE-MIT", "permissive"),
            ("a b/의존성/LICENCE-MIT", "copyleft"),
        ])

    def test_invalid_spdx_never_falls_back_to_a_permissive_header(self):
        for body in ("MIT License\nSPDX-License-Identifier MIT",
                     "MIT License\nSPDX-License-Identifier: MIT\u2028GPL-3.0-only",
                     "MIT License\n\nGNU GENERAL PUBLIC LICENSE\nVersion 2, June 1991"):
            with self.subTest(body=body):
                self.assertEqual(self.single("LICENSE", body)["class"], "unknown")
        item = self.single("LICENSE", "SPDX-License-Identifier : MIT\tOR\tISC")
        self.assertEqual(item["class"], "permissive")

    def test_versioned_headers_and_non_declarations(self):
        for body, name in (
            ("GNU GENERAL PUBLIC LICENSE\nVersion 2, June 1991", "GPL-2.0"),
            ("Apache License\n Version 2.0, January 2004", "APACHE-2.0"),
            ("GNU GENERAL PUBLIC LICENSE", "UNKNOWN"), ("Apache License", "UNKNOWN"),
            ("This is not the MIT License.", "UNKNOWN"), ("", "UNKNOWN"),
            ("SPDX-License-Identifier:  \nMIT", "UNKNOWN"),
        ):
            with self.subTest(body=body):
                self.assertEqual(self.single("LICENSE", body)["license"], name)

    def test_unreadable_or_large_file_is_not_silently_skipped(self):
        item = self.single("LICENSE", "MIT License\n" + "x" * scanner.MAX_BYTES)
        self.assertEqual(item["class"], "unknown")
        with patch.object(Path, "open", side_effect=PermissionError("not for audit log")):
            [item] = scan_project(self.root)
        self.assertEqual(item["class"], "unknown")
        self.assertNotIn("not for audit log", str(item))

    def test_links_are_not_read_or_traversed(self):
        outside = self.root.parent / "outside"
        outside.mkdir()
        (outside / "LICENSE").write_text("MIT License", encoding="utf-8")
        try:
            (self.root / "LICENSE").symlink_to(outside / "LICENSE")
            (self.root / "vendor").symlink_to(outside, target_is_directory=True)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"Symlink creation unavailable: {exc}")
        self.assertEqual([(f["source"], f["class"]) for f in scan_project(self.root)],
                         [("LICENSE", "unknown"), ("vendor", "unknown")])
        with self.assertRaises(NotADirectoryError):
            scan_project(self.root / "vendor")

    @unittest.skipUnless(hasattr(os, "mkfifo"), "Named pipe test is Unix-only")
    def test_special_files_are_not_opened(self):
        os.mkfifo(self.root / "LICENSE")
        with patch.object(Path, "open", side_effect=AssertionError("opened a pipe")):
            [item] = scan_project(self.root)
        self.assertEqual(item["class"], "unknown")
