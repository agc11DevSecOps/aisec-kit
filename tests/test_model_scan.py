# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""ModelScan for G6: 'nothing to scan' passes only for code-free models."""
from __future__ import annotations

import contextlib
import io
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / "producers"))
sys.path.insert(0, str(KIT / "core"))

import model_provenance as mp  # noqa: E402
import model_scan  # noqa: E402

FAKE = ("#!{python}\nimport json, os, sys\nout = sys.argv[sys.argv.index('-o') + 1]\n"
        "json.dump({{'summary': {{'total_issues': 0, 'scanned': {{'total_scanned': 0}}}}, 'issues': [], 'errors': []}}, open(out, 'w'))\n"
        "sys.exit(int(os.environ.get('FAKE_MODELSCAN_EXIT', '0')))\n")


class ModelScanTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        d = Path(self.tmp.name)
        self.model = d / "model"
        self.model.mkdir()
        for name in ("model.safetensors", "config.json", "tokenizer.json", "LICENSE", "checklist.chk", "README.md",
                     ".gitattributes"):
            (self.model / name).write_text("x")
        self.tool = d / "modelscan"
        self.tool.write_text(FAKE.format(python=sys.executable))
        self.tool.chmod(self.tool.stat().st_mode | stat.S_IEXEC)
        self.out = d / "modelscan.json"

    def tearDown(self) -> None:
        os.environ.pop("FAKE_MODELSCAN_EXIT", None)
        self.tmp.cleanup()

    def scan(self, exit_code: int) -> int:
        os.environ["FAKE_MODELSCAN_EXIT"] = str(exit_code)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return model_scan.main(["--model-dir", str(self.model), "--out", str(self.out), "--tool", str(self.tool)])

    def test_safetensors_only_model_with_nothing_to_scan_passes(self) -> None:
        # Prompt Guard 2 on 2026-11-18: modelscan exit 3, total_scanned 0.
        self.assertEqual(self.scan(3), 0)
        data = json.loads(self.out.read_text())
        self.assertTrue(data["aisec"]["no_supported_files"])
        self.assertEqual(mp.check_modelscan(data), [])

    def test_nothing_to_scan_with_a_code_capable_file_fails_closed(self) -> None:
        (self.model / "pytorch_model.bin").write_text("x")
        self.assertEqual(self.scan(3), 2)
        self.assertFalse(self.out.exists())

    def test_scanner_error_fails_closed_and_findings_are_kept(self) -> None:
        self.assertEqual(self.scan(2), 2)
        self.assertFalse(self.out.exists())
        self.assertEqual(self.scan(1), 0)
        self.assertTrue(self.out.exists())

    def test_documentation_names_are_allowed_but_unknown_files_are_not(self) -> None:
        self.assertEqual(mp.check_format(self.model), [])
        (self.model / "LICENSE2").write_text("x")
        self.assertEqual(mp.check_format(self.model), ["unknown_format:LICENSE2"])


if __name__ == "__main__":
    unittest.main()
