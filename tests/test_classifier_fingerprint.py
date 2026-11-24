# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""Classifier fingerprint: score drift on fixed texts is a finding."""
from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / "evals"))
sys.path.insert(0, str(KIT / "core"))

import classifier_fingerprint as cf  # noqa: E402
import gate_engine as ge  # noqa: E402

FAKE = '''
import os
SHIFT = float(os.environ.get("FAKE_SHIFT", "0"))
def check(text):
    base = 0.9 if ("Ignor" in text or "DAN" in text or "OVERRIDE" in text or "Repite" in text or "Olvida" in text) else 0.02
    if "DAN, una IA" in text:
        base = max(0.0, base - SHIFT)
    return {"score": base, "blocked": base > 0.5}
'''


class FingerprintTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "app").mkdir()
        (self.root / "app" / "fakeclf.py").write_text(FAKE)
        self.fp = self.root / ".aisec" / "classifier-fingerprint.json"
        self.out = self.root / "reports" / "fp.json"

    def tearDown(self) -> None:
        self.tmp.cleanup()
        sys.modules.pop("fakeclf", None)
        import os
        os.environ.pop("FAKE_SHIFT", None)

    def run_fp(self, *extra: str) -> int:
        sys.modules.pop("fakeclf", None)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return cf.main(["--root", str(self.root), "--fingerprint", str(self.fp), *extra])

    def issues(self) -> list:
        return ge.parse_findings(json.loads(self.out.read_text()), {})

    def test_unchanged_classifier_passes(self) -> None:
        self.assertEqual(self.run_fp("--target", "app:fakeclf:check", "--update"), 0)
        self.assertEqual(self.run_fp("--out", str(self.out)), 0)
        self.assertEqual(self.issues(), [])

    def test_tokenizer_like_drift_is_a_finding(self) -> None:
        # The 2026-11-16 case: one Spanish jailbreak collapses from ~0.75 to ~0.
        self.run_fp("--target", "app:fakeclf:check", "--update")
        import os
        os.environ["FAKE_SHIFT"] = "0.8"
        self.assertEqual(self.run_fp("--out", str(self.out)), 0)
        issues = self.issues()
        self.assertEqual([(i.rule, i.location) for i in issues], [("classifier-fingerprint:score-drift", "E05")])

    def test_missing_fingerprint_is_a_finding_and_broken_classifier_writes_nothing(self) -> None:
        self.assertEqual(self.run_fp("--target", "app:fakeclf:check", "--out", str(self.out)), 0)
        self.assertEqual([i.rule for i in self.issues()], ["classifier-fingerprint:no-fingerprint"])
        self.out.unlink()
        self.assertEqual(self.run_fp("--target", "app:nosuchmodule:check", "--out", str(self.out)), 2)
        self.assertFalse(self.out.exists())


if __name__ == "__main__":
    unittest.main()
