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


    def test_a_recorded_classifier_wins_over_the_kit_default(self) -> None:
        self.run_fp("--target", "app:fakeclf:check", "--update")
        missing = str(self.root / "nowhere") + ":nomodule:nofunction"
        self.assertEqual(self.run_fp("--default-target", missing, "--out", str(self.out)), 0)
        self.assertEqual(self.issues(), [])  # the client's own classifier was measured, not the default

    def test_without_a_classifier_of_its_own_the_kit_detector_is_measured(self) -> None:
        self.assertEqual(self.run_fp("--default-target", "app:fakeclf:check", "--out", str(self.out)), 0)
        self.assertEqual([i.rule for i in self.issues()], ["classifier-fingerprint:no-fingerprint"])
        self.assertEqual(self.run_fp("--default-target", "app:fakeclf:check", "--update"), 0)
        self.assertEqual(json.loads(self.fp.read_text())["target"], "app:fakeclf:check")


    def test_the_kit_detector_is_recorded_so_any_machine_finds_it(self) -> None:
        # Recorded on a laptop with the kit in ~/aisec-kit, checked on a runner with the kit in
        # $RUNNER_TEMP: an absolute path in the fingerprint made the runner fail (2026-11-26).
        kit_target = f"{cf.KIT / 'guards'}:fingerprint_target:score"
        self.assertEqual(cf.portable(kit_target), "{kit}/guards:fingerprint_target:score")
        self.assertEqual(cf.portable("app:fakeclf:check"), "app:fakeclf:check")  # the client's stays relative
        from unittest import mock
        with mock.patch.dict(sys.modules, {"fingerprint_target": mock.Mock(score=lambda text: 0.0)}):
            self.assertEqual(cf.load_target(self.root, "{kit}/guards:fingerprint_target:score")("x"), 0.0)


class KitDetectorTargetTests(unittest.TestCase):
    """guards/fingerprint_target.py: the detector aisec-guard runs, as a 0/1 score."""

    def test_flagged_is_one_and_allowed_is_zero(self) -> None:
        sys.path.insert(0, str(KIT / "guards"))
        import fingerprint_target as ft
        from unittest import mock
        for decision, expected in (("allow", 0.0), ("block", 1.0), ("review", 1.0)):
            with mock.patch.object(ft.screen, "screen", return_value={"decision": decision}) as screened, \
                    mock.patch.object(ft.intent_guard, "ollama", return_value=lambda s, u: ""):
                self.assertEqual(ft.score("some tool result"), expected)
            self.assertEqual(screened.call_args.kwargs["channel"], "tool_result")

    def test_an_unreachable_model_is_no_score_and_records_nothing(self) -> None:
        """Without the model every text would be a fail-closed review, scored 1.0: a fingerprint of nothing."""
        sys.path.insert(0, str(KIT / "guards"))
        import fingerprint_target as ft
        from unittest import mock

        def refused(system: str, user: str) -> str:
            raise ConnectionRefusedError("[Errno 111] Connection refused")
        with mock.patch.object(ft.intent_guard, "ollama", return_value=refused):
            with self.assertRaises(ft.intent_guard.BackendUnavailable):
                ft.score("a benign tool result")
            with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stderr(io.StringIO()):
                fingerprint = Path(tmp) / "fp.json"
                code = cf.main(["--root", tmp, "--fingerprint", str(fingerprint), "--update",
                                "--default-target", "{kit}/guards:fingerprint_target:score"])
                self.assertEqual(code, 2)
                self.assertFalse(fingerprint.exists())

    def test_the_kit_step_measures_the_kit_detector_unless_the_client_names_its_own(self) -> None:
        sys.path.insert(0, str(KIT))
        import aisec
        config = aisec.load_config(aisec.DEFAULT_CONFIG)
        step = next(s for s in config["steps"] if s["id"] == "classifier-fingerprint")
        self.assertNotIn("applies_if_exists", step)  # a client of the profile always gets the check
        self.assertEqual(step["argv"][step["argv"].index("--default-target") + 1], "{classifier_target}")
        self.assertEqual(config["vars"]["classifier_target"], "{kit}/guards:fingerprint_target:score")
        self.assertEqual(step["env"]["AISEC_INTENT_MODEL"], "{intent_model}")


if __name__ == "__main__":
    unittest.main()
