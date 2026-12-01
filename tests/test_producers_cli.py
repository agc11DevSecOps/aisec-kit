# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""Command lines of two producers no test ran end to end: bandit_tracked (G2) and review_freshness (G14).

bandit_tracked runs the real Bandit from the kit's tool environment on small git repositories;
a stand-in `bandit` that crashes checks the fail-closed path.
"""
from __future__ import annotations

import contextlib
import datetime as dt
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / "producers"))
import bandit_tracked  # noqa: E402
import review_freshness  # noqa: E402

VULNERABLE = "import subprocess\nsubprocess.call('ls ' + input(), shell=True)\n"
TOOLS = str(Path(sys.executable).parent)  # bandit lives next to the interpreter of the tool environment


def git(root: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)


@unittest.skipUnless(shutil.which("bandit", path=TOOLS) and shutil.which("git"), "needs bandit and git")
class BanditTrackedTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.out = self.root / "reports" / "bandit.json"
        self.env = mock.patch.dict(os.environ, {"PATH": TOOLS + os.pathsep + os.environ.get("PATH", "")})
        self.env.start()

    def tearDown(self) -> None:
        self.env.stop()
        self.tmp.cleanup()

    def write(self, rel: str, text: str) -> None:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def run_main(self, *extra: str) -> tuple[int, dict | None]:
        with contextlib.redirect_stderr(io.StringIO()):
            code = bandit_tracked.main(["--root", str(self.root), "--out", str(self.out), *extra])
        return code, json.loads(self.out.read_text(encoding="utf-8")) if self.out.is_file() else None

    def test_only_files_git_knows_are_scanned(self) -> None:
        git(self.root, "init", "-q")
        self.write(".gitignore", ".venv/\n")
        self.write("app/main.py", VULNERABLE)
        self.write("app/clean.py", "print('ok')\n")
        self.write(".venv/lib/third_party.py", VULNERABLE)  # ignored: third-party code must not block
        code, report = self.run_main()
        self.assertEqual(code, 1)  # Bandit's own "issues found"
        self.assertEqual(report["scanned_files"], 2)
        self.assertEqual({Path(r["filename"]).as_posix() for r in report["results"]}, {"app/main.py"})

    def test_files_are_scanned_in_batches_and_merged(self) -> None:
        git(self.root, "init", "-q")
        for name in ("a", "b", "c"):
            self.write(f"{name}.py", VULNERABLE)
        with mock.patch.object(bandit_tracked, "BATCH", 1):
            code, report = self.run_main()
        self.assertEqual((code, report["scanned_files"]), (1, 3))
        self.assertEqual({Path(r["filename"]).as_posix() for r in report["results"]}, {"a.py", "b.py", "c.py"})
        self.assertEqual(report["metrics"]["_totals"]["SEVERITY.HIGH"], 3)

    def test_a_repository_without_python_gets_an_empty_report(self) -> None:
        git(self.root, "init", "-q")
        self.write("README.md", "docs\n")
        self.assertEqual(self.run_main(), (0, {"errors": [], "results": [], "metrics": {"_totals": {}},
                                                "generated_at": None}))

    def test_outside_git_it_scans_recursively_without_virtual_environments(self) -> None:
        self.write("app/main.py", VULNERABLE)
        self.write(".venv/lib/third_party.py", VULNERABLE)
        code, report = self.run_main()
        self.assertEqual(code, 1)
        self.assertEqual({Path(r["filename"]).as_posix() for r in report["results"]}, {"app/main.py"})

    def test_a_file_bandit_cannot_report_on_is_listed_and_the_rest_still_counts(self) -> None:
        # Real Bandit 1.9: a hardcoded-password finding whose value holds an unpaired surrogate
        # makes it write an empty report for the whole batch (seen on pydantic-ai).
        git(self.root, "init", "-q")
        self.write("app/main.py", VULNERABLE)
        self.write("app/odd.py", "password = 'hunter\\udcff2'\n")  # pragma: allowlist secret
        code, report = self.run_main()
        self.assertEqual(code, 1)
        self.assertEqual({Path(r["filename"]).as_posix() for r in report["results"]}, {"app/main.py"})
        self.assertEqual([e["filename"] for e in report["errors"]], ["app/odd.py"])
        self.assertIn("could not write a report", report["errors"][0]["reason"])

    def test_results_keep_the_location_not_the_code(self) -> None:
        git(self.root, "init", "-q")
        self.write("app/main.py", VULNERABLE)
        results = self.run_main()[1]["results"]
        self.assertTrue(results)
        for result in results:
            self.assertNotIn("code", result)
            self.assertLessEqual(set(result), set(bandit_tracked.RESULT_FIELDS))
        self.assertIn((2, "HIGH"), {(r["line_number"], r["issue_severity"]) for r in results})

    def test_a_bandit_that_fails_leaves_no_evidence(self) -> None:
        git(self.root, "init", "-q")
        self.write("app/main.py", VULNERABLE)
        fake = self.root / "fakebin"
        fake.mkdir()
        (fake / "bandit").write_text("#!/bin/sh\necho crashed >&2\nexit 2\n", encoding="utf-8")
        (fake / "bandit").chmod(0o755)
        with mock.patch.dict(os.environ, {"PATH": str(fake) + os.pathsep + os.environ["PATH"]}):
            self.assertEqual(self.run_main(), (2, None))  # the gate then fails closed on missing evidence


class ReviewFreshnessTests(unittest.TestCase):
    TODAY = dt.date(2026, 11, 29)

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "docs").mkdir()
        (self.root / "docs" / "architecture.mmd").write_text("graph", encoding="utf-8")
        self.config = {"reviews": [{"id": "threat-model", "inputs": ["docs/*.mmd"],
                                    "record": "reviews/threat-model.json", "max_age_days": 90}]}

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def record(self, **fields: object) -> None:
        digest, _ = review_freshness.inputs_digest(self.root, ["docs/*.mmd"])
        path = self.root / "reviews" / "threat-model.json"
        path.parent.mkdir(exist_ok=True)
        path.write_text(json.dumps({"inputs_sha256": digest, "reviewed_on": "2026-11-01"} | fields), encoding="utf-8")

    def reasons(self) -> list[str]:
        return review_freshness.evaluate(self.root, self.config, self.TODAY)["reviews"][0]["due_reasons"]

    def test_each_reason_a_review_is_due(self) -> None:
        self.assertEqual(self.reasons(), ["never_recorded"])
        self.record()
        self.assertEqual(self.reasons(), [])
        self.record(reviewed_on="2026-01-01")
        self.assertEqual(self.reasons(), ["review_expired"])
        self.record(reviewed_on="2026-12-31")
        self.assertEqual(self.reasons(), ["invalid_review_date"])  # a review dated in the future proves nothing
        self.record(reviewed_on="last week")
        self.assertEqual(self.reasons(), ["invalid_review_date"])
        self.record(inputs_sha256="0" * 64)
        self.assertEqual(self.reasons(), ["inputs_changed_since_review"])
        (self.root / "reviews" / "threat-model.json").write_text("{broken", encoding="utf-8")
        self.assertEqual(self.reasons(), ["record_malformed"])

    def test_the_command_line_writes_evidence_and_ci_outputs(self) -> None:
        self.record()
        self.config["reviews"].append({"id": "ai-pentest", "inputs": ["api/*.py"], "record": "reviews/pentest.json"})
        config, out, ci = self.root / "reviews.json", self.root / "out" / "fresh.json", self.root / "ci.txt"
        config.write_text(json.dumps(self.config), encoding="utf-8")
        with contextlib.redirect_stderr(io.StringIO()) as printed:
            code = review_freshness.main(["--root", str(self.root), "--config", str(config), "--out", str(out),
                                          "--ci-output", str(ci), "--today", self.TODAY.isoformat()])
        self.assertEqual(code, 0)
        self.assertEqual(ci.read_text(encoding="utf-8"), "threat_model_due=false\nai_pentest_due=true\n")
        self.assertEqual([r["due"] for r in json.loads(out.read_text(encoding="utf-8"))["reviews"]], [False, True])
        self.assertIn("DUE: never_recorded", printed.getvalue())


if __name__ == "__main__":
    unittest.main()
