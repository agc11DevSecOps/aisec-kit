# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""Environment drift: an installed venv compared with its lockfile."""
from __future__ import annotations

import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / "producers"))

import env_drift  # noqa: E402

LOCK = "transformers==5.23.0 \\\n    --hash=sha256:aa\nCertifi==2026.10.18\nfilelock==4.2.11\nsetuptools==84.2.1\n"


class EnvDriftTests(unittest.TestCase):
    def run_check(self, env: dict[str, str], conflicts: list[str]) -> tuple[int, str]:
        return self.run_check_with_lock(LOCK, env, conflicts)

    def run_check_with_lock(self, text: str, env: dict[str, str], conflicts: list[str]) -> tuple[int, str]:
        with tempfile.TemporaryDirectory() as tmp:
            lock = Path(tmp) / "requirements-lock.txt"
            lock.write_text(text)
            out = io.StringIO()
            with mock.patch.object(env_drift, "installed", return_value=env), \
                    mock.patch.object(env_drift, "pip_check", return_value=conflicts), \
                    contextlib.redirect_stdout(out):
                code = env_drift.main(["--python", "python", "--lock", str(lock)])
        return code, out.getvalue()

    def test_in_sync_ignores_bootstrap_packages_and_name_spelling(self) -> None:
        code, _ = self.run_check({"transformers": "5.23.0", "certifi": "2026.10.18", "filelock": "4.2.11",
                                  "pip": "25.3", "setuptools": "80"}, [])
        self.assertEqual(code, 0)

    def test_old_venv_is_reported(self) -> None:
        # The 2026-11-17 case: a venv that predates the requirements change.
        code, out = self.run_check({"transformers": "4.53.2", "certifi": "2026.10.18", "torch": "2.13.0"}, [])
        self.assertEqual(code, 1)
        self.assertIn("transformers: installed 4.53.2, lock 5.23.0", out)
        self.assertIn("missing    filelock 4.2.11", out)
        self.assertIn("extra      torch", out)

    def test_url_pinned_model_is_compared_by_presence(self) -> None:
        # 2026-11-18: spaCy models installed by URL were invisible to an ==-only comparison,
        # `uv pip sync` removed them and Presidio downloaded ~1 GB at the first request.
        lock_extra = "en-core-web-lg @ https://github.com/explosion/x.whl \\\n    --hash=sha256:" + "b" * 64 + "\n"
        base = {"transformers": "5.23.0", "certifi": "2026.10.18", "filelock": "4.2.11"}
        code, out = self.run_check_with_lock(LOCK + lock_extra, base, [])
        self.assertEqual(code, 1)
        self.assertIn("missing    en-core-web-lg", out)
        code, _ = self.run_check_with_lock(LOCK + lock_extra, {**base, "en-core-web-lg": "3.8.0"}, [])
        self.assertEqual(code, 0)

    def test_pip_check_conflict_is_drift(self) -> None:
        env = {"transformers": "5.23.0", "certifi": "2026.10.18", "filelock": "4.2.11"}
        code, out = self.run_check(env, ["presidio-analyzer 2.2.366 has requirement spacy<3.9, but you have spacy 3.9.1."])
        self.assertEqual(code, 1)
        self.assertIn("conflict", out)


if __name__ == "__main__":
    unittest.main()
