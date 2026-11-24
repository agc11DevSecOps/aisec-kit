# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""Live signature verification for G6: the record comes from running the verifier."""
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
import model_verify  # noqa: E402

FAKE = "#!{python}\nimport os, sys\nsys.exit(int(os.environ.get('FAKE_VERIFY_EXIT', '0')))\n"


class ModelVerifyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        d = Path(self.tmp.name)
        self.model = d / "model"
        self.model.mkdir()
        (self.model / "config.json").write_text("{}")
        (self.model / "model.safetensors").write_bytes(b"\x00" * 64)
        self.sig = d / "model.sig"
        self.sig.write_text("sig")
        self.pub = d / "pub.pem"
        self.pub.write_text("-----BEGIN PUBLIC KEY-----\nx\n-----END PUBLIC KEY-----\n")
        self.tool = d / "model_signing"
        self.tool.write_text(FAKE.format(python=sys.executable))
        self.tool.chmod(self.tool.stat().st_mode | stat.S_IEXEC)
        self.out = d / "rec.json"

    def tearDown(self) -> None:
        os.environ.pop("FAKE_VERIFY_EXIT", None)
        self.tmp.cleanup()

    def run_verify(self, exit_code: int) -> int:
        os.environ["FAKE_VERIFY_EXIT"] = str(exit_code)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return model_verify.main(["--model-dir", str(self.model), "--signature", str(self.sig),
                                      "--public-key", str(self.pub), "--out", str(self.out), "--tool", str(self.tool)])

    def test_verified_record_matches_what_admission_checks(self) -> None:
        self.assertEqual(self.run_verify(0), 0)
        record = json.loads(self.out.read_text())
        policy = {"signer": {"identity": model_verify.key_identity(self.pub), "issuer": "local-key"}}
        digest = mp.manifest_digest(mp.hash_model_dir(self.model))
        self.assertEqual(mp.check_signature(record, policy, digest), [])

    def test_failed_verification_is_recorded_and_denied(self) -> None:
        self.assertEqual(self.run_verify(1), 0)
        record = json.loads(self.out.read_text())
        policy = {"signer": {"identity": model_verify.key_identity(self.pub), "issuer": "local-key"}}
        digest = mp.manifest_digest(mp.hash_model_dir(self.model))
        self.assertIn("signature_invalid", mp.check_signature(record, policy, digest))

    def test_tool_error_or_symlink_writes_no_record(self) -> None:
        self.assertEqual(self.run_verify(3), 2)
        self.assertFalse(self.out.exists())
        (self.model / "link").symlink_to(self.model / "config.json")
        self.assertEqual(self.run_verify(0), 2)
        self.assertFalse(self.out.exists())


if __name__ == "__main__":
    unittest.main()
