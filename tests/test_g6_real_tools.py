# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""G6 with the real tools, not stand-ins: model-signing and ModelScan from
requirements-model-tools-lock.txt.

The other G6 tests replace the tools with small fakes to cover every exit path. These run
the pinned tools on a tiny synthetic model, the way a client's supply_chain stage does:

- a model signed with a fresh key verifies; one changed byte, or another key, does not;
- ModelScan passes a pickle that only holds data and flags one that would run a command
  when loaded (the pickle is written, never loaded);
- the gate engine reads ModelScan's real report.

The tools live in their own environment (they are heavy and only needed where models are
admitted). Point AISEC_MODEL_TOOLS at its bin folder; without it these tests are skipped,
and with AISEC_REQUIRE_MODEL_TOOLS=1 (CI) a missing tool is a failure, never a skip.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import pickle
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / "producers"))
sys.path.insert(0, str(KIT / "core"))

import gate_engine as ge  # noqa: E402
import model_scan  # noqa: E402
import model_verify  # noqa: E402

BIN = Path(os.environ.get("AISEC_MODEL_TOOLS", ""))
SIGNER, SCANNER, PYTHON = BIN / "model_signing", BIN / "modelscan", BIN / "python"
READY = bool(os.environ.get("AISEC_MODEL_TOOLS")) and SIGNER.is_file() and SCANNER.is_file()
REQUIRED = os.environ.get("AISEC_REQUIRE_MODEL_TOOLS") == "1"


class _RunsACommand:
    """Pickles into a call to os.system: what a poisoned model file does when it is loaded."""

    def __reduce__(self):
        return (os.system, ("echo pwned",))


def _quiet(function, *args):
    """Call a producer's main() without its output."""
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        return function(*args)


@unittest.skipUnless(READY or REQUIRED, "model tools not installed: set AISEC_MODEL_TOOLS to their bin folder")
class RealModelToolsTests(unittest.TestCase):
    """The pinned model-signing and ModelScan on a tiny synthetic model."""

    def setUp(self) -> None:
        if not READY:
            self.fail(f"AISEC_REQUIRE_MODEL_TOOLS=1 but model_signing/modelscan are not in {BIN!s}")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.model = self.dir / "model"
        self.model.mkdir()
        (self.model / "config.json").write_text('{"architectures": ["Tiny"]}\n', encoding="utf-8")
        (self.model / "weights.pkl").write_bytes(pickle.dumps({"layer": [0.1, 0.2, 0.3]}))

    def keypair(self, name: str) -> tuple[Path, Path]:
        """A fresh P-256 key pair (PEM), made with the cryptography package the signer brings."""
        private, public = self.dir / f"{name}.key", self.dir / f"{name}.pub.pem"
        script = (
            "import sys\n"
            "from cryptography.hazmat.primitives import serialization as s\n"
            "from cryptography.hazmat.primitives.asymmetric import ec\n"
            "k = ec.generate_private_key(ec.SECP256R1())\n"
            "open(sys.argv[1], 'wb').write(k.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption()))\n"
            "open(sys.argv[2], 'wb').write(k.public_key().public_bytes(s.Encoding.PEM, s.PublicFormat.SubjectPublicKeyInfo))\n")
        subprocess.run([str(PYTHON), "-I", "-c", script, str(private), str(public)], check=True)
        return private, public

    def sign(self, private: Path) -> Path:
        """Sign the model directory with the real signer."""
        signature = self.dir / "model.sig"
        subprocess.run([str(SIGNER), "sign", "key", str(self.model), "--private_key", str(private),
                        "--signature", str(signature)], check=True, capture_output=True)
        return signature

    def verify(self, signature: Path, public: Path) -> dict:
        """The record model_verify writes after running the real verifier."""
        out = self.dir / "record.json"
        code = _quiet(model_verify.main, ["--model-dir", str(self.model), "--signature", str(signature),
                                          "--public-key", str(public), "--out", str(out), "--tool", str(SIGNER)])
        self.assertEqual(code, 0)
        return json.loads(out.read_text(encoding="utf-8"))

    def scan(self) -> dict:
        """ModelScan's real report through the kit's producer."""
        out = self.dir / "modelscan.json"
        self.assertEqual(_quiet(model_scan.main, ["--model-dir", str(self.model), "--out", str(out),
                                                  "--tool", str(SCANNER)]), 0)
        return json.loads(out.read_text(encoding="utf-8"))

    def test_a_signed_model_verifies(self) -> None:
        private, public = self.keypair("owner")
        self.assertEqual(self.verify(self.sign(private), public)["exit_status"], 0)

    def test_one_changed_byte_fails_verification(self) -> None:
        private, public = self.keypair("owner")
        signature = self.sign(private)
        weights = self.model / "weights.pkl"
        data = bytearray(weights.read_bytes())
        data[-2] ^= 0x01
        weights.write_bytes(bytes(data))
        self.assertNotEqual(self.verify(signature, public)["exit_status"], 0)

    def test_another_key_fails_verification(self) -> None:
        private, _ = self.keypair("owner")
        _, stranger = self.keypair("stranger")
        self.assertNotEqual(self.verify(self.sign(private), stranger)["exit_status"], 0)

    def test_a_data_only_pickle_passes_the_scan(self) -> None:
        self.assertEqual(ge.parse_modelscan(self.scan(), {}), [])

    def test_a_pickle_that_runs_a_command_is_flagged(self) -> None:
        (self.model / "weights.pkl").write_bytes(pickle.dumps(_RunsACommand()))  # written, never loaded
        issues = ge.parse_modelscan(self.scan(), {})
        self.assertTrue(issues)
        self.assertIn(issues[0].severity, ("CRITICAL", "HIGH"))
        self.assertIn("weights.pkl", issues[0].location)


if __name__ == "__main__":
    unittest.main()
