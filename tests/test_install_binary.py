# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""Pinned binary installer: nothing is installed unless the checksum matches."""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / "tools"))

import install_binary  # noqa: E402


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class InstallBinaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.payload = b"#!/bin/sh\necho fake\n"
        self.config = self.dir / "tools.json"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def install(self, sha: str) -> int:
        self.config.write_text(json.dumps({"tools": {"fake": {"version": "1", "assets": {
            install_binary.platform_key(): {"url": "https://example.invalid/fake", "sha256": sha}}}}}))
        with mock.patch.object(install_binary.urllib.request, "urlopen", return_value=FakeResponse(self.payload)), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return install_binary.main(["fake", "--dest", str(self.dir / "bin"), "--config", str(self.config)])

    def test_matching_checksum_installs_an_executable(self) -> None:
        self.assertEqual(self.install(hashlib.sha256(self.payload).hexdigest()), 0)
        target = self.dir / "bin" / "fake"
        self.assertEqual(target.read_bytes(), self.payload)
        self.assertTrue(target.stat().st_mode & 0o111)

    def test_checksum_mismatch_installs_nothing(self) -> None:
        self.assertEqual(self.install("0" * 64), 2)
        self.assertFalse((self.dir / "bin" / "fake").exists())

    def test_kit_pins_osv_for_linux_runners(self) -> None:
        spec = json.loads((KIT / "config" / "binary-tools.json").read_text())["tools"]["osv-scanner"]
        asset = spec["assets"]["linux-x86_64"]
        self.assertIn(f"/v{spec['version']}/", asset["url"])
        self.assertRegex(asset["sha256"], r"^[0-9a-f]{64}$")


if __name__ == "__main__":
    unittest.main()
