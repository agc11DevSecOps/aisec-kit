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

    def test_gate_binaries_are_pinned_for_every_supported_platform(self) -> None:
        tools = json.loads((KIT / "config" / "binary-tools.json").read_text())["tools"]
        expected = {"opengrep": {"linux-x86_64", "linux-aarch64", "darwin-aarch64", "darwin-x86_64"},
                    "osv-scanner": {"linux-x86_64", "linux-aarch64", "darwin-aarch64", "darwin-x86_64"},
                    # agentgateway 1.7.0 publishes no Intel macOS build; G15 runs where the agents run.
                    "agentgateway": {"linux-x86_64", "linux-aarch64", "darwin-aarch64"}}
        for tool, platforms in expected.items():
            self.assertEqual(set(tools[tool]["assets"]), platforms, tool)
            for asset in tools[tool]["assets"].values():
                self.assertTrue(asset["url"].startswith("https://github.com/"), asset["url"])
                self.assertIn(f"/v{tools[tool]['version']}/", asset["url"])
                self.assertRegex(asset["sha256"], r"^[0-9a-f]{64}$")
        shas = [a["sha256"] for t in tools.values() for a in t["assets"].values()]
        self.assertEqual(len(shas), len(set(shas)), "two platforms share a checksum: a copy-paste slip")

    def test_platform_keys_match_the_pins(self) -> None:
        cases = {("Linux", "x86_64"): "linux-x86_64", ("Linux", "aarch64"): "linux-aarch64",
                 ("Darwin", "arm64"): "darwin-aarch64", ("Darwin", "x86_64"): "darwin-x86_64",
                 ("Linux", "AMD64"): "linux-x86_64"}
        for (system, machine), key in cases.items():
            with mock.patch.object(install_binary.platform, "system", return_value=system), \
                    mock.patch.object(install_binary.platform, "machine", return_value=machine):
                self.assertEqual(install_binary.platform_key(), key)


if __name__ == "__main__":
    unittest.main()
