# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""The files a standalone kit repository needs at its root: license, notices, CI and self-checks."""
from __future__ import annotations

import hashlib
import json
import re
import sys
import unittest
from pathlib import Path

import yaml

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / "tools"))

from export_kit import PACKAGING as LAYOUT  # noqa: E402


def packaged(src: str) -> Path:
    """packaging/<src> where the kit is developed; its place at the root once exported."""
    return KIT / src if (KIT / "packaging").is_dir() else KIT / LAYOUT[src]

# Hash of the Apache License 2.0 text published at https://www.apache.org/licenses/LICENSE-2.0.txt
PINNED = {"apache_2_license_sha256": "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"}


class PackagingTests(unittest.TestCase):
    def test_every_own_file_carries_the_copyright_and_license_header(self) -> None:
        import spdx_headers
        missing = [p.relative_to(KIT).as_posix() for p in spdx_headers.own_files(KIT)
                   if not spdx_headers.has_header(p.read_text(encoding="utf-8"))]
        self.assertEqual(missing, [], "run: python3 tools/spdx_headers.py --apply")

    def test_third_party_files_never_get_our_header(self) -> None:
        import spdx_headers
        for rel in ("services/aisec_guard/aisec_guard/ext_mcp_pb2.py", "services/aisec_guard/aisec_guard/ext_mcp_pb2_grpc.py"):
            self.assertNotIn("Neocupsec", (KIT / rel).read_text(encoding="utf-8"))
        self.assertFalse([p for p in spdx_headers.own_files(KIT) if "rules/sast/gitlab" in p.as_posix()])

    def test_notice_names_the_holder_and_the_trade_name(self) -> None:
        notice = packaged("packaging/NOTICE").read_text(encoding="utf-8")
        self.assertIn("Copyright 2026 Alberto Galán", notice)
        self.assertIn("Neocupsec", notice)

    def test_license_is_the_unmodified_apache_2_text(self) -> None:
        self.assertEqual(hashlib.sha256(packaged("packaging/LICENSE").read_bytes()).hexdigest(), PINNED["apache_2_license_sha256"])

    def test_notice_credits_every_vendored_third_party_part(self) -> None:
        notice = packaged("packaging/NOTICE").read_text(encoding="utf-8")
        for needle in ("rules/sast/gitlab/", "MIT License", "rules/sast/gitlab/LICENSE",
                       "ext_mcp.proto", "agentgateway", "Apache License 2.0", "Prompt Guard"):
            self.assertIn(needle, notice)
        self.assertTrue((KIT / "services" / "aisec_guard" / "proto" / "SOURCE.json").is_file())

    def test_security_reports_go_through_github_only(self) -> None:
        text = packaged("packaging/SECURITY.md").read_text(encoding="utf-8")
        self.assertIn("Alberto Galán (Neocupsec)", text)
        self.assertIn("GitHub only", text)
        self.assertNotRegex(text, r"[\w.+-]+@[\w-]+\.[\w.]+")  # no email address

    def test_readme_points_at_docs_that_exist(self) -> None:
        text = (KIT / "README.md").read_text(encoding="utf-8")
        for doc in re.findall(r"docs/[A-Z]+\.md", text):
            self.assertTrue((KIT / doc).is_file(), doc)
        self.assertTrue({"docs/QUICKSTART.md", "docs/ARCHITECTURE.md", "docs/INVENTORY.md", "docs/REQUIREMENTS.md"} <= set(re.findall(r"docs/[A-Z]+\.md", text)))

    def test_contributing_requires_dco_and_ci_enforces_it(self) -> None:
        self.assertIn("git commit -s", packaged("packaging/CONTRIBUTING.md").read_text(encoding="utf-8"))
        ci = yaml.safe_load(packaged("packaging/github/workflows/ci.yml").read_text(encoding="utf-8"))
        self.assertIn("Signed-off-by", ci["jobs"]["dco"]["steps"][-1]["run"])
        self.assertEqual(ci["permissions"], {"contents": "read"})

    def test_ci_runs_the_kit_on_itself_through_the_reusable_workflow(self) -> None:
        ci = yaml.safe_load(packaged("packaging/github/workflows/ci.yml").read_text(encoding="utf-8"))
        gates = ci["jobs"]["gates"]
        self.assertEqual(gates["uses"], "$/.github/workflows/aisec-kit.yml")
        self.assertEqual(gates["with"]["kit_path"], ".")
        self.assertIn("unittest discover -s tests", ci["jobs"]["tests"]["steps"][-1]["run"])

    def test_every_test_suite_of_the_kit_runs_in_ci(self) -> None:
        # Each folder that holds tests has a CI job that runs it; a suite nobody runs is a
        # claim nobody checks (aisec-guard's tests ran by hand only until PR #32).
        ci = yaml.safe_load(packaged("packaging/github/workflows/ci.yml").read_text(encoding="utf-8"))
        runs = {}
        for job in ci["jobs"].values():
            for step in job.get("steps", []):
                if "unittest discover" in step.get("run", ""):
                    runs[step.get("working-directory", ".")] = step["run"]
        suites = sorted({p.parent.parent.relative_to(KIT).as_posix() for p in KIT.rglob("tests/test_*.py")
                         if "node_modules" not in p.parts})
        self.assertEqual(sorted(runs), suites)
        guard = runs["services/aisec_guard"]
        self.assertIn("--require-hashes -r requirements-guard-lock.txt", guard)
        self.assertIn("install_binary.py agentgateway", guard)  # the end-to-end test runs, never skips
        job = next(j for j in ci["jobs"].values() if any(s.get("working-directory") == "services/aisec_guard"
                                                       for s in j.get("steps", [])))
        step = next(s for s in job["steps"] if s.get("working-directory") == "services/aisec_guard")
        self.assertEqual(step["env"]["AISEC_E2E"], "1")

    def test_first_run_is_proven_on_every_supported_platform(self) -> None:
        ci = yaml.safe_load(packaged("packaging/github/workflows/ci.yml").read_text(encoding="utf-8"))
        job = ci["jobs"]["first-run"]
        self.assertEqual(set(job["strategy"]["matrix"]["os"]),
                         {"ubuntu-24.04", "ubuntu-24.04-arm", "macos-15", "macos-15-intel"})
        self.assertFalse(job["strategy"]["fail-fast"])
        self.assertEqual(job["if"], "github.event_name != 'pull_request'")
        runs = "\n".join(step.get("run", "") for step in job["steps"])
        self.assertIn("tools/bootstrap.py", runs)
        self.assertIn("unittest discover", runs)
        self.assertIn('[ "$status" -eq 1 ]', runs)  # the planted key must block, not merely run
        self.assertIn("workflow_dispatch", ci[True] if True in ci else ci["on"])

    def test_every_action_in_ci_is_pinned_by_sha(self) -> None:
        text = packaged("packaging/github/workflows/ci.yml").read_text(encoding="utf-8")
        refs = re.findall(r"(?m)^\s*(?:- )?uses:\s*([^\s#]+)", text)
        for ref in refs:
            if not ref.startswith("$/"):
                self.assertRegex(ref, r"^[\w.-]+/[\w.-]+@[0-9a-f]{40}$", ref)

    def test_self_check_declarations_point_at_files_that_exist(self) -> None:
        profiles = json.loads(packaged("packaging/aisec/profiles.json").read_text(encoding="utf-8"))
        self.assertEqual(profiles["profiles"], ["mcp-agent"])
        gateway = json.loads(packaged("packaging/aisec/mcp-gateway.json").read_text(encoding="utf-8"))
        for key in ("gateway_config", "guard_config"):
            self.assertTrue((KIT / gateway[key]).is_file(), gateway[key])
        manifest = json.loads(packaged("packaging/aisec/agents.manifest.json").read_text(encoding="utf-8"))
        self.assertTrue(manifest["agents"][0]["sessions"])


if __name__ == "__main__":
    unittest.main()
