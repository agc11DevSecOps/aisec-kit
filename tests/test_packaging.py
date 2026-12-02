# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""The files a standalone kit repository needs at its root: license, notices, CI and self-checks."""
from __future__ import annotations

import hashlib
import json
import contextlib
import io
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / "tools"))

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
        notice = (KIT / "NOTICE").read_text(encoding="utf-8")
        self.assertIn("Copyright 2026 Alberto Galán", notice)
        self.assertIn("Neocupsec", notice)

    def test_license_is_the_unmodified_apache_2_text(self) -> None:
        self.assertEqual(hashlib.sha256((KIT / "LICENSE").read_bytes()).hexdigest(), PINNED["apache_2_license_sha256"])

    def test_notice_credits_every_vendored_third_party_part(self) -> None:
        notice = (KIT / "NOTICE").read_text(encoding="utf-8")
        for needle in ("rules/sast/gitlab/", "MIT License", "rules/sast/gitlab/LICENSE",
                       "ext_mcp.proto", "agentgateway", "Apache License 2.0", "Prompt Guard"):
            self.assertIn(needle, notice)
        self.assertTrue((KIT / "services" / "aisec_guard" / "proto" / "SOURCE.json").is_file())

    def test_security_reports_go_through_github_only(self) -> None:
        text = (KIT / "SECURITY.md").read_text(encoding="utf-8")
        self.assertIn("Alberto Galán (Neocupsec)", text)
        self.assertIn("GitHub only", text)
        self.assertNotRegex(text, r"[\w.+-]+@[\w-]+\.[\w.]+")  # no email address

    def test_readme_points_at_docs_that_exist(self) -> None:
        text = (KIT / "README.md").read_text(encoding="utf-8")
        for doc in re.findall(r"docs/[A-Z]+\.md", text):
            self.assertTrue((KIT / doc).is_file(), doc)
        self.assertTrue({"docs/QUICKSTART.md", "docs/ARCHITECTURE.md", "docs/INVENTORY.md", "docs/REQUIREMENTS.md"} <= set(re.findall(r"docs/[A-Z]+\.md", text)))

    def test_contributing_requires_dco_and_ci_enforces_it(self) -> None:
        self.assertIn("git commit -s", (KIT / "CONTRIBUTING.md").read_text(encoding="utf-8"))
        ci = yaml.safe_load((KIT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
        self.assertIn("Signed-off-by", ci["jobs"]["dco"]["steps"][-1]["run"])
        self.assertEqual(ci["permissions"], {"contents": "read"})

    def test_pull_requests_scan_their_changes_and_other_events_the_whole_repository(self) -> None:
        flow = yaml.safe_load((KIT / ".github/workflows/aisec-kit.yml").read_text(encoding="utf-8"))
        job = flow["jobs"]["pr-gates"]
        checkout = next(s for s in job["steps"] if s.get("name") == "Check out the repository under test")
        self.assertEqual(checkout["with"]["fetch-depth"], 2)  # HEAD^1 of the merge commit is the base
        run = next(s for s in job["steps"] if s.get("name") == "Produce evidence and evaluate gates")["run"]
        self.assertIn('changed_since=HEAD^1', run)
        self.assertIn("secrets_timeout=", run)
        self.assertIn("pull_request", job["timeout-minutes"])
    def test_ci_runs_the_client_path_on_a_cpu_model(self) -> None:
        # A client without a GPU: G8 against a tiny model must reach a verdict on real evidence.
        ci = yaml.safe_load((KIT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
        job = ci["jobs"]["cpu-model-client-path"]
        image = job["services"]["ollama"]["image"]
        self.assertRegex(image, r"^ollama/ollama@sha256:[0-9a-f]{64}$")  # pinned, never a tag
        self.assertEqual(job["services"]["ollama"]["ports"], ["127.0.0.1:11434:11434"])  # loopback only
        self.assertIn("tools/check_client_path.py", job["steps"][-1]["run"])

    def test_check_client_path_accepts_a_verdict_and_refuses_missing_evidence(self) -> None:
        sys.path.insert(0, str(KIT / "tools"))
        import check_client_path
        report = {"gates": [{"gate_id": "G8", "status": "fail"}, {"gate_id": "G9", "status": "missing_evidence"}]}
        self.assertEqual(check_client_path.unjudged(report, ["G8"]), [])
        self.assertEqual(check_client_path.unjudged(report, ["G9", "G10"]),
                         ["G9: missing_evidence", "G10: not in the report"])

    def test_dependabot_updates_the_pinned_actions_and_the_kit_checks_its_locks_weekly(self) -> None:
        bot = yaml.safe_load((KIT / ".github/dependabot.yml").read_text(encoding="utf-8"))
        actions = next(u for u in bot["updates"] if u["package-ecosystem"] == "github-actions")
        self.assertGreaterEqual(actions["cooldown"]["default-days"], 7)
        ci = yaml.safe_load((KIT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
        self.assertTrue(ci[True]["schedule"])  # PyYAML reads the `on:` key as True

    def test_ci_runs_g6_with_the_real_model_tools(self) -> None:
        # Elsewhere test_g6_real_tools is skipped; in CI a missing tool must fail, never skip.
        ci = yaml.safe_load((KIT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
        step = ci["jobs"]["model-tools-tests"]["steps"][-1]
        self.assertEqual(step["env"]["AISEC_REQUIRE_MODEL_TOOLS"], "1")
        self.assertIn("--require-hashes -r requirements-model-tools-lock.txt", step["run"])
        self.assertIn("tests.test_g6_real_tools", step["run"])

    def test_ci_runs_the_kit_on_itself_through_the_reusable_workflow(self) -> None:
        ci = yaml.safe_load((KIT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
        gates = ci["jobs"]["gates"]
        self.assertEqual(gates["uses"], "$/.github/workflows/aisec-kit.yml")
        self.assertEqual(gates["with"]["kit_path"], ".")
        runs = [step.get("run", "") for step in ci["jobs"]["tests"]["steps"]]
        self.assertTrue(any("unittest discover -s tests" in run for run in runs))

    def test_ci_keeps_the_code_quality_targets(self) -> None:
        # Every target in tools/quality.py is met; --enforce makes a change that lowers one fail.
        ci = yaml.safe_load((KIT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
        runs = [step.get("run", "") for step in ci["jobs"]["tests"]["steps"]]
        self.assertTrue(any("tools/quality.py --enforce" in run for run in runs))
        self.assertTrue(any("requirements-dev-lock.txt" in run for run in runs))

    def test_every_test_suite_of_the_kit_runs_in_ci(self) -> None:
        # Each folder that holds tests has a CI job that runs it; a suite nobody runs is a
        # claim nobody checks (aisec-guard's tests ran by hand only until PR #32).
        ci = yaml.safe_load((KIT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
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
        ci = yaml.safe_load((KIT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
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
        text = (KIT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        refs = re.findall(r"(?m)^\s*(?:- )?uses:\s*([^\s#]+)", text)
        for ref in refs:
            if not ref.startswith("$/"):
                self.assertRegex(ref, r"^[\w.-]+/[\w.-]+@[0-9a-f]{40}$", ref)

    def test_self_check_declarations_point_at_files_that_exist(self) -> None:
        profiles = json.loads((KIT / ".aisec/profiles.json").read_text(encoding="utf-8"))
        self.assertEqual(profiles["profiles"], ["mcp-agent"])
        gateway = json.loads((KIT / ".aisec/mcp-gateway.json").read_text(encoding="utf-8"))
        for key in ("gateway_config", "guard_config"):
            self.assertTrue((KIT / gateway[key]).is_file(), gateway[key])
        manifest = json.loads((KIT / ".aisec/agents.manifest.json").read_text(encoding="utf-8"))
        self.assertTrue(manifest["agents"][0]["sessions"])


class SpdxToolTests(unittest.TestCase):
    """tools/spdx_headers.py on a small tree: what it finds, what it adds and what it never touches."""

    def setUp(self) -> None:
        import spdx_headers
        self.tool = spdx_headers
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        files = {"a.py": "print(1)\n", "b.sh": "#!/bin/sh\necho hi\n", "ok.py": "\n".join(spdx_headers.HEADER) + "\nx = 1\n",
                 "rules/sast/gitlab/r.yml": "rules: []\n", "m_pb2.py": "x = 1\n", "reports/out.py": "x = 1\n",
                 "notes.txt": "not code\n"}
        for rel, text in files.items():
            (self.root / rel).parent.mkdir(parents=True, exist_ok=True)
            (self.root / rel).write_text(text, encoding="utf-8")

    def run_tool(self, mode: str) -> tuple[int, str]:
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            code = self.tool.main([mode, "--root", str(self.root)])
        return code, err.getvalue()

    def test_check_lists_only_own_files_without_the_header(self) -> None:
        code, err = self.run_tool("--check")
        self.assertEqual(code, 1)
        self.assertEqual(sorted(line.rsplit(" ", 1)[-1] for line in err.splitlines()), ["a.py", "b.sh"])

    def test_apply_adds_the_header_after_a_shebang_and_leaves_third_party_alone(self) -> None:
        self.assertEqual(self.run_tool("--apply")[0], 0)
        script = (self.root / "b.sh").read_text(encoding="utf-8").splitlines()
        self.assertEqual(script[0], "#!/bin/sh")
        self.assertEqual(script[1:3], self.tool.HEADER)
        self.assertEqual((self.root / "m_pb2.py").read_text(encoding="utf-8"), "x = 1\n")
        self.assertEqual((self.root / "rules/sast/gitlab/r.yml").read_text(encoding="utf-8"), "rules: []\n")
        self.assertEqual(self.run_tool("--check"), (0, ""))


class VersionTests(unittest.TestCase):
    """One version, from the VERSION file: in every report, on the command line and in aisec-guard."""

    def test_the_version_is_semantic_and_aisec_guard_carries_the_same(self) -> None:
        version = (KIT / "VERSION").read_text(encoding="utf-8").strip()
        self.assertRegex(version, r"^\d+\.\d+\.\d+$")
        server = (KIT / "services/aisec_guard/aisec_guard/server.py").read_text(encoding="utf-8")
        self.assertIn(f'VERSION = "{version}"', server)

    def test_reports_and_the_command_line_say_which_kit_ran(self) -> None:
        version = (KIT / "VERSION").read_text(encoding="utf-8").strip()
        run = subprocess.run([sys.executable, str(KIT / "aisec.py"), "--version"], capture_output=True, text=True)
        self.assertEqual(run.stdout.strip(), f"aisec-kit {version}")
        sys.path.insert(0, str(KIT / "core"))
        import gate_engine
        self.assertIn(f"(aisec-kit {version}, policy p1)", gate_engine.render_markdown([], "p1", version))
        self.assertIn("(policy p1)", gate_engine.render_markdown([], "p1"))


if __name__ == "__main__":
    unittest.main()
