# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""F: the reusable GitHub workflow pins everything and refuses a kit reference that can move."""
from __future__ import annotations

import re
import unittest
from pathlib import Path

import yaml

KIT = Path(__file__).resolve().parents[1]
# adapters/github/ where the kit is developed; .github/workflows/ once exported (tools/export_kit.py)
WORKFLOW = KIT / "adapters" / "github" / "ai-secure-pipeline.yml"
if not WORKFLOW.is_file():
    WORKFLOW = KIT / ".github" / "workflows" / "aisec-kit.yml"


class ReusableWorkflowTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = WORKFLOW.read_text(encoding="utf-8")
        self.flow = yaml.safe_load(self.text)
        self.on = self.flow.get("on", self.flow.get(True))  # PyYAML reads the key `on` as True

    def test_it_is_callable_with_the_kit_pinned(self) -> None:
        inputs = self.on["workflow_call"]["inputs"]
        self.assertTrue(inputs["kit_repository"]["required"])
        self.assertTrue(inputs["kit_ref"]["required"])
        self.assertEqual(inputs["kit_path"]["default"], ".")

    def test_private_kit_token_is_optional_and_not_persisted(self) -> None:
        self.assertFalse(self.on["workflow_call"]["secrets"]["kit_token"]["required"])
        self.assertEqual(self.text.count("token: ${{ secrets.kit_token || github.token }}"), 2)
        self.assertEqual(self.text.count("persist-credentials: false"), 4)

    def test_the_kit_ref_must_be_a_commit_sha(self) -> None:
        steps = self.flow["jobs"]["pr-gates"]["steps"]
        self.assertIn("Refuse", steps[0]["name"])
        self.assertIn("^[0-9a-f]{40}$", steps[0]["run"])

    def test_every_action_is_pinned_by_sha(self) -> None:
        uses = re.findall(r"(?m)^\s*(?:- )?uses:\s*([^\s#]+)", self.text)
        actions = [u for u in uses if not u.startswith("<")]
        self.assertTrue(actions)
        for ref in actions:
            self.assertRegex(ref, r"^[\w.-]+/[\w.-]+@[0-9a-f]{40}$", ref)

    def test_read_only_and_no_evaluation_on_pull_requests(self) -> None:
        self.assertEqual(self.flow["permissions"], {"contents": "read"})
        condition = self.flow["jobs"]["evaluation-gates"]["if"]
        self.assertIn("github.event_name != 'pull_request'", condition)
        self.assertIn("github.event_name != 'pull_request_target'", condition)

    def test_the_kit_is_moved_out_of_the_repository_under_test(self) -> None:
        names = [s.get("name", "") for s in self.flow["jobs"]["pr-gates"]["steps"]]
        self.assertLess(names.index("Move the kit out of the repository under test"),
                        names.index("Produce evidence and evaluate gates"))
        self.assertIn('mv .aisec-kit-src "$RUNNER_TEMP/aisec-kit"', self.text)


    def test_evaluation_runs_supply_chain_and_behaviour_in_locked_environments(self) -> None:
        steps = self.flow["jobs"]["evaluation-gates"]["steps"]
        runs = "\n".join(step.get("run", "") for step in steps)
        for lock in ("requirements-tools-lock.txt", "requirements-model-tools-lock.txt",
                     "requirements-agent-eval-lock.txt"):
            self.assertIn(f'"$KIT/{lock}"', runs)
        self.assertIn("--require-hashes", runs)
        self.assertIn("--stage supply_chain", runs)
        self.assertIn("--stage evaluation", runs)
        self.assertIn('--var "agent_python=$AGENT_VENV/bin/python"', runs)
        behaviour = next(s for s in steps if s["name"].startswith("Behaviour evaluation"))
        self.assertNotIn("if", behaviour)  # only after the supply chain passed

    def test_a_model_api_key_is_optional_and_reaches_the_evaluation_step_only(self) -> None:
        self.assertFalse(self.on["workflow_call"]["secrets"]["model_api_key"]["required"])
        holders = [step["name"] for job in self.flow["jobs"].values() for step in job["steps"]
                   if "secrets.model_api_key" in str(step.get("env", {}))]
        self.assertEqual(holders, ["Behaviour evaluation (G8 guardrails, G9 agent security)"])
        env = next(s for s in self.flow["jobs"]["evaluation-gates"]["steps"] if s["name"] == holders[0])["env"]
        self.assertEqual(env["AISEC_API_KEY"], "${{ secrets.model_api_key }}")


if __name__ == "__main__":
    unittest.main()
