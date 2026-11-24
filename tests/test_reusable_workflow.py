# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""F: the reusable GitHub workflow pins everything and refuses a kit reference that can move."""
from __future__ import annotations

import re
import unittest
from pathlib import Path

import yaml

KIT = Path(__file__).resolve().parents[1]
WORKFLOW = KIT / "adapters" / "github" / "ai-secure-pipeline.yml"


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


if __name__ == "__main__":
    unittest.main()
