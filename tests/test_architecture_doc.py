# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""docs/ARCHITECTURE.md must say what the configuration says: ports, endpoints and network steps."""
from __future__ import annotations

import json
import unittest
from pathlib import Path

import yaml

KIT = Path(__file__).resolve().parents[1]
DOC = (KIT / "docs" / "ARCHITECTURE.md").read_text(encoding="utf-8")


class ArchitectureDocTests(unittest.TestCase):
    def test_gateway_and_guard_endpoints_match_their_configs(self) -> None:
        gateway = yaml.safe_load((KIT / "services/aisec_guard/demo/agentgateway.yaml").read_text(encoding="utf-8"))
        for key in ("adminAddr", "statsAddr", "readinessAddr"):
            self.assertIn(gateway["config"][key], DOC, key)
        self.assertIn(f":{gateway['mcp']['port']}", DOC)
        guard = json.loads((KIT / "services/aisec_guard/guard.example.json").read_text(encoding="utf-8"))
        self.assertIn(guard["listen"], DOC)
        self.assertIn(guard["intent_model"]["base_url"].removeprefix("http://"), DOC)

    def test_every_pinned_binary_is_in_the_network_flows(self) -> None:
        tools = json.loads((KIT / "config/binary-tools.json").read_text(encoding="utf-8"))["tools"]
        names = {"osv-scanner": "OSV-Scanner", "opengrep": "Opengrep", "agentgateway": "agentgateway"}
        for tool in tools:
            self.assertIn(names.get(tool, tool), DOC, tool)

    def test_steps_that_reach_the_network_are_documented(self) -> None:
        steps = {s["id"]: s for s in json.loads((KIT / "config/aisec.config.json").read_text(encoding="utf-8"))["steps"]}
        self.assertIn("--offline", steps["pipeline-zizmor"]["argv"])
        self.assertIn("zizmor runs `--offline`", DOC)
        self.assertIn("api.osv.dev", DOC)       # deps-osv
        self.assertIn("PyPI advisory", DOC)     # deps-pip-audit
        self.assertIn("{sast_rules}", steps["sast-opengrep"]["argv"])
        self.assertIn("no rule registry is", DOC)

    def test_names_the_holder(self) -> None:
        self.assertIn("Alberto Galán · Neocupsec", DOC)


if __name__ == "__main__":
    unittest.main()
