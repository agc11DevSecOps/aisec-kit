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

    def test_platform_table_matches_the_first_run_matrix(self) -> None:
        # packaging/github/... where the kit is developed; .github/... once exported (tools/export_kit.py)
        ci_path = KIT / "packaging/github/workflows/ci.yml"
        if not ci_path.is_file():
            ci_path = KIT / ".github/workflows/ci.yml"
        ci = yaml.safe_load(ci_path.read_text(encoding="utf-8"))
        for label in ci["jobs"]["first-run"]["strategy"]["matrix"]["os"]:
            self.assertIn(f"CI (`{label}`)", DOC, label)

    def test_mcp_client_configs_listed_are_the_ones_g12_reads(self) -> None:
        import sys
        sys.path.insert(0, str(KIT / "producers"))
        import mcp_guard
        for name in mcp_guard.CONFIG_NAMES | {".cursor/mcp.json", ".vscode/mcp.json"}:
            self.assertIn(f"`{name}`", DOC, name)

    def test_the_product_needs_no_particular_machine(self) -> None:
        product, _, reference = DOC.partition("## 13. Reference deployment")
        self.assertTrue(reference, "the reference deployment section is missing")
        for lab_only in ("ghrunner", "qwen3", "85 °C", "OpenCode", "clock"):
            self.assertNotIn(lab_only, product, lab_only)
            self.assertIn(lab_only, reference, lab_only)
        self.assertIn("GPU optional", product)

    def test_every_gate_of_the_policy_is_in_its_stage(self) -> None:
        policy = json.loads((KIT / "policy/ai-security-gates.v2.json").read_text(encoding="utf-8"))
        rows = {line.split("|")[1].strip().strip("`"): line for line in DOC.splitlines()
                if line.startswith("| `") and line.count("|") == 4}
        for gate in policy["gates"]:
            number = gate["id"].split("-")[0]
            self.assertIn(gate["stage"], rows, gate["id"])
            self.assertRegex(rows[gate["stage"]], rf"\b{number}\b", gate["id"])

    def test_names_the_holder(self) -> None:
        self.assertIn("Alberto Galán · Neocupsec", DOC)


if __name__ == "__main__":
    unittest.main()
