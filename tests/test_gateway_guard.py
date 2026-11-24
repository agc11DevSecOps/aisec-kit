# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""G15: the gateway with aisec-guard is declared, configured fail-closed, and the only MCP path."""
from __future__ import annotations

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / "producers"))

import gateway_guard  # noqa: E402

DEMO = KIT / "services" / "aisec_guard"
GATEWAY_URL = "http://127.0.0.1:3000/mcp"


class GatewayGuardTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "deploy").mkdir()
        (self.root / ".aisec").mkdir()
        shutil.copy(DEMO / "demo" / "agentgateway.yaml", self.root / "deploy" / "agentgateway.yaml")
        shutil.copy(DEMO / "guard.example.json", self.root / "deploy" / "guard.json")
        self.manifest = {"gateway_config": "deploy/agentgateway.yaml", "guard_config": "deploy/guard.json",
                         "gateway_url": GATEWAY_URL, "bypass_allowed": []}
        self.write_manifest()
        self.client({"bank": {"type": "http", "url": GATEWAY_URL}})

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def write_manifest(self) -> None:
        (self.root / ".aisec" / "mcp-gateway.json").write_text(json.dumps(self.manifest), encoding="utf-8")

    def client(self, servers: dict) -> None:
        (self.root / ".mcp.json").write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")

    def edit_gateway(self, old: str, new: str) -> None:
        path = self.root / "deploy" / "agentgateway.yaml"
        text = path.read_text(encoding="utf-8")
        self.assertIn(old, text)
        path.write_text(text.replace(old, new), encoding="utf-8")

    def blocking(self) -> set[str]:
        report = gateway_guard.scan(self.root, self.root / ".aisec" / "mcp-gateway.json")
        return {f["rule"] for f in report["findings"] if f["severity"] in ("HIGH", "CRITICAL")}

    def test_demo_setup_passes(self) -> None:
        self.assertEqual(self.blocking(), set())

    def test_missing_declaration_blocks(self) -> None:
        (self.root / ".aisec" / "mcp-gateway.json").unlink()
        self.assertEqual(self.blocking(), {"no-gateway-declared"})

    def test_gateway_without_guardrail_is_critical(self) -> None:
        self.edit_gateway("    mcpGuardrails:", "    notGuardrails:")
        self.assertIn("no-guard-processor", self.blocking())

    def test_fail_open_blocks(self) -> None:
        self.edit_gateway("failureMode: failClosed", "failureMode: failOpen")
        self.assertIn("guard-fails-open", self.blocking())

    def test_request_only_screening_blocks(self) -> None:
        self.edit_gateway('"tools/call": response', '"tools/call": request')
        self.assertIn("tool-results-not-screened", self.blocking())

    def test_processor_pointing_elsewhere_blocks(self) -> None:
        self.edit_gateway('host: "127.0.0.1:9001"', 'host: "127.0.0.1:9999"')
        self.assertIn("guard-address-mismatch", self.blocking())

    def test_session_key_in_config_blocks(self) -> None:
        self.edit_gateway("config:\n", "config:\n  session:\n    key: deadbeef\n")
        self.assertIn("session-key-in-config", self.blocking())

    def test_admin_beyond_loopback_blocks(self) -> None:
        self.edit_gateway('adminAddr: "127.0.0.1:15000"', 'adminAddr: "0.0.0.0:15000"')
        self.assertIn("gateway-endpoint-exposed", self.blocking())

    def test_agent_going_straight_to_a_server_blocks(self) -> None:
        self.client({"bank": {"command": "python3", "args": ["server.py"]}})
        self.assertIn("agent-bypasses-gateway", self.blocking())
        self.manifest["bypass_allowed"] = [{"name": "bank", "reason": "public, read-only"}]
        self.write_manifest()
        self.assertEqual(self.blocking(), set())

    def test_bypass_needs_a_reason(self) -> None:
        self.manifest["bypass_allowed"] = [{"name": "bank"}]
        self.write_manifest()
        self.assertIn("bypass-without-reason", self.blocking())

    def test_external_reviewer_model_needs_approval(self) -> None:
        guard = json.loads((self.root / "deploy" / "guard.json").read_text(encoding="utf-8"))
        guard["intent_model"]["base_url"] = "https://api.example.com/v1"
        (self.root / "deploy" / "guard.json").write_text(json.dumps(guard), encoding="utf-8")
        self.assertIn("tool-results-sent-to-external-model", self.blocking())
        self.manifest["external_intent_model"] = {"approved_by": "client DPO", "reason": "zero-retention contract"}
        self.write_manifest()
        self.assertEqual(self.blocking(), set())

    def test_full_form_route_policies_are_found(self) -> None:
        full = {"binds": [{"port": 3000, "listeners": [{"routes": [{
            "policies": {"mcpGuardrails": {"processors": [
                {"kind": "remote", "host": "127.0.0.1:9001", "failureMode": "failClosed",
                 "methods": {"tools/call": "response"}}]}},
            "backends": [{"mcp": {"targets": [{"name": "bank", "stdio": {"cmd": "python3"}}]}}]}]}]}],
            "config": {"adminAddr": "127.0.0.1:15000"}}
        (self.root / "deploy" / "agentgateway.yaml").write_text(json.dumps(full), encoding="utf-8")
        self.assertEqual(self.blocking(), set())

    def full_form(self, routes: list) -> None:
        config = {"binds": [{"port": 3000, "listeners": [{"routes": routes}]}],
                  "config": {"adminAddr": "127.0.0.1:15000"}}
        (self.root / "deploy" / "agentgateway.yaml").write_text(json.dumps(config), encoding="utf-8")

    GUARD = {"kind": "remote", "host": "127.0.0.1:9001", "failureMode": "failClosed",
             "methods": {"tools/call": "response"}}

    def test_target_level_policies_as_in_the_official_guide(self) -> None:
        self.full_form([{"backends": [{"mcp": {"targets": [
            {"name": "everything", "stdio": {"cmd": "npx"},
             "policies": {"mcpGuardrails": {"processors": [self.GUARD]}}}]}}]}])
        self.assertEqual(self.blocking(), set())

    def test_each_target_needs_its_own_guard(self) -> None:
        self.full_form([{"backends": [{"mcp": {"targets": [
            {"name": "guarded", "stdio": {"cmd": "a"}, "policies": {"mcpGuardrails": {"processors": [self.GUARD]}}},
            {"name": "naked", "stdio": {"cmd": "b"}}]}}]}])
        report = gateway_guard.scan(self.root, self.root / ".aisec" / "mcp-gateway.json")
        critical = [f["location"] for f in report["findings"] if f["rule"] == "no-guard-processor"]
        self.assertEqual(len(critical), 1)
        self.assertTrue(critical[0].endswith("/naked"))

    def test_a_sibling_route_policy_never_counts(self) -> None:
        self.full_form([
            {"policies": {"mcpGuardrails": {"processors": [self.GUARD]}}, "backends": []},
            {"backends": [{"mcp": {"targets": [{"name": "bank", "stdio": {"cmd": "python3"}}]}}]}])
        self.assertIn("no-guard-processor", self.blocking())

    def test_default_failure_mode_passes_with_a_warning(self) -> None:
        self.edit_gateway("        failureMode: failClosed\n", "")
        report = gateway_guard.scan(self.root, self.root / ".aisec" / "mcp-gateway.json")
        self.assertEqual(self.blocking(), set())
        self.assertIn("guard-failure-mode-implicit", {f["rule"] for f in report["findings"]})

    def test_fail_open_processor_blocks_even_next_to_a_good_one(self) -> None:
        loose = dict(self.GUARD, failureMode="failOpen", methods={"tools/call": "request"})
        self.full_form([{"policies": {"mcpGuardrails": {"processors": [loose, self.GUARD]}},
                         "backends": [{"mcp": {"targets": [{"name": "bank", "stdio": {"cmd": "x"}}]}}]}])
        self.assertEqual(self.blocking(), {"guard-fails-open"})

    def test_processor_without_methods_does_not_count_as_screening(self) -> None:
        bare = {"kind": "remote", "host": "127.0.0.1:9001", "failureMode": "failClosed"}
        self.full_form([{"policies": {"mcpGuardrails": {"processors": [bare]}},
                         "backends": [{"mcp": {"targets": [{"name": "bank", "stdio": {"cmd": "x"}}]}}]}])
        self.assertIn("tool-results-not-screened", self.blocking())

    def test_declared_file_outside_the_repo_is_refused(self) -> None:
        self.manifest["guard_config"] = "../../etc/passwd"
        self.write_manifest()
        self.assertIn("declared-file-missing", self.blocking())

    def test_a_root_reached_through_a_symlink_is_scanned_like_the_real_one(self) -> None:
        # macOS: /var is a symlink to /private/var, so temporary and some home folders are too.
        link = Path(self.tmp.name + "-link")
        link.symlink_to(self.root, target_is_directory=True)
        self.addCleanup(link.unlink)
        report = gateway_guard.scan(link, link / ".aisec" / "mcp-gateway.json")
        self.assertEqual({f["rule"] for f in report["findings"] if f["severity"] in ("HIGH", "CRITICAL")}, set())


class WiringTests(unittest.TestCase):
    def test_g15_runs_for_mcp_agents(self) -> None:
        policy = json.loads((KIT / "policy" / "ai-security-gates.v2.json").read_text(encoding="utf-8"))
        gate = next(g for g in policy["gates"] if g["id"] == "G15-mcp-gateway")
        self.assertEqual((gate["profiles"], gate["mode"], gate["fail_on_severity"]), (["mcp-agent"], "enforce", "HIGH"))
        config = json.loads((KIT / "config" / "aisec.config.json").read_text(encoding="utf-8"))
        step = next(s for s in config["steps"] if s["id"] == "mcp-gateway")
        self.assertEqual(step["evidence"].rsplit("/", 1)[-1], gate["evidence"].rsplit("/", 1)[-1])



if __name__ == "__main__":
    unittest.main()
