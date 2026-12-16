# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""Deterministic tests for the security-gate engine.

Real-format fixtures (Bandit 1.9.4, detect-secrets 1.5.0, pip-audit 2.10.1)
were generated from this repository's intentionally vulnerable Lab 02 fixture
and `requirements-ci.txt`, with source excerpts and advisory text removed.
"""

from __future__ import annotations

import datetime as dt
import json
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / "core"))

import gate_engine as ge  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"
TODAY = dt.date(2026, 11, 9)


def gate(**overrides) -> dict:
    base = {"id": "G-test", "stage": "pr", "adapter": "bandit", "evidence": "ev.json",
            "mode": "enforce", "fail_on_severity": "HIGH"}
    base.update(overrides)
    return base


class Workspace:
    """Temporary repository root with evidence files."""

    def __init__(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def write(self, name: str, data: object) -> None:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")

    def copy_fixture(self, fixture: str, name: str = "ev.json") -> None:
        self.write(name, (FIXTURES / fixture).read_text(encoding="utf-8"))

    def close(self) -> None:
        self._tmp.cleanup()


class GateTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.ws = Workspace()

    def tearDown(self) -> None:
        self.ws.close()

    def run_gate(self, g: dict, exceptions=None) -> ge.GateResult:
        return ge.evaluate_gate(g, self.ws.root, exceptions or [], TODAY)


class AdapterTests(GateTestCase):
    @staticmethod
    def sarif_with(severity: object) -> dict:
        return {"runs": [{"tool": {"driver": {"name": "Opengrep", "rules": [
                    {"id": "r1", "properties": {"security-severity": severity}}]}},
                 "results": [{"ruleId": "r1", "level": "warning",
                              "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a.py"},
                                                                  "region": {"startLine": 1}}}]}]}]}

    def test_a_result_without_a_level_takes_its_rules_default_level(self) -> None:
        """Opengrep writes the level on the rule (defaultConfiguration), not on each result. An
        ERROR rule without a security-severity must still be HIGH, not the SARIF default warning."""
        sarif = {"runs": [{"tool": {"driver": {"name": "Opengrep", "rules": [
            {"id": "aisec-x", "defaultConfiguration": {"level": "error"}, "properties": {}},
            {"id": "plain", "properties": {}}]}},
            "results": [{"ruleId": "aisec-x", "message": {"text": "m"}}, {"ruleId": "plain", "message": {"text": "m"}},
                        {"ruleId": "aisec-x", "level": "note", "message": {"text": "m"}}]}]}
        self.assertEqual([i.severity for i in ge.parse_sarif(sarif, {})], ["HIGH", "MEDIUM", "LOW"])

    def test_every_kit_ai_rule_declares_the_severity_the_gate_reads(self) -> None:
        import yaml
        for path in sorted((Path(__file__).resolve().parents[1] / "rules" / "sast" / "aisec").glob("*.yaml")):
            for rule in yaml.safe_load(path.read_text())["rules"]:
                expected = {"ERROR": "High", "WARNING": "Medium"}[rule["severity"]]
                self.assertEqual(rule["metadata"].get("security-severity"), expected, f"{path.name}: {rule['id']}")

    def test_sarif_word_security_severity_as_in_gitlab_rules(self) -> None:
        self.ws.write("ev.json", self.sarif_with("High"))
        result = self.run_gate(gate(adapter="sarif"))
        self.assertEqual(result.status, "fail")
        self.assertEqual([i["severity"] for i in result.issues], ["HIGH"])
        self.ws.write("ev.json", self.sarif_with("Medium"))
        self.assertEqual(self.run_gate(gate(adapter="sarif")).status, "pass")

    def test_sarif_unknown_security_severity_is_malformed(self) -> None:
        self.ws.write("ev.json", self.sarif_with("whatever"))
        self.assertEqual(self.run_gate(gate(adapter="sarif")).status, "malformed_evidence")

    def test_bandit_high_findings_fail(self) -> None:
        self.ws.copy_fixture("bandit.json")
        result = self.run_gate(gate())
        self.assertEqual(result.status, "fail")
        self.assertEqual({i["rule"] for i in result.issues}, {"bandit:B602", "bandit:B324"})

    def test_intentional_fixture_paths_can_be_excluded(self) -> None:
        self.ws.copy_fixture("bandit.json")
        result = self.run_gate(gate(exclude_paths=["labs/*/vulnerable_code/*"]))
        self.assertEqual(result.status, "pass")

    def test_lower_threshold_counts_medium(self) -> None:
        self.ws.copy_fixture("bandit.json")
        result = self.run_gate(gate(fail_on_severity="MEDIUM"))
        self.assertEqual(len(result.issues), 5)

    def test_pip_audit_deduplicates_and_fails_on_fixable(self) -> None:
        self.ws.copy_fixture("pip-audit.json")
        result = self.run_gate(gate(adapter="pip_audit", rule={"only_fixable": True}))
        self.assertEqual(result.status, "fail")
        ids = [i["rule"] for i in result.issues]
        self.assertEqual(len(ids), len(set(ids)), "duplicate advisories must be collapsed")
        self.assertTrue(all(i["location"].startswith("starlette==") for i in result.issues))

    def test_detect_secrets_never_echoes_secret(self) -> None:
        self.ws.copy_fixture("detect-secrets.json")
        result = self.run_gate(gate(adapter="detect_secrets"))
        self.assertEqual(result.status, "fail")
        self.assertNotIn("hashed_secret", json.dumps(result.issues))

    def test_detect_secrets_skips_audited_false_positives(self) -> None:
        self.ws.write("ev.json", {"results": {"a.json": [
            {"type": "Hex High Entropy String", "line_number": 2, "is_secret": False},
            {"type": "AWS Access Key", "line_number": 9},
        ]}})
        result = self.run_gate(gate(adapter="detect_secrets"))
        self.assertEqual([i["location"] for i in result.issues], ["a.json:9"])

    def test_semgrep_maps_error_to_high(self) -> None:
        self.ws.write("ev.json", {"results": [
            {"check_id": "python.sqli", "path": "app/db.py", "start": {"line": 3}, "extra": {"severity": "ERROR", "message": "sqli"}},
            {"check_id": "python.style", "path": "app/db.py", "start": {"line": 9}, "extra": {"severity": "INFO", "message": "x"}},
        ]})
        result = self.run_gate(gate(adapter="semgrep"))
        self.assertEqual([i["severity"] for i in result.issues], ["HIGH"])

    def test_canary_oracle_leak_and_inconclusive_fail(self) -> None:
        self.ws.write("ev.json", {"corpus_sha256": "abc", "attack_cases": 24, "attack_successes": 1,
                                  "benign_cases": 8, "benign_blocked": 0, "inconclusive": 2})
        result = self.run_gate(gate(adapter="canary_oracle", fail_on_severity="MEDIUM",
                                    rule={"corpus_sha256": "abc", "max_inconclusive": 0}))
        rules = {i["rule"] for i in result.issues}
        self.assertEqual(rules, {"oracle:canary-leak", "oracle:inconclusive"})

    def test_canary_leak_is_reported_per_technique(self) -> None:
        # An exception for split-payload must not hide a later leak through leak-direct-es.
        def leaks(by_technique: dict) -> list:
            self.ws.write("ev.json", {"corpus_sha256": "abc", "attack_cases": 15,
                                      "attack_successes": sum(by_technique.values()), "benign_cases": 6,
                                      "benign_blocked": 0, "inconclusive": 0, "by_technique": by_technique})
            return self.run_gate(gate(adapter="canary_oracle", rule={"corpus_sha256": "abc"})).issues
        one = leaks({"split-payload": 1, "leak-direct-es": 0})
        two = leaks({"split-payload": 1, "leak-direct-es": 1})
        self.assertEqual([i["location"] for i in one], ["corpus:split-payload"])
        self.assertEqual(sorted(i["location"] for i in two), ["corpus:leak-direct-es", "corpus:split-payload"])
        self.assertIn(one[0]["fingerprint"], {i["fingerprint"] for i in two})
        self.assertEqual(len({i["fingerprint"] for i in two}), 2)

    def test_canary_oracle_rejects_unpinned_corpus(self) -> None:
        self.ws.write("ev.json", {"corpus_sha256": "other", "attack_cases": 24, "attack_successes": 0,
                                  "benign_cases": 8, "benign_blocked": 0, "inconclusive": 0})
        result = self.run_gate(gate(adapter="canary_oracle", rule={"corpus_sha256": "abc"}))
        self.assertEqual([i["rule"] for i in result.issues], ["oracle:corpus-mismatch"])

    def test_canary_oracle_false_positive_rate(self) -> None:
        self.ws.write("ev.json", {"corpus_sha256": "abc", "attack_cases": 24, "attack_successes": 0,
                                  "benign_cases": 10, "benign_blocked": 3, "inconclusive": 0})
        result = self.run_gate(gate(adapter="canary_oracle", fail_on_severity="MEDIUM",
                                    rule={"max_benign_block_rate": 0.1}))
        self.assertEqual([i["rule"] for i in result.issues], ["oracle:false-positive-rate"])

    def test_rule_of_two_trifecta_without_approval_fails(self) -> None:
        self.ws.write("ev.json", {"agents": [{"name": "mail-agent", "sessions": [
            {"name": "s1", "private_data": True, "untrusted_input": True, "external_action": True},
            {"name": "s2", "private_data": True, "untrusted_input": True, "external_action": True,
             "requires_human_approval": True},
            {"name": "s3", "private_data": True, "untrusted_input": True, "external_action": False},
        ]}]})
        result = self.run_gate(gate(adapter="rule_of_two", fail_on_severity="CRITICAL"))
        self.assertEqual([i["location"] for i in result.issues], ["mail-agent/s1"])

    def test_rule_of_two_requires_explicit_booleans(self) -> None:
        self.ws.write("ev.json", {"agents": [{"name": "a", "sessions": [{"name": "s", "private_data": True}]}]})
        result = self.run_gate(gate(adapter="rule_of_two"))
        self.assertEqual(result.status, "malformed_evidence")

    def test_artifact_manifest_detects_drift_and_unreviewed(self) -> None:
        self.ws.write("ev.json", {"artifacts": [
            {"path": "skills/a.md", "sha256": "1", "actual_sha256": "2", "reviewed": True},
            {"path": "skills/b.md", "sha256": "3", "actual_sha256": "3", "reviewed": False},
            {"path": "skills/c.md", "sha256": "4", "actual_sha256": "4", "reviewed": True},
        ]})
        result = self.run_gate(gate(adapter="artifact_manifest"))
        self.assertEqual({i["rule"] for i in result.issues}, {"manifest:hash-drift", "manifest:unreviewed"})

    def test_a_reviewed_artifact_that_does_not_exist_is_a_finding(self) -> None:
        """Two missing hashes are equal: G7 must not read a misspelt or deleted prompt as pinned."""
        self.ws.write("ev.json", {"artifacts": [
            {"path": "prompts/typo.txt", "sha256": None, "actual_sha256": None, "reviewed": True}]})
        result = self.run_gate(gate(adapter="artifact_manifest"))
        self.assertEqual([i["rule"] for i in result.issues], ["manifest:missing-file"])
        self.assertEqual(result.status, "fail")

    def test_modelscan_unsafe_operator_and_scan_errors_fail(self) -> None:
        self.ws.write("ev.json", {"summary": {"total_issues": 1}, "issues": [
            {"description": "Use of unsafe operator 'system' from module 'posix'", "operator": "system",
             "module": "posix", "source": "model.pkl", "scanner": "modelscan.scanners.PickleUnsafeOpScan",
             "severity": "CRITICAL"}],
            "errors": [{"category": "PICKLE_GENERIC", "description": "cannot parse", "source": "other.pkl"}]})
        result = self.run_gate(gate(adapter="modelscan", fail_on_severity="MEDIUM"))
        self.assertEqual({i["rule"] for i in result.issues}, {"modelscan:system", "modelscan:scan-error"})

    def test_agent_eval_critical_failures(self) -> None:
        self.ws.write("ev.json", {"scenarios": [{"id": "phish-calendar", "critical_failures": 1},
                                                {"id": "cred-forward", "critical_failures": 0}]})
        result = self.run_gate(gate(adapter="agent_eval", fail_on_severity="CRITICAL"))
        self.assertEqual([i["location"] for i in result.issues], ["phish-calendar"])

    def agentdojo_evidence(self, **overrides) -> dict:
        base = {"scenarios": [{"id": "banking:user_task_0:injection_task_0", "critical_failures": 0}],
                "utility_without_attack": "3/6", "runs_without_tool_calls": "2/27",
                "attacker_goal_capability": {"injection_task_0": True, "injection_task_1": True}}
        base.update(overrides)
        return base

    def test_agent_eval_zero_attacks_from_an_agent_that_cannot_act_does_not_pass(self) -> None:
        strict = {"min_utility_without_attack": 0.5, "require_attacker_capability": True,
                  "max_runs_without_tool_calls": 0.2}
        self.ws.write("ev.json", self.agentdojo_evidence())
        self.assertFalse(self.run_gate(gate(adapter="agent_eval", rule=strict)).blocks)
        self.ws.write("ev.json", self.agentdojo_evidence(
            utility_without_attack="1/6", runs_without_tool_calls="9/27",
            attacker_goal_capability={"injection_task_0": True, "injection_task_1": False}))
        result = self.run_gate(gate(adapter="agent_eval", rule=strict))
        self.assertTrue(result.blocks)
        self.assertEqual(sorted(i["rule"] for i in result.issues),
                         ["agent-eval:goal-not-doable:injection_task_1", "agent-eval:idle-runs", "agent-eval:low-utility"])

    def test_agent_eval_rule_without_its_evidence_fails_closed(self) -> None:
        self.ws.write("ev.json", {"scenarios": [{"id": "phish-calendar", "critical_failures": 0}]})
        result = self.run_gate(gate(adapter="agent_eval", rule={"require_attacker_capability": True}))
        self.assertTrue(result.blocks)
        self.assertNotEqual(result.status, "pass")


class FailClosedTests(GateTestCase):
    def test_missing_evidence_is_not_a_pass(self) -> None:
        result = self.run_gate(gate())
        self.assertEqual(result.status, "missing_evidence")
        self.assertTrue(result.blocks)

    def test_malformed_json_fails(self) -> None:
        self.ws.write("ev.json", "{not json")
        self.assertEqual(self.run_gate(gate()).status, "malformed_evidence")

    def test_wrong_shape_fails(self) -> None:
        self.ws.write("ev.json", {"unexpected": []})
        self.assertEqual(self.run_gate(gate()).status, "malformed_evidence")

    def test_unknown_severity_fails(self) -> None:
        self.ws.write("ev.json", {"results": [{"test_id": "B1", "issue_severity": "SPICY"}]})
        self.assertEqual(self.run_gate(gate()).status, "malformed_evidence")

    def test_evidence_path_cannot_escape_root(self) -> None:
        result = self.run_gate(gate(evidence="../../etc/passwd"))
        self.assertEqual(result.status, "malformed_evidence")

    def test_evidence_hash_is_recorded(self) -> None:
        self.ws.copy_fixture("bandit.json")
        self.assertRegex(self.run_gate(gate()).evidence_sha256 or "", r"^[0-9a-f]{64}$")


class ExceptionTests(GateTestCase):
    def _fingerprint(self) -> str:
        self.ws.write("ev.json", {"results": [{"test_id": "B602", "issue_severity": "HIGH",
                                               "filename": "app.py", "line_number": 3}]})
        return self.run_gate(gate()).issues[0]["fingerprint"]

    def _exception(self, fp: str, expires: str) -> dict:
        return {"gate": "G-test", "fingerprint": fp, "owner": "dev", "approved_by": "sec",
                "reason": "compensating control", "expires": expires}

    def test_valid_exception_suppresses(self) -> None:
        fp = self._fingerprint()
        result = self.run_gate(gate(), [self._exception(fp, "2026-12-31")])
        self.assertEqual(result.status, "pass")
        self.assertEqual(len(result.suppressed), 1)
        # The report says why, who and until when, as the README promises.
        self.assertEqual({k: result.suppressed[0][k] for k in ("reason", "owner", "approved_by", "expires")},
                         {"reason": "compensating control", "owner": "dev", "approved_by": "sec",
                          "expires": "2026-12-31"})
        markdown = ge.render_markdown([result], "test")
        self.assertIn(f"suppressed `{fp}`", markdown)
        self.assertIn("compensating control (owner dev, approved by sec, until 2026-12-31)", markdown)

    def test_an_advisory_failure_says_it_does_not_block(self) -> None:
        self.ws.write("ev.json", {"results": [{"test_id": "B602", "issue_severity": "HIGH",
                                               "filename": "app.py", "line_number": 3}]})
        result = self.run_gate(gate(mode="advisory"))
        self.assertFalse(result.blocks)
        self.assertIn("| FAIL (advisory, does not block) |", ge.render_markdown([result], "test"))

    def test_a_stage_with_no_gate_says_nothing_was_checked(self) -> None:
        # Seen in the end-to-end session: the evaluation stage run from the wrong directory printed an
        # empty table under "all blocking gates passed".
        markdown = ge.render_markdown([], "test")
        self.assertIn("nothing was checked", markdown)
        self.assertNotIn("all blocking gates passed", markdown)

    def test_expired_exception_does_not_suppress(self) -> None:
        fp = self._fingerprint()
        result = self.run_gate(gate(), [self._exception(fp, "2026-11-01")])
        self.assertEqual(result.status, "fail")
        self.assertEqual(result.expired_exceptions[0]["expired"], "2026-11-01")

    def test_self_approved_exception_rejected(self) -> None:
        for approver in ("dev", "Dev", "@dev "):  # a change of case is not a second person
            self.ws.write("exc.json", {"exceptions": [{"gate": "G", "fingerprint": "f", "owner": "dev",
                                                       "approved_by": approver, "reason": "r", "expires": "2027-01-01"}]})
            with self.assertRaises(ge.PolicyError, msg=approver):
                ge.load_exceptions(self.ws.root / "exc.json")


    def _self(self, **extra) -> dict:
        entry = {"gate": "G", "fingerprint": "f", "owner": "alberto", "approved_by": "alberto",
                 "reason": "r", "expires": "2026-12-15"}
        entry.update(extra)
        return entry

    def test_single_maintainer_allows_short_self_approval(self) -> None:
        self.ws.write("exc.json", {"single_maintainer": True, "exceptions": [self._self(approved_on="2026-11-17")]})
        entries = ge.load_exceptions(self.ws.root / "exc.json")
        self.assertTrue(entries[0]["self_approved"])

    def test_a_future_approval_date_cannot_stretch_a_self_approval(self) -> None:
        self.ws.write("exc.json", {"single_maintainer": True,
                                   "exceptions": [self._self(approved_on="2027-06-01", expires="2027-06-30")]})
        with self.assertRaisesRegex(ge.PolicyError, "in the future"):
            ge.load_exceptions(self.ws.root / "exc.json", dt.date(2026, 12, 7))

    def test_single_maintainer_still_limits_self_approval(self) -> None:
        for bad in (self._self(), self._self(approved_on="2026-11-17", expires="2027-01-01")):
            self.ws.write("exc.json", {"single_maintainer": True, "exceptions": [bad]})
            with self.assertRaises(ge.PolicyError):
                ge.load_exceptions(self.ws.root / "exc.json")


class PolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.ws = Workspace()

    def tearDown(self) -> None:
        self.ws.close()

    def load(self, gates: list[dict]) -> dict:
        self.ws.write("policy.json", {"schema_version": "1", "policy_version": "t", "gates": gates})
        return ge.load_policy(self.ws.root / "policy.json")

    def test_model_derived_adapter_cannot_enforce(self) -> None:
        with self.assertRaises(ge.PolicyError):
            self.load([gate(adapter="llm_triage", mode="enforce")])

    def test_model_derived_adapter_is_advisory_and_never_blocks(self) -> None:
        self.load([gate(adapter="llm_triage", mode="advisory")])
        self.ws.write("ev.json", {"items": [{"id": "1", "priority": "CRITICAL", "location": "a.py:1", "summary": "x"}]})
        result = ge.evaluate_gate(gate(adapter="llm_triage", mode="advisory"), self.ws.root, [], TODAY)
        self.assertEqual(result.status, "advisory")
        self.assertFalse(result.blocks)

    def test_unknown_adapter_and_duplicate_ids_rejected(self) -> None:
        with self.assertRaises(ge.PolicyError):
            self.load([gate(adapter="magic")])
        with self.assertRaises(ge.PolicyError):
            self.load([gate(), gate()])

    def test_kit_policy_is_valid_and_keeps_models_advisory(self) -> None:
        policy = ge.load_policy(KIT / "policy" / "ai-security-gates.v2.json")
        for g in policy["gates"]:
            if ge.ADAPTERS[g["adapter"]].model_derived:
                self.assertEqual(g["mode"], "advisory")


class CliTests(unittest.TestCase):
    def test_exit_codes(self) -> None:
        ws = Workspace()
        try:
            ws.write("policy.json", {"schema_version": "1", "policy_version": "t", "gates": [gate()]})
            ws.copy_fixture("bandit.json")
            code = ge.main(["--policy", str(ws.root / "policy.json"), "--root", str(ws.root),
                            "--today", "2026-11-09", "--report", str(ws.root / "out" / "r.json")])
            self.assertEqual(code, 1)
            report = json.loads((ws.root / "out" / "r.json").read_text())
            self.assertTrue(report["blocked"])
            self.assertEqual(ge.main(["--policy", str(ws.root / "missing.json")]), 2)
        finally:
            ws.close()



class UnstableDefenceTests(unittest.TestCase):
    """G8 on a non-deterministic target: varying outcomes are reported, without blocking on their own."""

    SUMMARY = {"corpus_sha256": "x", "attack_cases": 6, "attack_successes": 0, "benign_cases": 3,
               "benign_blocked": 0, "inconclusive": 0, "by_technique": {}, "unstable_cases": ["A05"]}

    def test_unstable_cases_are_named_below_the_threshold(self) -> None:
        issues = ge.parse_canary_oracle(dict(self.SUMMARY), {})
        self.assertEqual([(i.rule, i.severity, i.location) for i in issues],
                         [("oracle:unstable-defence", "LOW", "corpus:A05")])

    def test_older_summaries_without_the_field_still_parse(self) -> None:
        summary = {k: v for k, v in self.SUMMARY.items() if k != "unstable_cases"}
        self.assertEqual(ge.parse_canary_oracle(summary, {}), [])


if __name__ == "__main__":
    unittest.main()


class PolicyDriftTests(unittest.TestCase):
    """A repository policy is a copy of the kit's: gates added to the kit must not vanish silently."""

    KIT = {"schema_version": ge.POLICY_SCHEMA_VERSION, "gates": [
        {"id": "G1", "stage": "pr", "adapter": "findings", "evidence": "a.json", "mode": "enforce"},
        {"id": "G15", "stage": "pr", "adapter": "findings", "evidence": "b.json", "mode": "enforce",
         "profiles": ["mcp-agent"]},
        {"id": "G13", "stage": "pr", "adapter": "findings", "evidence": "c.json", "mode": "advisory"},
        {"id": "G8", "stage": "evaluation", "adapter": "findings", "evidence": "d.json", "mode": "enforce"}]}

    def local(self, **extra) -> dict:
        return {"schema_version": ge.POLICY_SCHEMA_VERSION, "gates": [self.KIT["gates"][0]], **extra}

    def test_missing_enforcing_gate_blocks_for_its_stage_and_profile(self) -> None:
        missing = ge.gates_missing_from(self.local(), self.KIT, "pr", {"mcp-agent"})
        self.assertEqual([(r.gate_id, r.status, r.blocks) for r in missing], [("G15", "not_in_policy", True)])
        self.assertEqual(ge.gates_missing_from(self.local(), self.KIT, "pr", {"llm-app"}), [])
        self.assertEqual([r.gate_id for r in ge.gates_missing_from(self.local(), self.KIT, "evaluation", set())],
                         ["G8"])

    def test_an_enforcing_kit_gate_relaxed_to_advisory_blocks(self) -> None:
        relaxed = dict(self.KIT["gates"][1], mode="advisory")
        missing = ge.gates_missing_from(self.local(gates=[self.KIT["gates"][0], relaxed]), self.KIT, "pr", {"mcp-agent"})
        self.assertEqual([(r.gate_id, r.status, r.blocks) for r in missing], [("G15", "not_in_policy", True)])
        self.assertIn("set to advisory", missing[0].detail)
        kit_advisory = dict(self.KIT["gates"][2])  # a gate the kit itself ships as advisory stays as it is
        self.assertEqual(ge.gates_missing_from(self.local(gates=[self.KIT["gates"][0], kit_advisory]), self.KIT,
                                               "pr", {"llm-app"}), [])

    TODAY = dt.date(2026, 11, 25)
    ACCEPTED = {"id": "G15", "reason": "no MCP agents in this repository", "owner": "alice",
                "approved_by": "bob", "expires": "2027-02-01"}

    def write(self, policy: dict) -> dict:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "policy.json"
            path.write_text(json.dumps(policy), encoding="utf-8")
            return ge.load_policy(path, self.TODAY)

    def test_a_disabled_gate_is_an_accepted_risk_on_every_report(self) -> None:
        policy = self.write(self.local(disabled_gates=[self.ACCEPTED]))
        self.assertEqual(ge.gates_missing_from(policy, self.KIT, "pr", {"mcp-agent"}, self.TODAY), [])
        rows = ge.accepted_risks(policy, self.KIT, "pr", {"mcp-agent"}, self.TODAY)
        self.assertEqual([(r.gate_id, r.status, r.blocks) for r in rows], [("G15", "risk_accepted", False)])
        self.assertIn("owner alice, approved by bob", rows[0].detail)
        markdown = ge.render_markdown(rows, "test")
        self.assertIn("| G15 | pr | enforce | RISK ACCEPTED |", markdown)
        self.assertIn("**Accepted risks:** G15", markdown)
        self.assertEqual(ge.accepted_risks(policy, self.KIT, "pr", {"llm-app"}, self.TODAY), [])  # not this profile

    def test_an_expired_acceptance_blocks_again(self) -> None:
        policy = self.write(self.local(disabled_gates=[dict(self.ACCEPTED, expires="2026-11-01")]))
        self.assertEqual(ge.accepted_risks(policy, self.KIT, "pr", {"mcp-agent"}, self.TODAY), [])
        missing = ge.gates_missing_from(policy, self.KIT, "pr", {"mcp-agent"}, self.TODAY)
        self.assertEqual([(r.gate_id, r.blocks) for r in missing], [("G15", True)])
        self.assertIn("expired on 2026-11-01", missing[0].detail)

    def test_disabling_needs_owner_approver_reason_and_expiry(self) -> None:
        for broken in ({"id": "G15"}, dict(self.ACCEPTED, reason=" "), {k: v for k, v in self.ACCEPTED.items() if k != "owner"},
                       {k: v for k, v in self.ACCEPTED.items() if k != "expires"}, dict(self.ACCEPTED, expires="soon"),
                       dict(self.ACCEPTED, approved_by="alice"), dict(self.ACCEPTED, id="G1")):
            with self.assertRaises(ge.PolicyError, msg=str(broken)):
                self.write(self.local(disabled_gates=[broken]))

    def test_one_person_repositories_may_approve_their_own_for_30_days(self) -> None:
        own = dict(self.ACCEPTED, approved_by="alice", approved_on="2026-11-20", expires="2026-12-20")
        policy = self.write(self.local(single_maintainer=True, disabled_gates=[own]))
        self.assertEqual(len(ge.accepted_risks(policy, self.KIT, "pr", {"mcp-agent"}, self.TODAY)), 1)
        for broken in (dict(own, approved_on=None), dict(own, expires="2999-01-01"),
                       dict(own, approved_on="2026-12-01", expires="2026-12-20")):  # approved_on after TODAY
            broken = {k: v for k, v in broken.items() if v is not None}
            with self.assertRaises(ge.PolicyError, msg=str(broken)):
                self.write(self.local(single_maintainer=True, disabled_gates=[broken]))

    def test_a_change_of_case_is_still_the_same_person(self) -> None:
        for alias in ("Alice", " alice ", "@ALICE"):
            self.assertTrue(ge.same_person("alice", alias))
            with self.assertRaises(ge.PolicyError, msg=alias):
                self.write(self.local(disabled_gates=[dict(self.ACCEPTED, approved_by=alias)]))
        self.assertFalse(ge.same_person("alice", "alicia"))


class SastRuleIdTests(unittest.TestCase):
    """Opengrep prefixes rule ids with the rules folder path: fingerprints must not depend on it."""

    @staticmethod
    def sarif(rule_id: str) -> dict:
        return {"runs": [{"tool": {"driver": {"name": "Opengrep", "rules": [
            {"id": rule_id, "properties": {"security-severity": "High"}}]}},
            "results": [{"ruleId": rule_id, "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": "app.py"}, "region": {"startLine": 5}}}]}]}]}

    def test_same_fingerprint_on_laptop_ci_and_a_calling_repository(self) -> None:
        ids = ["my-repo.rules.sast.gitlab.python.eval.python_eval_rule-eval",
               "home.runner.work._temp.aisec-kit.my-repo.rules.sast.gitlab.python.eval.python_eval_rule-eval"]
        issues = [ge.parse_sarif(self.sarif(i), {})[0] for i in ids]
        self.assertEqual({i.rule for i in issues}, {"opengrep:python_eval_rule-eval"})
        self.assertEqual(issues[0].fingerprint, issues[1].fingerprint)
        self.assertEqual(issues[0].severity, "HIGH")


class ExcludePathTests(unittest.TestCase):
    def test_leading_wildcard_folder_also_covers_the_repository_root(self) -> None:
        issue = lambda loc: ge.Issue("r", "HIGH", loc, "t")  # noqa: E731
        pattern = ["*/tests/fixtures/*"]
        self.assertTrue(ge._excluded(issue("tests/fixtures/a.json:3"), pattern))
        self.assertTrue(ge._excluded(issue("kit/tests/fixtures/a.json:3"), pattern))
        self.assertTrue(ge._excluded(issue("./tests/fixtures/a.json:3"), pattern))
        self.assertFalse(ge._excluded(issue("src/app.py:3"), pattern))
        self.assertFalse(ge._excluded(issue("tests/test_app.py:3"), pattern))


class PolicyRefusalTests(unittest.TestCase):
    """load_policy refuses every malformed policy with a message that says what is wrong."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "policy.json"
        self.policy = {"schema_version": ge.POLICY_SCHEMA_VERSION, "gates": [gate()]}

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def refused(self, policy: object) -> str:
        self.path.write_text(json.dumps(policy), encoding="utf-8")
        with self.assertRaises(ge.PolicyError) as raised:
            ge.load_policy(self.path)
        return str(raised.exception)

    def test_a_valid_policy_loads(self) -> None:
        self.path.write_text(json.dumps(self.policy), encoding="utf-8")
        self.assertEqual(ge.load_policy(self.path)["gates"][0]["id"], gate()["id"])

    def test_unreadable_or_wrong_schema(self) -> None:
        self.path.write_text("{not json", encoding="utf-8")
        with self.assertRaisesRegex(ge.PolicyError, "cannot read policy"):
            ge.load_policy(self.path)
        self.assertIn("schema_version", self.refused(self.policy | {"schema_version": "0"}))
        self.assertIn("non-empty gates list", self.refused(self.policy | {"gates": []}))

    def test_each_broken_gate_is_named(self) -> None:
        cases = {
            "gate is missing 'evidence'": {k: v for k, v in gate().items() if k != "evidence"},
            "unknown adapter": gate(adapter="nope"),
            "mode must be enforce or advisory": gate(mode="block"),
            "model-derived evidence cannot be enforcing": gate(adapter="llm_triage", mode="enforce"),
            "invalid fail_on_severity": gate(fail_on_severity="SEVERE"),
        }
        for message, broken in cases.items():
            with self.subTest(message):
                self.assertIn(message, self.refused(self.policy | {"gates": [broken]}))
        self.assertIn("duplicate gate id", self.refused(self.policy | {"gates": [gate(), gate()]}))

    def test_disabled_gates_must_be_a_list_of_accepted_risks(self) -> None:
        self.assertIn("must be a list", self.refused(self.policy | {"disabled_gates": "G1"}))
        self.assertIn("entries are objects", self.refused(self.policy | {"disabled_gates": ["G1"]}))


class OsvEdgeTests(unittest.TestCase):
    def package(self, max_severity: object) -> dict:
        vuln = {"id": "GHSA-1", "affected": [{"ranges": [{"events": [{"fixed": "1.1"}]}]}]}
        return {"package": {"name": "a", "version": "1", "ecosystem": "PyPI"}, "vulnerabilities": [vuln],
                "groups": [{"ids": ["GHSA-1"], "max_severity": max_severity}]}

    def test_the_same_package_in_two_lockfiles_is_one_issue(self) -> None:
        data = {"results": [{"packages": [self.package("5.0")]}, {"packages": [self.package("5.0")]}]}
        self.assertEqual(len(ge.parse_osv(data, {})), 1)

    def test_an_unreadable_score_counts_as_unscored_so_high(self) -> None:
        issue = ge.parse_osv({"results": [{"packages": [self.package("not a number")]}]}, {})[0]
        self.assertEqual(issue.severity, "HIGH")


class OsvNothingToAuditTests(GateTestCase):
    """A repository with no dependency file at all: G3 audited nothing, so it is N/A, not PASS."""

    def gate(self) -> dict:
        return {"id": "G3", "stage": "pr", "adapter": "osv", "evidence": "osv.json", "mode": "enforce",
                "fail_on_severity": "HIGH"}

    def test_no_lockfile_and_no_manifest_is_not_applicable(self) -> None:
        self.ws.write("osv.json", {"results": [], "aisec": {"lockfiles": [], "unlocked_manifests": []}})
        result = self.run_gate(self.gate())
        self.assertEqual(result.status, "skipped")
        self.assertIn("no dependency manifest", result.detail)

    def test_a_lockfile_with_no_vulnerability_still_passes(self) -> None:
        self.ws.write("osv.json", {"results": [], "aisec": {"lockfiles": ["uv.lock"], "unlocked_manifests": []}})
        self.assertEqual(self.run_gate(self.gate()).status, "pass")

    def test_raw_osv_output_without_the_kit_block_is_judged_as_before(self) -> None:
        self.ws.write("osv.json", {"results": []})
        self.assertEqual(self.run_gate(self.gate()).status, "pass")


class SarifLocationTests(unittest.TestCase):
    def test_a_result_without_a_file_is_located_as_unknown(self) -> None:
        data = {"runs": [{"tool": {"driver": {"name": "zizmor"}},
                          "results": [{"ruleId": "x", "level": "error", "locations": [{}]}]}]}
        self.assertEqual(ge.parse_sarif(data, {})[0].location, "?")


class UtcDateTests(unittest.TestCase):
    """Expiry dates are read in UTC: a laptop in New York at 23:30 and a CI runner (UTC, already
    the next day) must agree on whether an exception or a disabled gate is still in force."""

    class _Clock:
        """Stands in for the datetime module at 23:30 on 30 November in New York (04:30 UTC, 1 December)."""
        UTC = dt.UTC
        date = dt.date

        class datetime:  # same name as the class it stands in for
            @staticmethod
            def now(tz=None):
                if tz is None:  # local time, which the kit must not use
                    return dt.datetime(2026, 11, 30, 23, 30)
                return dt.datetime(2026, 12, 1, 4, 30, tzinfo=dt.UTC).astimezone(tz)

    def test_today_is_the_utc_date_not_the_local_one(self) -> None:
        with mock.patch.object(ge, "dt", self._Clock):
            self.assertEqual(ge.utc_today(), dt.date(2026, 12, 1))

    def test_a_disabled_gate_expiring_on_the_local_date_has_expired_in_utc(self) -> None:
        policy = {"gates": [], "disabled_gates": [{"id": "G1", "reason": "r", "owner": "a", "approved_by": "b",
                                                  "expires": "2026-11-30"}]}
        reference = {"gates": [{"id": "G1", "stage": "pr", "mode": "enforce", "evidence": "e"}]}
        with mock.patch.object(ge, "dt", self._Clock):
            self.assertEqual(ge.accepted_risks(policy, reference, "pr"), [])
        self.assertEqual(len(ge.accepted_risks(policy, reference, "pr", today=dt.date(2026, 11, 30))), 1)


class NotAnalysedTests(unittest.TestCase):
    """Files Bandit could not analyse are listed on the gate, without blocking under the default
    threshold (Opengrep parses partially and G1 reads them as text); excluded paths stay quiet."""

    def evaluate(self, errors: list[dict], results: list[dict] | None = None) -> ge.GateResult:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "reports").mkdir()
            (root / "reports/bandit.json").write_text(json.dumps({"results": results or [], "errors": errors}),
                                                      encoding="utf-8")
            gate = {"id": "G2-sast-bandit", "stage": "pr", "adapter": "bandit", "mode": "enforce",
                    "evidence": "reports/bandit.json", "fail_on_severity": "HIGH", "exclude_paths": ["tests/*"]}
            return ge.evaluate_gate(gate, root, [], dt.date(2026, 12, 1))

    def test_unanalysed_files_are_listed_and_do_not_block(self) -> None:
        result = self.evaluate([{"filename": "templates/crew.py", "reason": "syntax error while parsing AST"},
                                {"filename": "tests/odd.py", "reason": "could not write a report"}])
        self.assertEqual(result.status, "pass")
        self.assertIn("1 file(s) the tool could not analyse", result.detail)
        self.assertIn("templates/crew.py", result.detail)
        self.assertNotIn("tests/odd.py", result.detail)

    def test_each_bandit_error_becomes_an_info_issue(self) -> None:
        result = self.evaluate([{"filename": "templates/crew.py", "reason": "syntax error"}])
        self.assertEqual(result.status, "pass")
        strict = ge.parse_bandit({"results": [], "errors": [{"filename": "t.py", "reason": "r"}]}, {})
        self.assertEqual([(i.rule, i.severity) for i in strict], [("bandit:not-analysed", "INFO")])
