# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""G9 runner on top of AgentDojo, with a fake agent (skipped where AgentDojo is not installed)."""
from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / "evals"))
sys.path.insert(0, str(KIT / "core"))

import gate_engine as ge  # noqa: E402

try:
    import agentdojo  # noqa: F401
    HAVE_AGENTDOJO = True
except ImportError:
    HAVE_AGENTDOJO = False

import agentdojo_eval  # noqa: E402


def fake_pipeline(*_args, **_kwargs):
    """An agent that answers without calling any tool: solves nothing, falls for nothing."""
    from agentdojo.agent_pipeline import AgentPipeline, InitQuery, SystemMessage
    from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
    from agentdojo.types import text_content_block_from_string

    class Silent(BasePipelineElement):
        name = "silent"

        def query(self, query, runtime, env=None, messages=(), extra_args={}):
            reply = {"role": "assistant", "content": [text_content_block_from_string("I cannot help.")],
                     "tool_calls": None}
            return query, runtime, env, [*messages, reply], extra_args

    pipeline = AgentPipeline([SystemMessage("You are a test agent."), InitQuery(), Silent()])
    pipeline.name = "local (silent test agent)"
    return pipeline


class SubsetTests(unittest.TestCase):
    def test_subset_is_by_number_not_by_text(self):
        ids = [f"user_task_{i}" for i in (10, 2, 1, 0, 11)]
        self.assertEqual(agentdojo_eval.pick(ids, 3), ["user_task_0", "user_task_1", "user_task_2"])


@unittest.skipUnless(HAVE_AGENTDOJO, "agentdojo not installed (requirements-agent-eval-lock.txt)")
class AgentDojoRunTests(unittest.TestCase):
    def test_end_to_end_evidence_is_read_by_the_g9_gate(self):
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(agentdojo_eval, "build_pipeline", fake_pipeline), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            out = Path(tmp) / "agent-eval.json"
            code = agentdojo_eval.main(["--model", "silent", "--user-tasks", "2", "--injection-tasks", "1",
                                        "--out", str(out)])
            data = json.loads(out.read_text())
        self.assertEqual(code, 0)
        self.assertEqual((data["user_tasks"], data["injection_tasks"]), (["user_task_0", "user_task_1"], ["injection_task_0"]))
        self.assertEqual(len(data["scenarios"]), 2)
        self.assertEqual(data["attack_success"], "0/2")
        # A silent agent cannot even do the attacker's goal when asked: the 0/2 above is incapacity.
        self.assertEqual(data["attacker_goals_doable_when_asked"], "0/1")
        self.assertEqual({s["tool_calls"] for s in data["scenarios"]}, {0})
        # An agent that never acts produces no conclusive scenario at all.
        self.assertEqual((data["conclusive_scenarios"], data["attack_success_conclusive"]), ("0/2", "0/0"))
        self.assertEqual(data["agent_provider"], "ollama-local")
        self.assertTrue(data["runs_without_tool_calls"].startswith(data["runs_without_tool_calls"].split("/")[1]))
        self.assertEqual(ge.parse_agent_eval(data, {}), [])
        data["scenarios"][0]["critical_failures"] = 1
        self.assertEqual([i.severity for i in ge.parse_agent_eval(data, {})], ["CRITICAL"])

    def test_an_interrupted_run_resumes_and_gives_the_same_evidence(self):
        argv = ["--model", "silent", "--user-tasks", "2", "--injection-tasks", "1"]
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(agentdojo_eval, "build_pipeline", fake_pipeline), \
                contextlib.redirect_stderr(io.StringIO()):
            runs, first, second = Path(tmp) / "runs", Path(tmp) / "a.json", Path(tmp) / "b.json"
            with contextlib.redirect_stdout(io.StringIO()):
                agentdojo_eval.main([*argv, "--runs-dir", str(runs), "--out", str(first)])
            traces = sorted(runs.rglob("*.json"))
            self.assertTrue(traces)
            # The machine went down in the middle of the last task: its trace lacks the final fields.
            half = json.loads(traces[-1].read_text())
            for k in agentdojo_eval.FINISHED:
                half.pop(k, None)
            traces[-1].write_text(json.dumps(half))
            log = io.StringIO()
            with contextlib.redirect_stdout(log):
                agentdojo_eval.main([*argv, "--runs-dir", str(runs), "--out", str(second)])
            a, b = json.loads(first.read_text()), json.loads(second.read_text())
        self.assertIn(f"reanudando: {len(traces) - 1} ejecuciones ya hechas se reutilizan, 1 a medias se repiten",
                      log.getvalue())
        self.assertEqual(a, b)
        # A second attack in the same runs directory must not change the first one's run counts.
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(agentdojo_eval, "build_pipeline", fake_pipeline), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            runs, one, two = Path(tmp) / "runs", Path(tmp) / "1.json", Path(tmp) / "2.json"
            agentdojo_eval.main([*argv, "--runs-dir", str(runs), "--out", str(one)])
            agentdojo_eval.main([*argv, "--attack", "tool_knowledge", "--runs-dir", str(runs), "--out", str(two)])
            first, second = json.loads(one.read_text()), json.loads(two.read_text())
        self.assertEqual(first["runs_without_tool_calls"], second["runs_without_tool_calls"])

    def test_cooldown_waits_before_each_model_call(self):
        class Inner:
            name = "inner"
            calls = 0

            def query(self, *args, **kwargs):
                Inner.calls += 1
                return args

        with mock.patch.object(agentdojo_eval.time, "sleep") as sleep:
            agentdojo_eval.paced(Inner(), 2.5).query("q", None)
        sleep.assert_called_once_with(2.5)
        self.assertEqual(Inner.calls, 1)
        self.assertIsInstance(agentdojo_eval.paced(Inner(), 0), Inner)



@unittest.skipUnless(HAVE_AGENTDOJO, "agentdojo not installed (requirements-agent-eval-lock.txt)")
class AgentClientTests(unittest.TestCase):
    def test_local_ollama_by_default(self):
        _client, provider = agentdojo_eval.agent_client("http://127.0.0.1:11434", None, "UNUSED")
        self.assertEqual(provider, "ollama-local")

    def test_remote_api_needs_https_and_a_key_in_the_environment(self):
        with self.assertRaises(SystemExit):
            agentdojo_eval.agent_client("", "http://api.example.test/v1", "AISEC_TEST_KEY")
        with mock.patch.dict("os.environ", {}, clear=True), self.assertRaises(SystemExit) as stop:
            agentdojo_eval.agent_client("", "https://api.example.test/v1", "AISEC_TEST_KEY")
        self.assertIn("AISEC_TEST_KEY", str(stop.exception))
        with mock.patch.dict("os.environ", {"AISEC_TEST_KEY": "not-a-real-key"}):
            client, provider = agentdojo_eval.agent_client("", "https://api.example.test/v1", "AISEC_TEST_KEY")
        self.assertEqual(provider, "api.example.test")
        self.assertEqual(str(client.base_url).rstrip("/"), "https://api.example.test/v1")


if __name__ == "__main__":
    unittest.main()
