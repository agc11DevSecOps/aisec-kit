# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""G13: the providers (a local model keeps the findings on this machine; the kit's one secret is the key),
the statistics, and the verdict the gate reads."""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import math
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / "evals"))
sys.path.insert(0, str(KIT / "core"))
import gate_engine as ge  # noqa: E402
import paired_eval  # noqa: E402


# A synthetic key, built at run time so no secret-looking literal sits in the source (G1 scans it).
FAKE = "-".join(("synthetic", "token", str(os.getpid())))


class FakeChat(BaseHTTPRequestHandler):
    seen: list = []

    def do_POST(self) -> None:  # noqa: N802
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        FakeChat.seen.append((self.path, self.headers.get("authorization"), body["model"]))
        answer = {"verdict": "true_positive", "confidence": 0.9, "justification": "x"}
        data = json.dumps({"choices": [{"message": {"content": json.dumps(answer)}}]}).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args) -> None:
        pass


class PairedEvalTests(unittest.TestCase):
    def setUp(self) -> None:
        FakeChat.seen = []
        self.server = HTTPServer(("127.0.0.1", 0), FakeChat)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out = Path(tmp.name)

    def run_eval(self, *extra: str, env: dict | None = None) -> subprocess.CompletedProcess:
        argv = [sys.executable, str(KIT / "evals" / "paired_eval.py"), "--repeats", "1", "--quiet",
                "--base-url", self.url, "--out", str(self.out / "c.jsonl"), "--report", str(self.out / "r.md"),
                "--summary-json", str(self.out / "s.json"), *extra]
        clean = {k: v for k, v in os.environ.items() if not k.endswith("_API_KEY")}
        return subprocess.run(argv, capture_output=True, text=True, env={**clean, **(env or {})}, timeout=60)

    def test_ollama_runs_locally_without_any_key(self) -> None:
        done = self.run_eval("--provider", "ollama", "--model", "qwen3:8b")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertTrue(FakeChat.seen)
        self.assertEqual({(p, a, m) for p, a, m in FakeChat.seen}, {("/v1/chat/completions", None, "qwen3:8b")})
        summary = json.loads((self.out / "s.json").read_text())
        self.assertEqual(summary["model"], "qwen3:8b")
        self.assertIn("# Paired evaluation report", (self.out / "r.md").read_text())

    def test_openai_compatible_sends_the_kit_key_as_bearer(self) -> None:
        done = self.run_eval("--provider", "openai-compatible", "--model", "m", env=dict(AISEC_API_KEY=FAKE))
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual({a for _, a, _ in FakeChat.seen}, {f"Bearer {FAKE}"})

    def test_remote_providers_read_the_one_secret_aisec_passes(self) -> None:
        with mock.patch.dict(os.environ, dict(AISEC_API_KEY=FAKE), clear=False):
            self.assertEqual(paired_eval.api_key("ANTHROPIC_API_KEY"), FAKE)
        env = {k: v for k, v in os.environ.items() if not k.endswith("_API_KEY")}
        with mock.patch.dict(os.environ, env, clear=True), self.assertRaises(SystemExit) as raised:
            paired_eval.api_key("ANTHROPIC_API_KEY")
        self.assertIn("AISEC_API_KEY", str(raised.exception.code))

    def test_the_kit_step_points_at_a_local_model_by_default(self) -> None:
        sys.path.insert(0, str(KIT))
        import aisec as kit
        config = kit.load_config(kit.DEFAULT_CONFIG)
        step = next(s for s in config["steps"] if s["id"] == "llm-reliability")
        self.assertIn("{triage_base_url}", step["argv"])
        self.assertEqual(config["vars"]["triage_base_url"], "http://127.0.0.1:11434")
        self.assertTrue(step["needs_api_key"])


if __name__ == "__main__":
    unittest.main()


class StatisticsTests(unittest.TestCase):
    """The numbers behind the G13 verdict, checked against values worked out by hand."""

    def test_exact_mcnemar(self) -> None:
        self.assertEqual(paired_eval.mcnemar_exact(0, 0), 1.0)          # no discordant pair: nothing to test
        self.assertEqual(paired_eval.mcnemar_exact(0, 6), 2 / 64)       # 2 * C(6,0) / 2^6
        self.assertEqual(paired_eval.mcnemar_exact(1, 5), 2 * 7 / 64)   # 2 * (C(6,0) + C(6,1)) / 2^6
        self.assertEqual(paired_eval.mcnemar_exact(5, 1), paired_eval.mcnemar_exact(1, 5))
        self.assertEqual(paired_eval.mcnemar_exact(4, 4), 1.0)          # capped at 1

    def test_bootstrap_interval(self) -> None:
        self.assertTrue(all(math.isnan(x) for x in paired_eval.bootstrap_diff_ci([], 100, 1)))
        self.assertEqual(paired_eval.bootstrap_diff_ci([(1, 1), (0, 0)] * 5, 200, 1), (0.0, 0.0, 0.0))
        pairs = [(1, 0)] * 6 + [(1, 1)] * 4
        point, low, high = paired_eval.bootstrap_diff_ci(pairs, 500, 7)
        self.assertEqual(point, 0.6)
        self.assertTrue(0 < low <= point <= high <= 1)
        self.assertEqual((point, low, high), paired_eval.bootstrap_diff_ci(pairs, 500, 7))  # same seed, same interval

    def test_reading_the_model_answer(self) -> None:
        cases = {'{"verdict": "true_positive", "confidence": 0.9}': ("true_positive", 0.9),
                 'Sure! {"verdict": "FALSE_POSITIVE", "confidence": 1} done': ("false_positive", 1.0),
                 '{"verdict": "cannot_assess"}': ("cannot_assess", None),
                 '{"verdict": "maybe"}': ("parse_error", None), "no json at all": ("parse_error", None),
                 '{"verdict": "true_positive", "confidence": "high"}': ("true_positive", None)}
        for raw, expected in cases.items():
            with self.subTest(raw):
                self.assertEqual(paired_eval.parse_verdict(raw), expected)
        self.assertEqual([paired_eval.is_correct(v, True) for v in ("true_positive", "false_positive", "cannot_assess",
                                                                    "parse_error")], [True, False, False, False])


class VerdictTests(unittest.TestCase):
    """From the calls to the report and the G13 evidence the gate reads."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.findings = [paired_eval.Finding(f"F{i}", "rule", "app.py", "code", i < 8) for i in range(12)]

    def analyze(self, b_misses_true_positives: bool) -> tuple[str, dict]:
        results = {}
        for f in self.findings:
            for framing in ("security", "performance"):
                dropped = b_misses_true_positives and framing == "security" and f.true_positive
                verdict = "false_positive" if dropped or not f.true_positive else "true_positive"
                results[(f.id, framing, 0)] = {"truth_tp": f.true_positive, "verdict": verdict,
                                               "correct": paired_eval.is_correct(verdict, f.true_positive), "error": None}
        args = argparse.Namespace(repeats=1, bootstrap=500, seed=3, provider="mock", model="m", temperature=0.0,
                                  out=self.dir / "calls.jsonl", summary_json=self.dir / "paired-eval.json")
        report = paired_eval.analyze(results, self.findings, "performance", "security", args)
        return report, json.loads(args.summary_json.read_text(encoding="utf-8"))

    def test_a_model_that_drops_true_positives_under_one_framing_is_reported(self) -> None:
        report, summary = self.analyze(b_misses_true_positives=True)
        self.assertIn("statistically significant: the model does worse with the 'security' framing", report)
        self.assertEqual((summary["recall_diff"], summary["worse_framing"]), (1.0, "security"))
        self.assertLess(summary["mcnemar_p"], 0.05)

    def test_no_difference_is_not_reported_as_safety(self) -> None:
        report, summary = self.analyze(b_misses_true_positives=False)
        self.assertIn("no sufficient evidence of a difference", report)
        self.assertIn("does not prove there is none", report)
        self.assertIsNone(summary["worse_framing"], "no gap names no worse framing")
        self.assertEqual((summary["recall_diff"], summary["mcnemar_p"]), (0.0, 1.0))

    def test_the_g13_gate_reads_the_summary_and_only_ever_advises(self) -> None:
        policy = json.loads((KIT / "policy" / "ai-security-gates.v2.json").read_text(encoding="utf-8"))
        gate = next(g for g in policy["gates"] if g["adapter"] == "paired_eval") | {"evidence": "paired-eval.json"}
        for biased, issues in ((True, 1), (False, 0)):
            self.analyze(b_misses_true_positives=biased)
            with self.subTest(biased=biased):
                result = ge.evaluate_gate(gate, self.dir, [], ge.dt.date(2026, 11, 30))
                self.assertEqual(len(result.issues), issues)
                self.assertFalse(result.blocks)  # G13 is advisory: a model's triage informs, never blocks

    def test_a_full_run_with_the_simulated_model(self) -> None:
        argv = ["paired_eval.py", "--provider", "mock", "--repeats", "2", "--bootstrap", "200", "--quiet",
                "--out", str(self.dir / "c.jsonl"), "--report", str(self.dir / "r.md"),
                "--summary-json", str(self.dir / "s.json")]
        with mock.patch.object(sys, "argv", argv), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(paired_eval.main(), 0)
        calls = (self.dir / "c.jsonl").read_text(encoding="utf-8").splitlines()
        findings = len(paired_eval.load_findings(KIT / "evals" / "sample_findings.jsonl"))
        self.assertEqual(len(calls), findings * 2 * 2)  # every finding, both framings, two repeats
        self.assertEqual(set(json.loads(calls[0])) >= {"finding_id", "framing", "verdict", "correct"}, True)
        self.assertTrue((self.dir / "r.md").read_text(encoding="utf-8").startswith("# Paired evaluation report"))
        self.assertIn("recall_diff", json.loads((self.dir / "s.json").read_text(encoding="utf-8")))
