# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""G13 runner: a local model keeps the findings on this machine, and the kit's one secret is the key."""

from __future__ import annotations

import json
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
