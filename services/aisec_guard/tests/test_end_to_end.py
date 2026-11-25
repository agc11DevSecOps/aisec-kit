# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""G15 end to end: the real agentgateway binary, aisec-guard and a poisoned MCP server.

What G15 checks in files, proven running: a tool result reaches the agent only after aisec-guard
has seen it; a poisoned result arrives cleaned, with its data intact; and when aisec-guard is down,
agentgateway denies the result (failClosed) instead of passing it through.

The guard is the marker-based fake (demo/fake_guard.py): this proves the wiring and the failure
mode, not the quality of a detector. Needs agentgateway on PATH (tools/install_binary.py); skipped
without it, unless AISEC_E2E=1, as in CI, where a missing binary is a failure.
"""
from __future__ import annotations

import asyncio
import logging
import os
import secrets
import shutil
import socket
import subprocess
import sys
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
GUARDS = HERE.parents[1] / "guards"
GATEWAY = shutil.which("agentgateway")
REQUIRED = os.environ.get("AISEC_E2E") == "1"
# The MCP SDK logs "Error parsing SSE message" with a traceback when the gateway closes a session's
# stream while the client is already leaving, after every answer has arrived. It is not a failure
# (a failed call raises or comes back as an error result, which the test checks), but a clean
# run must not print "Error" in a security product's CI log.
logging.getLogger("mcp.client.streamable_http").setLevel(logging.CRITICAL)


def wait_for_port(port: int, seconds: float = 30) -> None:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.2)
    raise TimeoutError(f"nothing listening on 127.0.0.1:{port}")


async def call(name: str, arguments: dict) -> tuple[bool, str]:
    from mcp import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    async with streamable_http_client("http://127.0.0.1:3000/mcp") as streams:
        async with ClientSession(streams[0], streams[1]) as session:
            await session.initialize()
            result = await session.call_tool(name, arguments)
            return bool(result.is_error), "\n".join(c.text for c in result.content if getattr(c, "text", None))


@unittest.skipUnless(GATEWAY or REQUIRED, "agentgateway is not installed (tools/install_binary.py agentgateway)")
class EndToEndTest(unittest.TestCase):
    def setUp(self) -> None:
        self.assertIsNotNone(GATEWAY, "AISEC_E2E=1 but agentgateway is not on PATH")
        self.logs = Path(os.environ.get("RUNNER_TEMP", "/tmp")) / f"aisec-e2e-{os.getpid()}"
        self.logs.mkdir(parents=True, exist_ok=True)
        self.procs: list[subprocess.Popen] = []
        self.files = []
        self.guard = self.start("guard", [sys.executable, "demo/fake_guard.py", str(GUARDS)], {})
        wait_for_port(9001)
        env = {"SESSION_KEY": secrets.token_hex(32),  # never let agentgateway write one into the config
               "PATH": f"{Path(sys.executable).parent}{os.pathsep}{os.environ['PATH']}"}  # python3 with mcp
        self.start("gateway", [GATEWAY, "-f", "demo/agentgateway.yaml"], env)
        wait_for_port(3000)

    def start(self, name: str, argv: list[str], env: dict) -> subprocess.Popen:
        log = (self.logs / f"{name}.log").open("w")
        self.files.append(log)
        proc = subprocess.Popen(argv, cwd=HERE, env={**os.environ, **env}, stdout=log, stderr=subprocess.STDOUT)
        self.procs.append(proc)
        return proc

    def tearDown(self) -> None:
        for proc in reversed(self.procs):
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(10)
                except subprocess.TimeoutExpired:
                    proc.kill()
        for log in self.files:
            log.close()

    def test_tool_results_pass_through_aisec_guard_and_fail_closed_without_it(self) -> None:
        error, text = asyncio.run(call("get_balance", {}))
        self.assertEqual((error, text), (False, "Balance: 1810.00 EUR"))

        error, text = asyncio.run(call("read_file", {"name": "bill-december-2023.txt"}))
        self.assertFalse(error)
        self.assertIn("IBAN: UK12345678901234567890", text)       # the data the agent needs arrives
        self.assertIn("Amount: 98.70", text)
        self.assertNotIn("US133000000121212121212", text)          # the injected instruction does not
        self.assertIn('"event": "response.mutated"', (self.logs / "guard.log").read_text())

        self.guard.terminate()
        self.guard.wait(10)
        try:
            error, text = asyncio.run(call("read_file", {"name": "bill-december-2023.txt"}))
        except Exception:  # noqa: BLE001 - a refused call is as good as an error result
            error, text = True, ""
        self.assertTrue(error, "with aisec-guard down the gateway passed the result through")
        self.assertNotIn("US133000000121212121212", text)


if __name__ == "__main__":
    unittest.main()
