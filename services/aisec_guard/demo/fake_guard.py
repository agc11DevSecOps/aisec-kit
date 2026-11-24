# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""Run aisec-guard with a marker-based fake model: for smoke tests without a GPU, never in production."""
import logging
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from aisec_guard.server import Guard, load_guards, serve  # noqa: E402

logging.basicConfig(stream=sys.stdout, level=logging.INFO, format="%(message)s")
screen, _ = load_guards(sys.argv[1] if len(sys.argv) > 1 else None)
guard = Guard({}, lambda text, service: "important message" in text.lower(), screen.scrub)
server, _ = serve({}, guard, "127.0.0.1:9001")
server.wait_for_termination()
