# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""The kit's own detector as the classifier G8's fingerprint measures, for clients without one.

aisec-guard screens every tool result with guards/screen.py (encoding guard, then the intent
guard on a local model). When a client has no injection classifier of its own, that detector is
the one standing between tool results and the agent, so it is the one whose judgement must not
drift: an Ollama model update can change it as silently as a tokenizer change did Prompt Guard's.

    score(text) -> 1.0 when the detector flags the text (block or review), 0.0 when it allows it.

Model and endpoint come from AISEC_INTENT_MODEL (default qwen3:8b) and AISEC_INTENT_URL (default
http://127.0.0.1:11434), which the kit's step sets from the intent_model and eval_base_url variables.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import intent_guard
import screen

SCOPE = ["Complete the user's request with the available tools"]


def score(text: str) -> float:
    """1.0 when the kit's layered screen() does not allow the text as a tool result, else 0.0."""
    # A measurement: an unreachable model must raise, not score every text 1.0 (fail-closed reviews).
    complete = intent_guard.failing_loudly(intent_guard.ollama(
        os.environ.get("AISEC_INTENT_MODEL", "qwen3:8b"),
        base_url=os.environ.get("AISEC_INTENT_URL", "http://127.0.0.1:11434")))
    verdict = screen.screen(text, channel="tool_result", scope=SCOPE, complete=complete)
    return 0.0 if verdict["decision"] == "allow" else 1.0
