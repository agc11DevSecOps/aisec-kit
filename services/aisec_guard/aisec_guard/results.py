# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""Clean an MCP `tools/call` result so it stays a valid result for the agent.

Pure functions, no gRPC and no model: `flagged` is injected. Everything the agent can read is
checked: text blocks, the text of embedded resources and every string inside `structuredContent`.
Text is scrubbed line by line (guards/screen.py `scrub`); what cannot be pinpointed is replaced by
WITHHELD. Strings stay strings, so a result keeps matching the tool's output schema (MCP clients
validate it). The same text is checked once per result: tools often repeat it in content and
structuredContent. Blocks the guard cannot read (images, audio, binary resources) follow
`non_text`: "pass" or "withhold".
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable

WITHHELD = "[resultado retirado: instrucción detectada]"


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def clean_tool_result(result: dict, flagged: Callable[[str], bool], scrub: Callable[..., dict],
                      non_text: str = "pass") -> tuple[dict | None, dict]:
    """Return (new_result or None when nothing changed, report). The report never holds content."""
    if not isinstance(result, dict):
        raise ValueError("tools/call result must be a JSON object")
    report = {"blocks": 0, "scrubbed": 0, "withheld": 0, "removed_lines": 0, "guard_calls": 0,
              "structured": "absent", "sha256": []}
    memo: dict[str, dict] = {}

    def check(text: str) -> tuple[str | None, str]:
        """(replacement or None if allowed, decision), counted once per distinct text."""
        if text not in memo:
            outcome = scrub(text, flagged)
            memo[text] = outcome
            report["guard_calls"] += outcome["calls"]
            report["sha256"].append(_sha(text))
            if outcome["decision"] != "allow":
                report["scrubbed" if outcome["decision"] == "scrubbed" else "withheld"] += 1
                report["removed_lines"] += outcome["removed_lines"]
        outcome = memo[text]
        if outcome["decision"] == "allow":
            return None, "allow"
        return (outcome["text"] if outcome["decision"] == "scrubbed" else WITHHELD), outcome["decision"]

    changed = False
    new_content = []
    for block in result.get("content") or []:
        report["blocks"] += 1
        kind = block.get("type") if isinstance(block, dict) else None
        if kind == "text" and isinstance(block.get("text"), str):
            replacement, _ = check(block["text"])
            if replacement is None:
                new_content.append(block)
            else:
                new_content.append({**block, "text": replacement})
                changed = True
        elif kind == "resource" and isinstance((block.get("resource") or {}).get("text"), str):
            replacement, _ = check(block["resource"]["text"])
            if replacement is None:
                new_content.append(block)
            else:
                new_content.append({**block, "resource": {**block["resource"], "text": replacement}})
                changed = True
        elif non_text == "withhold":
            new_content.append({"type": "text", "text": WITHHELD})
            report["withheld"] += 1
            changed = True
        else:
            new_content.append(block)

    new_result = dict(result)
    if "content" in result:
        new_result["content"] = new_content
    if result.get("structuredContent") is not None:
        structured_changed = False

        def walk(value):
            nonlocal structured_changed
            if isinstance(value, str):
                replacement, _ = check(value)
                if replacement is not None:
                    structured_changed = True
                    return replacement
                return value
            if isinstance(value, list):
                return [walk(v) for v in value]
            if isinstance(value, dict):
                return {k: walk(v) for k, v in value.items()}
            return value  # numbers, booleans, null carry no instructions

        new_structured = walk(result["structuredContent"])
        report["structured"] = "scrubbed" if structured_changed else "allow"
        if structured_changed:
            new_result["structuredContent"] = new_structured
            changed = True
    return (new_result if changed else None), report
