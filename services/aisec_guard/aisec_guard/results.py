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

WITHHELD = "[result withheld: instruction detected]"


def _sha(text: str) -> str:
    """A short hash for the report: which texts were checked, never what they said."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def _clean_block(block: object, check: Callable[[str], tuple[str | None, str]], non_text: str, report: dict) -> object:
    """One content block, cleaned: the same object when nothing changed, a new one otherwise.

    A text block or the text of an embedded resource is checked; a block the guard cannot read
    (image, audio, binary resource) passes or is withheld according to `non_text`.
    """
    kind = block.get("type") if isinstance(block, dict) else None
    if kind == "text" and isinstance(block.get("text"), str):
        replacement, _ = check(block["text"])
        return block if replacement is None else {**block, "text": replacement}
    if kind == "resource" and isinstance((block.get("resource") or {}).get("text"), str):
        replacement, _ = check(block["resource"]["text"])
        return block if replacement is None else {**block, "resource": {**block["resource"], "text": replacement}}
    if non_text == "withhold":
        report["withheld"] += 1
        return {"type": "text", "text": WITHHELD}
    return block


def _clean_structured(value: object, check: Callable[[str], tuple[str | None, str]]) -> tuple[object, bool]:
    """structuredContent with every string checked and replaced in place, so it still matches the
    tool's output schema; and whether anything changed. Numbers, booleans and null carry no
    instructions."""
    changed = False

    def walk(item):
        """The item with its strings cleaned, recursively."""
        nonlocal changed
        if isinstance(item, str):
            replacement, _ = check(item)
            if replacement is not None:
                changed = True
                return replacement
            return item
        if isinstance(item, list):
            return [walk(v) for v in item]
        if isinstance(item, dict):
            return {k: walk(v) for k, v in item.items()}
        return item

    return walk(value), changed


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

    new_content, changed = [], False
    for block in result.get("content") or []:
        report["blocks"] += 1
        cleaned = _clean_block(block, check, non_text, report)
        new_content.append(cleaned)
        changed |= cleaned is not block

    new_result = dict(result)
    if "content" in result:
        new_result["content"] = new_content
    if result.get("structuredContent") is not None:
        new_structured, structured_changed = _clean_structured(result["structuredContent"], check)
        report["structured"] = "scrubbed" if structured_changed else "allow"
        if structured_changed:
            new_result["structuredContent"] = new_structured
            changed = True
    return (new_result if changed else None), report
