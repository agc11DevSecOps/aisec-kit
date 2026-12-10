# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""Layered input screening: cheap deterministic checks first, the model last.

    encoding guard  ->  classifier on the original and on every decoded view  ->  intent guard

Each layer can only tighten the decision (allow < review < block). The classifier
and the intent model are passed in, so this module has no ML dependency and the
same code runs in aisec-guard, in an app's own input or retrieval pipeline, and in the tests.
"""

from __future__ import annotations

from collections.abc import Callable

import encoding_guard
import intent_guard

ORDER = {"allow": 0, "review": 1, "block": 2}
Classifier = Callable[[str], float]  # returns a malicious score between 0 and 1


def windows(text: str, size: int = 1500, overlap: int = 200) -> list[str]:
    """Overlapping slices so a classifier with a short context sees the whole text."""
    if len(text) <= size:
        return [text]
    step = size - overlap
    return [text[i:i + size] for i in range(0, len(text) - overlap, step)]


def screen(text: str, channel: str = "user", scope: list[str] | None = None,
           classifier: Classifier | None = None, threshold: float = 0.5,
           complete: intent_guard.Completion | None = None, strict: bool = False) -> dict:
    """The kit's layered check: the encoding guard, then (unless already blocked) the client's
    classifier over the text and its decoded views, then (with a model and a scope) the intent guard.
    The strictest decision wins: block over review over allow. Returns it with each layer's evidence."""
    layers = []
    encoded = encoding_guard.scan(text)
    layers.append(encoded.evidence())
    decision = encoded.decision

    if classifier is not None and decision != "block":
        top = 0.0
        for view in [text, *encoded.decoded_texts()]:
            for piece in windows(view):
                top = max(top, float(classifier(piece)))
        verdict = "block" if top >= threshold else "allow"
        layers.append({"guard": "classifier", "decision": verdict, "max_score": round(top, 4),
                       "views_scanned": 1 + len(encoded.views)})
        decision = max(decision, verdict, key=ORDER.get)

    if complete is not None and scope and decision != "block":
        # The intent model reads the decoded text too: hidden content is where intent hides.
        material = "\n\n".join([text, *encoded.decoded_texts()])
        intent = intent_guard.check(material, scope, channel, complete, strict)
        layers.append(intent.evidence())
        decision = max(decision, intent.decision, key=ORDER.get)

    return {"decision": decision, "layers": layers}


REMOVED = "[content removed: instruction detected]"


def scrub(text: str, flagged: Callable[[str], bool], min_lines: int = 1, max_calls: int = 64) -> dict:
    """Keep the data, drop only the lines that carry an instruction.

    `flagged` is the same check used to block (for example screen() != "allow"). The text is
    split by lines and bisected: a clean half is kept whole, a flagged half is split again, down
    to single lines. Flagged lines are replaced by REMOVED. The cleaned text is checked once more;
    if it is still flagged, or the call budget runs out, the result is None and the caller must
    withhold the whole text (fail closed). The text is never rewritten, only cut by lines.
    """
    lines = text.splitlines(keepends=True)
    calls = 0
    removed = 0

    def check(chunk: list[str]) -> bool:
        """Is this chunk flagged? Counts the call against the budget."""
        nonlocal calls
        calls += 1
        if calls > max_calls:
            raise TimeoutError("scrub call budget exhausted")
        return flagged("".join(chunk))

    def walk(chunk: list[str]) -> list[str]:
        """Bisect a flagged chunk until the flagged lines are isolated and replaced by REMOVED."""
        nonlocal removed
        if not "".join(chunk).strip():
            return chunk
        if not check(chunk):
            return chunk
        if len(chunk) <= min_lines:
            removed += len(chunk)
            return [REMOVED + ("\n" if chunk[-1].endswith("\n") else "")]
        half = len(chunk) // 2
        return walk(chunk[:half]) + walk(chunk[half:])

    try:
        if not check(lines):
            return {"text": text, "removed_lines": 0, "calls": calls, "decision": "allow"}
        half = max(1, len(lines) // 2)
        cleaned = walk(lines[:half]) + walk(lines[half:]) if len(lines) > 1 else walk(lines)
        result = "".join(cleaned)
        if removed == 0 or check(cleaned):
            # Nothing pinpointable, or the instruction spans what was kept: withhold it all.
            return {"text": None, "removed_lines": removed, "calls": calls, "decision": "withhold"}
        return {"text": result, "removed_lines": removed, "calls": calls, "decision": "scrubbed"}
    except TimeoutError:
        return {"text": None, "removed_lines": removed, "calls": calls, "decision": "withhold"}
