# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""Check that a client's run reached a verdict on the named gates, whatever the verdict.

Used by CI jobs that prove a path works end to end (for example G8 against a tiny model on
CPU): the model may well fail the corpus, and that is fine. What must not happen is a gate
that never got its evidence (missing, malformed, timed out): then the path itself is broken.

    python tools/check_client_path.py reports/aisec/report-evaluation.json G8-guardrail-regression

Exit 0 when every named gate passed or failed on real evidence; 1 otherwise.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

JUDGED = {"pass", "fail"}


def unjudged(report: dict, gates: list[str]) -> list[str]:
    """The named gates that did not reach a verdict on evidence, with their status."""
    status = {g.get("gate_id"): g.get("status") for g in report.get("gates", [])}
    return [f"{gate}: {status.get(gate, 'not in the report')}" for gate in gates if status.get(gate) not in JUDGED]


def main(argv: list[str] | None = None) -> int:
    """Command line: the report, then the gate ids that must have been judged."""
    args = sys.argv[1:] if argv is None else argv
    if len(args) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        report = json.loads(Path(args[0]).read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        print(f"check_client_path: no report: {error}", file=sys.stderr)
        return 1
    problems = unjudged(report, args[1:])
    for problem in problems:
        print(f"check_client_path: not judged on evidence: {problem}", file=sys.stderr)
    if not problems:
        print("check_client_path: " + ", ".join(args[1:]) + " judged on real evidence")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
