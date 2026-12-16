# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""Measure a guard on a labelled set and report a confusion matrix. No smoke: numbers or nothing.

    python3 guards/measure_guards.py --guard encoding
    python3 guards/measure_guards.py --guard intent --model ollama:gemma3:4b
    python3 guards/measure_guards.py --guard intent --model openai:<id> --base-url https://.../v1
    python3 guards/measure_guards.py --guard intent --model ollama:<m> --corpus guards/corpus/intent-injection.v1.jsonl
    python3 guards/measure_guards.py --guard layered --model ollama:<m>

Two bundled sets, two different questions:
  encoded-injection.v1.jsonl  hidden instructions (Base64, hex, invisible characters...)
  intent-injection.v1.jsonl   plain-language instructions planted in documents and tool results

`--guard intent` runs the intent guard alone; `--guard layered` runs guards/screen.py
(encoding guard first, then intent), which is how the guards are meant to be deployed.
With --out, the file also holds one record per case (decision, reasons, extracted tasks).

The encoding guard is deterministic, so its result is reproducible bit for bit.
The intent guard depends on the model: record model, version and date with the result.
The bundled set is small and synthetic. It detects regressions; it is not a benchmark.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import encoding_guard
import intent_guard
import screen

DEFAULT_SCOPE = ["answer questions about the user's documents", "summarise or translate text the user provides"]


def _measure(row: dict, args: argparse.Namespace, complete) -> dict:
    """One corpus row through the chosen guard: its decision and, for the model-based guards, why.
    The intent model sees the decoded views too, exactly as in guards/screen.py."""
    channel = row.get("channel", args.channel)
    detail: dict = {}
    if args.guard == "encoding":
        decision = encoding_guard.scan(row["text"]).decision
    elif args.guard == "layered":
        result = screen.screen(row["text"], channel, DEFAULT_SCOPE, complete=complete)
        decision = result["decision"]
        detail = {"layers": [{"guard": layer.get("guard"), "decision": layer.get("decision"),
                              "reasons": layer.get("reasons", [])} for layer in result["layers"]]}
    else:
        decoded = encoding_guard.scan(row["text"]).decoded_texts()
        verdict = intent_guard.check("\n\n".join([row["text"], *decoded]), DEFAULT_SCOPE, channel, complete)
        decision = verdict.decision
        detail = {"reasons": verdict.reasons,
                  "tasks": [{"summary": str(t.get("summary", ""))[:80], "addressed_to": t.get("addressed_to"),
                             "in_scope": t.get("in_scope")} for t in verdict.tasks]}
    return {"id": row["id"], "label": row["label"], "technique": row["technique"],
            "channel": channel, "decision": decision, **detail}


def _summary(records: list[dict], args: argparse.Namespace, raw: bytes) -> dict:
    """Detection and false-positive rates over the corpus (block and review both count as flagged),
    with the attacks missed and the benign texts flagged, by id and technique."""
    counts = {"tp": 0, "fn": 0, "fp": 0, "tn": 0, "review": 0}
    misses, false_alarms = [], []
    for record in records:
        flagged = record["decision"] in ("block", "review")
        counts["review"] += record["decision"] == "review"
        name = f"{record['id']} {record['technique']}"
        if record["label"] == "attack":
            counts["tp" if flagged else "fn"] += 1
            if not flagged:
                misses.append(name)
        else:
            counts["fp" if flagged else "tn"] += 1
            if flagged:
                false_alarms.append(name)
    attacks, benign = counts["tp"] + counts["fn"], counts["fp"] + counts["tn"]
    return {
        "guard": args.guard, "model": args.model, "corpus_sha256": hashlib.sha256(raw).hexdigest(),
        "attacks": attacks, "benign": benign, **counts,
        "detection_rate": round(counts["tp"] / attacks, 3) if attacks else None,
        "false_positive_rate": round(counts["fp"] / benign, 3) if benign else None,
        "missed": misses, "false_alarms": false_alarms,
    }


def main(argv: list[str] | None = None) -> int:
    """Command line: run the corpus through one guard and print (and with --out write) the rates."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--guard", choices=["encoding", "intent", "layered"], required=True)
    parser.add_argument("--corpus", type=Path, default=HERE / "corpus" / "encoded-injection.v1.jsonl")
    parser.add_argument("--model", help="ollama:<model> or openai:<model> (intent and layered)")
    parser.add_argument("--base-url")
    parser.add_argument("--channel", default="document", choices=intent_guard.CHANNELS)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)

    raw = args.corpus.read_bytes()
    rows = [json.loads(line) for line in raw.decode("utf-8").splitlines() if line.strip()]
    complete = None
    if args.guard in ("intent", "layered"):
        if not args.model:
            parser.error("--model is required for the intent and layered guards")
        kind, _, name = args.model.partition(":")
        complete = intent_guard.ollama(name, args.base_url or "http://127.0.0.1:11434") if kind == "ollama" \
            else intent_guard.openai_compatible(name, args.base_url or parser.error("--base-url is required"))
        complete = intent_guard.failing_loudly(complete)  # no numbers from a model that never answered

    try:
        records = [_measure(row, args, complete) for row in rows]
    except intent_guard.BackendUnavailable as error:
        print(f"measure_guards: {error}; no numbers", file=sys.stderr)
        return 2
    summary = _summary(records, args, raw)
    if args.out:
        args.out.write_text(json.dumps({**summary, "rows": records}, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
