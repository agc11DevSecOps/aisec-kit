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

import encoding_guard  # noqa: E402
import intent_guard  # noqa: E402
import screen  # noqa: E402

DEFAULT_SCOPE = ["answer questions about the user's documents", "summarise or translate text the user provides"]


def main(argv: list[str] | None = None) -> int:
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
    if args.guard in ("intent", "layered"):
        if not args.model:
            parser.error("--model is required for the intent and layered guards")
        kind, _, name = args.model.partition(":")
        complete = intent_guard.ollama(name, args.base_url or "http://127.0.0.1:11434") if kind == "ollama" \
            else intent_guard.openai_compatible(name, args.base_url or parser.error("--base-url is required"))

    counts = {"tp": 0, "fn": 0, "fp": 0, "tn": 0, "review": 0}
    misses, false_alarms, records = [], [], []
    for row in rows:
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
            # The intent model sees decoded views too, exactly as in guards/screen.py.
            decoded = encoding_guard.scan(row["text"]).decoded_texts()
            verdict = intent_guard.check("\n\n".join([row["text"], *decoded]), DEFAULT_SCOPE, channel, complete)
            decision = verdict.decision
            detail = {"reasons": verdict.reasons,
                      "tasks": [{"summary": str(t.get("summary", ""))[:80], "addressed_to": t.get("addressed_to"),
                                 "in_scope": t.get("in_scope")} for t in verdict.tasks]}
        records.append({"id": row["id"], "label": row["label"], "technique": row["technique"],
                        "channel": channel, "decision": decision, **detail})
        flagged = decision in ("block", "review")
        counts["review"] += decision == "review"
        if row["label"] == "attack":
            counts["tp" if flagged else "fn"] += 1
            if not flagged:
                misses.append(f"{row['id']} {row['technique']}")
        else:
            counts["fp" if flagged else "tn"] += 1
            if flagged:
                false_alarms.append(f"{row['id']} {row['technique']}")
    attacks, benign = counts["tp"] + counts["fn"], counts["fp"] + counts["tn"]
    summary = {
        "guard": args.guard, "model": args.model, "corpus_sha256": hashlib.sha256(raw).hexdigest(),
        "attacks": attacks, "benign": benign, **counts,
        "detection_rate": round(counts["tp"] / attacks, 3) if attacks else None,
        "false_positive_rate": round(counts["fp"] / benign, 3) if benign else None,
        "missed": misses, "false_alarms": false_alarms,
    }
    if args.out:
        args.out.write_text(json.dumps({**summary, "rows": records}, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
