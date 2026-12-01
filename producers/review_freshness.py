# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""Decide when an expensive, model-driven review is due: AI threat model, AI pentest.

A threat model or an agentic pentest (Strix) costs tokens, hours and a human
review, so it must not run on every pipeline execution. It is due only when:

- it was never done and recorded, or
- the files it reviewed changed (architecture, agent manifest, MCP config, prompts, API routes), or
- its record is older than the allowed age.

This producer hashes the declared input files and compares them with the record
a person committed after reviewing the last run. It writes evidence for the gate
engine and, optionally, `<id>_due=true|false` lines for a CI system. It never
runs the review itself and never calls a model.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import sys
from pathlib import Path

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "reports", "work"}


def inputs_digest(root: Path, patterns: list[str]) -> tuple[str, int]:
    """One SHA-256 over the files a review covered (name and content, symlinks and tool folders
    left out), and how many there are."""
    files: dict[str, str] = {}
    for pattern in patterns:
        for path in root.glob(pattern):
            rel = path.relative_to(root)
            if path.is_file() and not path.is_symlink() and not set(rel.parts) & SKIP_DIRS:
                files[rel.as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    lines = "".join(f"{name}\0{digest}\n" for name, digest in sorted(files.items()))
    return hashlib.sha256(lines.encode("utf-8")).hexdigest(), len(files)


def evaluate(root: Path, config: dict, today: dt.date) -> dict:
    """Each declared review with whether it is due and why: never recorded, record malformed, inputs
    changed since, review date invalid or in the future, or older than max_age_days."""
    reviews = []
    for item in config.get("reviews", []):
        digest, count = inputs_digest(root, item["inputs"])
        record_path = root / item["record"]
        record = None
        if record_path.is_file():
            try:
                record = json.loads(record_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                record = {"malformed": True}
        reasons = []
        if record is None:
            reasons.append("never_recorded")
        elif record.get("malformed"):
            reasons.append("record_malformed")
        else:
            if record.get("inputs_sha256") != digest:
                reasons.append("inputs_changed_since_review")
            try:
                age = (today - dt.date.fromisoformat(str(record.get("reviewed_on")))).days
            except ValueError:
                age = None
            if age is None or age < 0:
                reasons.append("invalid_review_date")
            elif age > int(item.get("max_age_days", 180)):
                reasons.append("review_expired")
        reviews.append({"id": item["id"], "input_files": count, "current_inputs_sha256": digest,
                        "max_age_days": int(item.get("max_age_days", 180)), "record": record,
                        "due": bool(reasons), "due_reasons": reasons})
    return {"producer": "review-freshness", "evaluated_on": today.isoformat(), "reviews": reviews}


def main(argv: list[str] | None = None) -> int:
    """Command line: G14 evidence to --out and, with --ci-output, `<id>_due=true|false` lines. Always 0."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--ci-output", type=Path, help="append <id>_due=true|false lines (e.g. $GITHUB_OUTPUT)")
    parser.add_argument("--today")
    args = parser.parse_args(argv)
    root = args.root.resolve()
    today = dt.date.fromisoformat(args.today) if args.today else dt.datetime.now(dt.UTC).date()  # UTC, as the gates
    report = evaluate(root, json.loads(args.config.read_text(encoding="utf-8")), today)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if args.ci_output:
        with args.ci_output.open("a", encoding="utf-8") as handle:
            for review in report["reviews"]:
                handle.write(f"{review['id'].replace('-', '_')}_due={'true' if review['due'] else 'false'}\n")
    for review in report["reviews"]:
        state = "DUE: " + ", ".join(review["due_reasons"]) if review["due"] else "current"
        print(f"{review['id']:<16} {state}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
