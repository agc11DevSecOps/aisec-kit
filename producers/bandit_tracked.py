# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""Run Bandit only on the Python files git knows about (G2).

`bandit -r .` walks everything on disk, including virtual environments, tool
caches and cloned test targets that git ignores. On a working tree that is
slow (hundreds of thousands of files) and wrong: findings in third-party code
would block the gate. This wrapper asks git for tracked files plus untracked
files that are not ignored, and passes exactly those to Bandit.

Outside a git repository it falls back to a recursive scan with exclusions.
The evidence file has Bandit's normal JSON shape.
"""

from __future__ import annotations

import argparse
import json
import subprocess  # nosec B404 - fixed argv, no shell
import sys
import tempfile
from pathlib import Path

FALLBACK_EXCLUDE = "*/.venv*/*,*/venv/*,*/env/*,*/site-packages/*,*/node_modules/*,*/.git/*,*/reports/*,*/__pycache__/*"
BATCH = 400
# What the gate and a reviewer need from each result. Bandit also copies the offending code into
# every result: on a large repository that made the evidence 72 MB (82,000 results, mostly
# `assert` in tests), over the gate's limit, and it put client code into an artifact kept for
# 30 days. The location is enough to find it.
RESULT_FIELDS = ("filename", "line_number", "test_id", "test_name", "issue_severity",
                 "issue_confidence", "issue_text", "issue_cwe")


def git_python_files(root: Path, source: str) -> list[str] | None:
    """Tracked and untracked-but-not-ignored *.py files, or None if not a git repo."""
    spec = "*.py" if source in (".", "", "./") else f"{source.rstrip('/')}/*.py"
    try:
        done = subprocess.run(  # nosec B603 B607
            ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", spec],
            cwd=root, capture_output=True, timeout=120, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if done.returncode != 0:
        return None
    names = [n for n in done.stdout.decode("utf-8", "replace").split("\0") if n]
    return sorted({n for n in names if (root / n).is_file()})


def run_bandit(root: Path, ini: Path | None, extra: list[str], out: Path) -> int:
    """Run Bandit once with JSON output to `out`; its exit status (0 clean, 1 issues, other: failed,
    127 when Bandit is not installed)."""
    argv = ["bandit", "-q", *(["--ini", str(ini)] if ini else []), *extra, "-f", "json", "-o", str(out)]
    try:
        return subprocess.run(argv, cwd=root, check=False, capture_output=True).returncode  # nosec B603 B607
    except OSError:
        return 127


def read_report(path: Path) -> dict | None:
    """Bandit's JSON report, or None when it is missing, empty or not a report."""
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return report if isinstance(report, dict) and isinstance(report.get("results"), list) else None


def scan_batch(root: Path, ini: Path | None, files: list[str], tmp: Path) -> tuple[int, dict | None]:
    """Bandit on a batch of files: (exit status, report). When Bandit cannot write a report for
    the batch (Bandit 1.9 fails on a finding whose code holds an unpaired surrogate), each file
    is retried alone and the ones it cannot report on are listed in `errors`. (status, None) when
    no file at all could be reported on: Bandit itself is broken, and the gate fails closed."""
    out = tmp / "batch.json"
    out.unlink(missing_ok=True)
    code = run_bandit(root, ini, files, out)
    report = read_report(out) if code in (0, 1) else None
    if report is not None or len(files) == 1:
        return code, report
    parts, worst = [], 0
    for name in files:
        code, report = scan_batch(root, ini, [name], tmp)
        if report is None:
            report = {"results": [], "errors": [{"filename": name, "reason":
                      f"Bandit could not write a report for this file (exit status {code})"}]}
        else:
            worst = max(worst, code)
        parts.append(report)
    if all(p["errors"] and not p["results"] and "could not write" in p["errors"][0]["reason"] for p in parts):
        return code, None
    return worst, merge(parts)


def merge(parts: list[dict]) -> dict:
    """One Bandit report from the reports of several batches: errors and results joined, metrics
    per file kept, totals recomputed."""
    merged: dict = {"errors": [], "results": [], "metrics": {}, "generated_at": None}
    for part in parts:
        merged["errors"].extend(part.get("errors", []))
        merged["results"].extend({k: r[k] for k in RESULT_FIELDS if k in r} for r in part.get("results", []))
        merged["generated_at"] = part.get("generated_at", merged["generated_at"])
        for name, value in (part.get("metrics") or {}).items():
            if name != "_totals":
                merged["metrics"][name] = value
    totals: dict = {}
    for value in merged["metrics"].values():
        for key, number in value.items():
            if isinstance(number, (int, float)):
                totals[key] = totals.get(key, 0) + number
    merged["metrics"]["_totals"] = totals
    return merged


def main(argv: list[str] | None = None) -> int:
    """Command line: Bandit's exit status (0 or 1) with the merged report in --out; when Bandit fails,
    its status and no report, so G2 fails closed on missing evidence."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--source", default=".", help="directory inside the repository to scan")
    parser.add_argument("--ini", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    root = args.root.resolve()
    out = args.out if args.out.is_absolute() else root / args.out
    out.parent.mkdir(parents=True, exist_ok=True)

    files = git_python_files(root, args.source)
    if files is None:
        print("bandit_tracked: not a git repository, scanning recursively with exclusions", file=sys.stderr)
        return run_bandit(root, args.ini, ["-r", args.source, "-x", FALLBACK_EXCLUDE], out)
    if not files:
        out.write_text(json.dumps(merge([])), encoding="utf-8")
        return 0

    parts, worst = [], 0
    with tempfile.TemporaryDirectory() as tmp:
        for index in range(0, len(files), BATCH):
            code, part = scan_batch(root, args.ini, files[index:index + BATCH], Path(tmp))
            if part is None:
                # No evidence is written: the gate reports MISSING and blocks.
                print(f"bandit_tracked: bandit failed with exit status {code}", file=sys.stderr)
                return code or 2
            worst = max(worst, code)
            parts.append(part)
    report = merge(parts)
    report["scanned_files"] = len(files)
    unread = [e.get("filename") for e in report["errors"]]
    if unread:
        print(f"bandit_tracked: {len(unread)} file(s) Bandit could not analyse (listed in errors): "
              + ", ".join(map(str, unread[:5])), file=sys.stderr)
    out.write_text(json.dumps(report, separators=(",", ":")), encoding="utf-8")
    return worst


if __name__ == "__main__":
    sys.exit(main())
