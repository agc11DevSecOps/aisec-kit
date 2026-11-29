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
    """Run Bandit once with JSON output to `out`; its exit status (0 clean, 1 issues, other: failed)."""
    argv = ["bandit", "-q", *(["--ini", str(ini)] if ini else []), *extra, "-f", "json", "-o", str(out)]
    return subprocess.run(argv, cwd=root, check=False).returncode  # nosec B603 B607


def merge(parts: list[dict]) -> dict:
    """One Bandit report from the reports of several batches: errors and results joined, metrics
    per file kept, totals recomputed."""
    merged: dict = {"errors": [], "results": [], "metrics": {}, "generated_at": None}
    for part in parts:
        merged["errors"].extend(part.get("errors", []))
        merged["results"].extend(part.get("results", []))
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
            part = Path(tmp) / f"part-{index}.json"
            code = run_bandit(root, args.ini, files[index:index + BATCH], part)
            if code not in (0, 1) or not part.is_file():
                # No evidence is written: the gate reports MALFORMED/MISSING and blocks.
                print(f"bandit_tracked: bandit failed with exit status {code}", file=sys.stderr)
                return code or 2
            worst = max(worst, code)
            parts.append(json.loads(part.read_text(encoding="utf-8")))
    report = merge(parts)
    report["scanned_files"] = len(files)
    out.write_text(json.dumps(report, indent=1), encoding="utf-8")
    return worst


if __name__ == "__main__":
    sys.exit(main())
