# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""Run G1's detect-secrets scan on the whole repository, or only on what a pull request changed.

detect-secrets reads about 0.3 MB of text per second. On a large repository (one measured
had 640 MB of documentation) a full scan takes hours, so G1 timed out and blocked every
pull request. Secret scanners in practice scan the change on a pull request and the
whole repository on the default branch; this does the same:

- `--since ""` (default): the whole repository, exactly as before.
- `--since <ref>`: only files added, copied, modified or renamed since the merge base of
  HEAD and <ref>. The baseline still applies: a candidate in a changed file that the
  baseline already lists is not new.
- `--since <ref>` that git cannot resolve (shallow clone, wrong name): the whole
  repository, with the reason on stderr. Never a silent pass.

Prints detect-secrets' JSON on stdout (the step captures it). With nothing changed it
prints an empty result, because detect-secrets given no files would scan everything.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path


def changed_files(root: Path, since: str) -> list[str] | None:
    """Files present in HEAD that changed since the merge base with `since`, or None when git
    cannot tell (the caller then scans everything)."""
    def git(*args: str) -> str:
        """A git command in the repository; its output."""
        return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True,
                              check=True).stdout
    try:
        base = git("merge-base", "HEAD", since).strip()
        names = git("diff", "--name-only", "-z", "--diff-filter=ACMR", base, "HEAD")
    except (OSError, subprocess.CalledProcessError):
        return None
    return sorted(name for name in names.split("\0") if name)


def main(argv: list[str] | None = None) -> int:
    """Command line: `secrets_scope.py --root R --since REF -- detect-secrets scan [options]`.
    Returns detect-secrets' exit code, or 0 for an empty result."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--since", default="", help="git ref of the pull request's base; empty scans everything")
    parser.add_argument("scan", nargs=argparse.REMAINDER, help="-- then the detect-secrets command")
    args = parser.parse_args(argv)
    scan = args.scan[1:] if args.scan[:1] == ["--"] else args.scan
    if not scan:
        parser.error("give the detect-secrets command after --")

    files = changed_files(args.root, args.since) if args.since else None
    if args.since and files is None:
        print(f"secrets_scope: cannot find the merge base with {args.since!r}; scanning the whole repository",
              file=sys.stderr)
    if files == []:
        print(json.dumps({"results": {}, "aisec_scope": {"since": args.since, "files": 0}}))
        return 0
    if files:
        print(f"secrets_scope: {len(files)} changed file(s) since {args.since}", file=sys.stderr)
    return subprocess.run([*scan, *(files or [])], cwd=args.root, check=False).returncode


if __name__ == "__main__":
    sys.exit(main())
