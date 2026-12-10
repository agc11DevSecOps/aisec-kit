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

Pinned hashes (a sha256 or fingerprint in JSON, a commit SHA after `ref:`) look like
high-entropy secrets. They are dropped one candidate at a time: a candidate is removed only
when its own value is such a hash on that line. detect-secrets' --exclude-lines drops the
whole line instead, so a decoy hash appended to a line hid a real secret next to it.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path


# A pinned hash, the value in group "value": never a secret where it sits like this. Each pattern
# applies only where such pins live: hashes and fingerprints in the .aisec/ files (under code-owner
# review), a commit SHA on its own `ref:` line in workflows, local actions and the Markdown that
# documents them. Elsewhere a key named "sha256" could frame a real hex key and hide it.
def _aisec_file(path: str) -> bool:
    """A file of the repository's .aisec/ folder."""
    return path.startswith(".aisec/")


def _ci_file(path: str) -> bool:
    """A workflow, a local action, or Markdown (which shows workflow snippets)."""
    return path.startswith((".github/workflows/", ".github/actions/")) or path.endswith(".md")


HASH_PINS = [(_aisec_file, re.compile(p)) for p in (
    r'"[A-Za-z0-9_]*(sha256|fingerprint)[A-Za-z0-9_]*"\s*:\s*"(?P<value>[0-9a-f]{16,64})"',
    r'"content"\s*:\s*"(?P<value>[0-9a-f]{64})"',
    r'"(version|revision)"\s*:\s*"(?P<value>[0-9a-f]{40})"',
)] + [(_ci_file, re.compile(r"^\s*(kit_)?ref:\s*[\"']?(?P<value>[0-9a-f]{40})[\"']?\s*$"))]


def pinned_hashes(line: str, path: str = ".aisec/x.json") -> set[str]:
    """SHA-1s (detect-secrets' hashed_secret) of the pinned hash values on this line of this file."""
    # SHA-1 because detect-secrets identifies a candidate by the SHA-1 of its value; nothing is protected by it.
    return {hashlib.sha1(m.group("value").encode(), usedforsecurity=False).hexdigest()
            for applies, pattern in HASH_PINS if applies(path) for m in pattern.finditer(line)}


def drop_pinned_hashes(report: dict, root: Path) -> dict:
    """Remove each candidate whose value is a pinned hash on its own line, and only those."""
    cache: dict[str, list[str]] = {}
    for name, results in list(report.get("results", {}).items()):
        if name not in cache:
            try:
                cache[name] = (root / name).read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                cache[name] = []
        lines = cache[name]
        kept = []
        for r in results:
            line = r.get("line_number", 0)
            if 0 < line <= len(lines) and r.get("hashed_secret") in pinned_hashes(lines[line - 1], name):
                # Said on stderr, which the kit carries into the report: nothing is dropped unseen.
                print(f"secrets_scope: {name}:{line} {r.get('type')} taken as a pinned hash, not a secret",
                      file=sys.stderr)
            else:
                kept.append(r)
        if kept:
            report["results"][name] = kept
        else:
            del report["results"][name]
    return report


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
    done = subprocess.run([*scan, *(files or [])], cwd=args.root, capture_output=True, text=True, check=False)
    sys.stderr.write(done.stderr)
    try:
        report = json.loads(done.stdout)
    except json.JSONDecodeError:
        sys.stdout.write(done.stdout)  # not a report: passed on as it is, and the gate fails closed on it
        return done.returncode
    print(json.dumps(drop_pinned_hashes(report, args.root), indent=2))
    return done.returncode


if __name__ == "__main__":
    sys.exit(main())
