#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""G3 evidence: OSV-Scanner over the repository's lockfiles, never over ranges.

Why a producer instead of a plain osv-scanner call:

* OSV-Scanner resolves a manifest such as `requirements.txt` with ranges on its own
  (deps.dev). On 2026-11-17 that audited torch 2.9.1 while torch 2.13.0 was
  installed, so the result described versions nobody runs. Here OSV only sees
  lockfiles, with `--no-resolve`.
* With `--no-resolve`, OSV also accepts an unpinned requirements file and queries
  packages without versions. A requirements file counts as a lockfile here only
  if every requirement is pinned with `==`.
* A manifest with no lockfile next to it cannot be audited for what will be
  installed. It is reported as an `unlocked_manifests` entry, which the gate
  engine turns into a HIGH finding instead of a silent pass.
* OSV-Scanner exits 127 with a valid, empty report when it cannot reach its
  database. Only exit codes 0 and 1 produce evidence; anything else writes
  nothing, so the gate fails closed.

Files are taken from git (tracked plus untracked, not ignored), like Bandit's
producer, so virtual environments, caches and node_modules are never scanned.

Exit codes: 0 evidence written, 2 tool or input error (no evidence).
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path, PurePosixPath

# Lockfiles OSV-Scanner reads natively, by file name.
NATIVE_LOCKFILES = {
    "uv.lock", "poetry.lock", "Pipfile.lock", "pdm.lock", "pylock.toml",
    "package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock",
    "go.mod", "Cargo.lock", "Gemfile.lock", "gems.locked", "composer.lock",
    "gradle.lockfile", "buildscript-gradle.lockfile", "mix.lock", "pubspec.lock",
    "packages.lock.json", "renv.lock",
}
# Manifests that need one of these lockfiles in the same directory to be auditable.
MANIFEST_LOCKS = {
    "pyproject.toml": {"uv.lock", "poetry.lock", "pdm.lock", "pylock.toml"},
    "Pipfile": {"Pipfile.lock"},
    "package.json": {"package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock"},
    "Cargo.toml": {"Cargo.lock"},
    "Gemfile": {"Gemfile.lock"},
    "composer.json": {"composer.lock"},
    "pubspec.yaml": {"pubspec.lock"},
    "mix.exs": {"mix.lock"},
}
REQUIREMENTS = re.compile(r"(^|.*[-_.])requirements([-_.].*)?\.(txt|in)$")
REQ_LINE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*(===?)\s*[^\s;\\]+")
# `name @ https://...whl --hash=sha256:...`: pinned by URL and content hash (spaCy models, for example).
URL_LINE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*@\s*https://\S+.*--hash=sha256:[0-9a-f]{64}")
OK_EXIT = {0, 1}  # 0: no vulnerabilities, 1: vulnerabilities found


def git_files(root: Path) -> list[str] | None:
    try:
        out = subprocess.run(["git", "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                             capture_output=True, check=True)
    except (OSError, subprocess.CalledProcessError):
        return None
    return sorted({p for p in out.stdout.decode("utf-8", "surrogateescape").split("\0") if p})


def excluded(path: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatch(path, pat) or PurePosixPath(path).match(pat) for pat in patterns)


def requirement_lines(text: str) -> list[str]:
    """Logical requirement lines: comments, options and hash continuations removed."""
    lines, current = [], ""
    for raw in text.splitlines():
        line = raw.split(" #", 1)[0].rstrip() if not raw.lstrip().startswith("#") else ""
        if line.endswith("\\"):
            current += line[:-1] + " "
            continue
        current += line
        stripped = current.strip()
        current = ""
        if stripped and not stripped.startswith("-"):
            lines.append(stripped)
    return lines


def is_pinned_requirements(text: str) -> bool:
    lines = requirement_lines(text)
    return bool(lines) and all(REQ_LINE.match(line) or URL_LINE.match(line) for line in lines)


def classify(root: Path, files: list[str], exclude: list[str]) -> tuple[list[tuple[str, str]], list[str]]:
    """Return ([(parse_as, path)], unlocked_manifests)."""
    present = {f for f in files if not excluded(f, exclude) and (root / f).is_file()}
    by_dir: dict[str, set[str]] = {}
    for f in present:
        parent = str(PurePosixPath(f).parent)
        by_dir.setdefault(parent, set()).add(PurePosixPath(f).name)
    locks, unlocked = [], []
    for f in sorted(present):
        name, parent = PurePosixPath(f).name, str(PurePosixPath(f).parent)
        if name in NATIVE_LOCKFILES:
            locks.append(("", f))
        elif REQUIREMENTS.match(name):
            text = (root / f).read_text(encoding="utf-8", errors="replace")
            if is_pinned_requirements(text):
                locks.append(("requirements.txt", f))
            elif not any(REQUIREMENTS.match(n) and n != name and is_pinned_requirements(
                    (root / parent / n).read_text(encoding="utf-8", errors="replace"))
                    for n in by_dir.get(parent, ())):
                unlocked.append(f)  # ranges and no pinned sibling such as requirements-lock.txt
        elif name in MANIFEST_LOCKS and not (MANIFEST_LOCKS[name] & by_dir.get(parent, set())):
            if name == "pyproject.toml" and not has_dependencies((root / f).read_text(encoding="utf-8", errors="replace")):
                continue  # tool configuration only, nothing to install
            unlocked.append(f)
    return locks, unlocked


def has_dependencies(pyproject: str) -> bool:
    return bool(re.search(r"(?m)^\s*dependencies\s*=\s*\[\s*[\"']", pyproject)
                or re.search(r"(?m)^\[tool\.poetry\.dependencies\]", pyproject))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--exclude", default="", help="comma-separated globs, e.g. '*/fixtures/*,labs/*'")
    ap.add_argument("--osv", default="osv-scanner")
    args = ap.parse_args(argv)
    root = args.root.resolve()
    exclude = [p.strip() for p in args.exclude.split(",") if p.strip()]
    if args.out.exists():
        args.out.unlink()

    files = git_files(root)
    if files is None:
        print("osv_lockfiles: not a git repository; refusing to guess which files to audit", file=sys.stderr)
        return 2
    locks, unlocked = classify(root, files, exclude)
    meta = {"lockfiles": [p for _, p in locks], "unlocked_manifests": unlocked, "excluded_globs": exclude}

    if not locks:
        report = {"results": []}
    else:
        if shutil.which(args.osv) is None:
            print(f"osv_lockfiles: {args.osv} is not installed", file=sys.stderr)
            return 2
        tmp = args.out.with_suffix(".raw.json")
        cmd = [args.osv, "scan", "source", "--no-resolve", "--format", "json", "--output-file", str(tmp)]
        for parse_as, path in locks:
            cmd += ["-L", f"{parse_as}:{root / path}" if parse_as else str(root / path)]
        done = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if done.returncode not in OK_EXIT or not tmp.is_file():
            tmp.unlink(missing_ok=True)
            tail = " | ".join(done.stderr.strip().splitlines()[-2:])[:300]
            print(f"osv_lockfiles: osv-scanner exited {done.returncode}: {tail}", file=sys.stderr)
            return 2
        report = json.loads(tmp.read_text(encoding="utf-8"))
        tmp.unlink()
        for result in report.get("results") or []:  # repository-relative paths in findings
            src = (result.get("source") or {})
            if isinstance(src.get("path"), str) and src["path"].startswith(str(root) + "/"):
                src["path"] = src["path"][len(str(root)) + 1:]
    report["aisec"] = meta
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"osv_lockfiles: {len(locks)} lockfiles, {len(unlocked)} manifests without lockfile")
    return 0


if __name__ == "__main__":
    sys.exit(main())
