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
    "build.gradle": {"gradle.lockfile"},
    "build.gradle.kts": {"gradle.lockfile"},
    # No lockfile OSV-Scanner can read offline: what Maven or conda will install is not audited, so
    # these are reported (HIGH) rather than passed. osv_exclude takes them out with a stated reason.
    "pom.xml": set(),
    "environment.yml": set(),
    "environment.yaml": set(),
}
# setup.py and setup.cfg install what install_requires lists: a pinned requirements file or a Python
# lockfile next to them makes them auditable.
SETUP_FILES = {"setup.py", "setup.cfg"}
PYTHON_LOCKS = {"uv.lock", "poetry.lock", "pdm.lock", "pylock.toml"}
REQUIREMENTS = re.compile(r"(^|.*[-_.])requirements([-_.].*)?\.(txt|in)$")
REQ_LINE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*(===?)\s*[^\s;\\]+")
# `name @ https://...whl --hash=sha256:...`: pinned by URL and content hash (spaCy models, for example).
URL_LINE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*@\s*https://\S+.*--hash=sha256:[0-9a-f]{64}")
OK_EXIT = {0, 1}  # 0: no vulnerabilities, 1: vulnerabilities found


def git_files(root: Path) -> list[str] | None:
    """The files a commit would hold (tracked, plus new ones .gitignore does not exclude); None outside git.

    The audit follows the repository, not the disk: a virtual environment or a build folder is not audited.
    """
    try:
        out = subprocess.run(["git", "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                             capture_output=True, check=True)
    except (OSError, subprocess.CalledProcessError):
        return None
    return sorted({p for p in out.stdout.decode("utf-8", "surrogateescape").split("\0") if p})


def excluded(path: str, patterns: list[str]) -> bool:
    """Does the path match one of the --exclude globs (fixtures, labs)?"""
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
    """Every requirement is an exact version (== or ===) or a hashed https URL: the file is a lockfile."""
    lines = requirement_lines(text)
    return bool(lines) and all(REQ_LINE.match(line) or URL_LINE.match(line) for line in lines)


def classify(root: Path, files: list[str], exclude: list[str]) -> tuple[list[tuple[str, str]], list[str]]:
    """Which files OSV-Scanner audits and which manifests cannot be audited.

    Returns ([(parse_as, path)], unlocked_manifests): native lockfiles as they are, requirements
    files that pin every version as requirements.txt, and manifests with no lockfile next to them
    (G3 reports each as HIGH: what will be installed is unknown).
    """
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
        elif is_requirements(f):
            if _read(root / f, is_pinned_requirements):
                locks.append(("requirements.txt", f))
            elif not _pinned_sibling(root, parent, name, by_dir.get(parent, set())):
                unlocked.append(f)  # ranges and no pinned sibling such as requirements-lock.txt
        elif _manifest_without_lock(root, f, name, by_dir.get(parent, set())):
            unlocked.append(f)
    return locks, unlocked


def _read(path: Path, test) -> bool:
    """`test` applied to the file's text (undecodable bytes replaced: a dependency file is text)."""
    return test(path.read_text(encoding="utf-8", errors="replace"))


def _pinned_sibling(root: Path, parent: str, name: str, siblings: set[str]) -> bool:
    """Another requirements file in the same folder pins exact versions (e.g. requirements-lock.txt
    next to a requirements.txt of ranges): the ranges are then audited through it."""
    return any(is_requirements(f"{parent}/{n}") and n != name and _read(root / parent / n, is_pinned_requirements)
               for n in siblings)


def _manifest_without_lock(root: Path, f: str, name: str, siblings: set[str]) -> bool:
    """A manifest (pyproject.toml, package.json, Pipfile, ...) with none of its lockfiles next to it.
    A pyproject.toml that only configures tools has nothing to install and needs none."""
    if name in SETUP_FILES:
        parent = str(PurePosixPath(f).parent)
        return (_read(root / f, lambda text: "install_requires" in text) and not PYTHON_LOCKS & siblings
                and not _pinned_sibling(root, parent, "", siblings))
    if name not in MANIFEST_LOCKS or MANIFEST_LOCKS[name] & siblings:
        return False
    return name != "pyproject.toml" or _read(root / f, has_dependencies)


def is_requirements(path: str) -> bool:
    """A pip requirements file: requirements*.txt / *.in by name, or any .txt / .in inside a
    requirements/ folder (requirements/base.txt, requirements/prod.in)."""
    pure = PurePosixPath(path)
    return bool(REQUIREMENTS.match(pure.name)) or (pure.parent.name == "requirements"
                                                    and pure.suffix in (".txt", ".in"))


# Paths any repository with dependencies could have: an exclusion list that removes all of them
# leaves G3 nothing to audit.
PROBES = ("requirements.txt", "pyproject.toml", "package-lock.json", "Cargo.lock", "app/requirements.txt",
          "src/web/package.json", "a/b/c/uv.lock", ".hidden/go.mod")


def excludes_everything(patterns: list[str]) -> bool:
    """Do these --exclude globs, together, cover every probe path ("*", "?*", "[!.]*", "**/*" ...)?
    Judged by matching, the way the exclusion itself works, not by how the pattern is spelt."""
    return bool(patterns) and all(excluded(probe, patterns) for probe in PROBES)


def has_dependencies(pyproject: str) -> bool:
    """Does this pyproject.toml declare dependencies to install (PEP 621 or Poetry)?"""
    return bool(re.search(r"(?m)^\s*dependencies\s*=\s*\[\s*[\"']", pyproject)
                or re.search(r"(?m)^\[tool\.poetry\.dependencies\]", pyproject))


def _run_osv(osv: str, root: Path, locks: list[tuple[str, str]], out: Path) -> dict | None:
    """OSV-Scanner's report on exactly these lockfiles (offline: --no-resolve), with paths made
    relative to the repository; None, with the reason on stderr, when it is missing or fails.

    A failed scan leaves no report: an empty one would read as "no vulnerabilities".
    """
    if shutil.which(osv) is None:
        print(f"osv_lockfiles: {osv} is not installed", file=sys.stderr)
        return None
    tmp = out.with_suffix(".raw.json")
    cmd = [osv, "scan", "source", "--no-resolve", "--format", "json", "--output-file", str(tmp)]
    for parse_as, path in locks:
        cmd += ["-L", f"{parse_as}:{root / path}" if parse_as else str(root / path)]
    done = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if done.returncode not in OK_EXIT or not tmp.is_file():
        tmp.unlink(missing_ok=True)
        tail = " | ".join(done.stderr.strip().splitlines()[-2:])[:300]
        print(f"osv_lockfiles: osv-scanner exited {done.returncode}: {tail}", file=sys.stderr)
        return None
    report = json.loads(tmp.read_text(encoding="utf-8"))
    tmp.unlink()
    for result in report.get("results") or []:  # repository-relative paths in findings
        src = (result.get("source") or {})
        if isinstance(src.get("path"), str) and src["path"].startswith(str(root) + "/"):
            src["path"] = src["path"][len(str(root)) + 1:]
    return report


def main(argv: list[str] | None = None) -> int:
    """Command line: write OSV-Scanner's report plus the kit's lockfile facts to --out.
    Exits 2, with no report, outside git or when the scan fails, so G3 fails closed."""
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--exclude", default="", help="comma-separated globs, e.g. '*/fixtures/*,labs/*'")
    ap.add_argument("--osv", default="osv-scanner")
    args = ap.parse_args(argv)
    root = args.root.resolve()
    exclude = [p.strip() for p in args.exclude.split(",") if p.strip()]
    if excludes_everything(exclude):
        print(f"osv_lockfiles: --exclude {args.exclude!r} would exclude every file; name the folders instead",
              file=sys.stderr)
        return 2
    if args.out.exists():
        args.out.unlink()

    files = git_files(root)
    if files is None:
        print("osv_lockfiles: not a git repository; refusing to guess which files to audit", file=sys.stderr)
        return 2
    locks, unlocked = classify(root, files, exclude)
    meta = {"lockfiles": [p for _, p in locks], "unlocked_manifests": unlocked, "excluded_globs": exclude}

    report = _run_osv(args.osv, root, locks, args.out) if locks else {"results": []}
    if report is None:
        return 2
    report["aisec"] = meta
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"osv_lockfiles: {len(locks)} lockfiles, {len(unlocked)} manifests without lockfile")
    return 0


if __name__ == "__main__":
    sys.exit(main())
