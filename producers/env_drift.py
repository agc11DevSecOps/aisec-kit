#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""Local check: does an installed Python environment match its lockfile?

G3 audits the versions a lockfile pins. That says nothing about a developer's
virtual environment, which may predate the lock: on 2026-11-17 an old venv still
had transformers 4.53.2 (15 advisories) while requirements asked for >=5.10.0,
and every gate was green. Not a CI gate (CI builds from the lock): `aisec.py doctor`,
and so the pre-commit hook, runs it on the kit's own tool environment; run it by hand on
an application's environment.

    python3 producers/env_drift.py --python ~/.venvs/app/bin/python --lock requirements-lock.txt

Reports packages whose installed version differs from the lock, packages missing
from the environment, extra packages, and `pip check` conflicts (installed
packages whose declared requirements are not met).

Exit codes: 0 in sync, 1 drift found, 2 could not check.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

PIN = re.compile(r"(?m)^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([^\s;\\]+)")
# Installed by the interpreter or the venv tooling, not by the project.
BOOTSTRAP = {"pip", "setuptools", "wheel", "distribute"}


def norm(name: str) -> str:
    """A package name as pip compares it (PEP 503: case and -_. runs folded)."""
    return re.sub(r"[-_.]+", "-", name).lower()


URL_PIN = re.compile(r"(?m)^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*@\s*(\S+)")
URL_VERSION = "(url)"  # a direct reference pins a file, not a version; only presence is compared


def lock_pins(text: str) -> dict[str, str]:
    """{package: version} pinned in a hash-locked requirements file (== pins and hashed URLs)."""
    pins = {norm(m[1]): URL_VERSION for m in URL_PIN.finditer(text)}
    pins.update({norm(m[1]): m[2] for m in PIN.finditer(text)})
    return pins


def installed(python: str) -> dict[str, str]:
    """{package: version} installed in the environment of this interpreter (pip list)."""
    out = subprocess.run([python, "-m", "pip", "list", "--format", "json", "--disable-pip-version-check"],
                         capture_output=True, text=True, check=True, timeout=120)
    return {norm(p["name"]): p["version"] for p in json.loads(out.stdout)}


def pip_check(python: str) -> list[str]:
    """Conflicts `pip check` reports in that environment; empty when every requirement is satisfied."""
    out = subprocess.run([python, "-m", "pip", "check", "--disable-pip-version-check"],
                         capture_output=True, text=True, check=False, timeout=120)
    if out.returncode == 0:
        return []
    return [line.strip() for line in out.stdout.splitlines() if line.strip() and "No broken" not in line]


def compare(lock: dict[str, str], env: dict[str, str]) -> dict[str, list]:
    """What differs between the lock and the environment: other versions, missing and extra packages."""
    # Bootstrap packages are ignored on both sides: a lock may pin setuptools for a build
    # dependency while the venv tooling manages its own copy.
    env = {k: v for k, v in env.items() if k not in BOOTSTRAP}
    lock = {k: v for k, v in lock.items() if k not in BOOTSTRAP}
    return {
        "different": sorted([n, env[n], lock[n]] for n in lock.keys() & env.keys()
                            if lock[n] != URL_VERSION and env[n] != lock[n]),
        "missing": sorted(n for n in lock.keys() - env.keys()),
        "extra": sorted(n for n in env.keys() - lock.keys()),
    }


def main(argv: list[str] | None = None) -> int:
    """Command line: 0 when the environment matches the lock, 1 on drift (with the fix), 2 when it cannot check."""
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--python", required=True, help="interpreter of the environment to check")
    ap.add_argument("--lock", type=Path, required=True)
    ap.add_argument("--json", action="store_true", help="print the result as JSON")
    args = ap.parse_args(argv)
    try:
        lock = lock_pins(args.lock.read_text(encoding="utf-8"))
        env = installed(args.python)
        conflicts = pip_check(args.python)
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as error:
        print(f"env_drift: cannot check: {error}", file=sys.stderr)
        return 2
    if not lock:
        print(f"env_drift: {args.lock} pins nothing with ==; not a lockfile", file=sys.stderr)
        return 2
    result = {**compare(lock, env), "pip_check": conflicts}
    drift = any(result.values())
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"env_drift: {len(lock)} pinned, {len(result['different'])} different, "
              f"{len(result['missing'])} missing, {len(result['extra'])} extra, {len(conflicts)} conflicts")
        for name, have, want in result["different"]:
            print(f"  different  {name}: installed {have}, lock {want}")
        for name in result["missing"]:
            print(f"  missing    {name} {lock[name]}")
        for name in result["extra"]:
            print(f"  extra      {name}")
        for line in conflicts:
            print(f"  conflict   {line}")
        if drift:
            print("  fix: uv pip sync --python <interpreter> <lockfile>")
    return 1 if drift else 0


if __name__ == "__main__":
    sys.exit(main())
