#!/usr/bin/env python3
"""Git pre-commit hook: no commit while the kit's tests or the PR gates are red.

Install once per clone (from the repository root):

    ln -sf ../../<kit folder>/tools/pre_commit.py .git/hooks/pre-commit   # "." when the kit is the repository

It runs with the `python3` on PATH, so activate the environment that has the
kit's tools (requirements-tools.txt and osv-scanner) before committing. Without
them the gates fail closed and the commit is refused, which is the point.

Optional environment drift check (see producers/env_drift.py):

    export AISEC_ENV_PYTHON=~/.venvs/app/bin/python      # the application's environment
    export AISEC_LOCK=requirements-lock.txt              # its hash-locked requirements

Skip once, deliberately: `git commit --no-verify`.
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

KIT = Path(__file__).resolve().parents[1]


def run(label: str, cmd: list[str], cwd: Path) -> bool:
    print(f"aisec pre-commit: {label}...", flush=True)
    done = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, check=False)
    if done.returncode == 0:
        return True
    lines = (done.stdout + done.stderr).strip().splitlines()
    relevant = [line for line in lines if line.startswith(("- ", "**Decision", "FAILED", "ERROR", "  "))
                and "not applicable" not in line] or lines[-15:]
    print("\n".join(relevant[-25:]))
    return False


def main() -> int:
    root = Path(subprocess.run(["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True,
                               check=True).stdout.strip())
    checks = [("kit tests", [sys.executable, "-m", "unittest", "discover", "-b", "-s", str(KIT / "tests")])]
    gates = [sys.executable, str(KIT / "aisec.py"), "run", "--stage", "pr", "--root", str(root)]
    for flag, name in (("--policy", "policy.json"), ("--exceptions", "exceptions.json")):
        if (root / ".aisec" / name).is_file():
            gates += [flag, str(root / ".aisec" / name)]
    checks.append(("PR gates", gates))
    env_python, lock = os.environ.get("AISEC_ENV_PYTHON"), os.environ.get("AISEC_LOCK")
    if env_python and lock:
        checks.append(("environment vs lockfile", [sys.executable, str(KIT / "producers" / "env_drift.py"),
                                                   "--python", os.path.expanduser(env_python), "--lock", lock]))
    for label, cmd in checks:
        if not run(label, cmd, root):
            print(f"aisec pre-commit: {label} failed; commit refused (skip once with --no-verify)")
            return 1
    print("aisec pre-commit: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
