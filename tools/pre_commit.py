#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""Git pre-commit hook: no commit while the PR gates are red (and, in the kit itself, its tests).

Install once per clone, together with the kit's tool environment:

    python3.12 <kit folder>/tools/bootstrap.py --repo .

That writes .git/hooks/pre-commit as a wrapper that runs this file with the
environment's Python by path, so nothing has to be activated before a commit.
Before the tests and the gates it runs `aisec.py doctor`: with the wrong Python
or a missing tool the commit is refused with the fix, instead of with an
"evidence file not found" from a gate that never had a scan to read.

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
    """Run one check; on failure print only the lines that explain it. True when it passed."""
    print(f"aisec pre-commit: {label}...", flush=True)
    done = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, check=False)
    if done.returncode == 0:
        return True
    lines = (done.stdout + done.stderr).strip().splitlines()
    relevant = [line for line in lines if line.startswith(("- ", "**Decision", "FAILED", "ERROR", "  ", "[missing",
                                                           "[tool_", "[timeout", "[failed", "aisec doctor"))
                and "not applicable" not in line] or lines[-15:]
    print("\n".join(relevant[-25:]))
    return False


def checks_for(root: Path) -> list[tuple[str, list[str]]]:
    """The checks a commit in `root` must pass, in order.

    The kit's own tests run only when the commit is in the kit's repository: in a client
    repository they would test the kit, not the change, and the kit's CI already runs them.
    """
    checks = [("environment (aisec.py doctor)", [sys.executable, str(KIT / "aisec.py"), "doctor", "--root", str(root)])]
    if root.resolve() == KIT.resolve():
        checks.append(("kit tests", [sys.executable, "-m", "unittest", "discover", "-b", "-s", str(KIT / "tests")]))
    # The same command as CI: aisec.py finds .aisec/policy.json and exceptions.json on its own, and
    # only then checks the repository's policy against the kit's (a dropped or relaxed kit gate
    # blocks). Passing them with --policy would skip that check, and the hook would pass a commit
    # that CI then blocks.
    gates = [sys.executable, str(KIT / "aisec.py"), "run", "--stage", "pr", "--root", str(root)]
    checks.append(("PR gates", gates))
    env_python, lock = os.environ.get("AISEC_ENV_PYTHON"), os.environ.get("AISEC_LOCK")
    if env_python and lock:
        checks.append(("environment vs lockfile", [sys.executable, str(KIT / "producers" / "env_drift.py"),
                                                   "--python", os.path.expanduser(env_python), "--lock", lock]))
    return checks


def main() -> int:
    """The hook: run checks_for() in order and refuse the commit at the first that fails."""
    root = Path(subprocess.run(["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True,
                               check=True).stdout.strip())
    checks = checks_for(root)
    for label, cmd in checks:
        if not run(label, cmd, root):
            print(f"aisec pre-commit: {label} failed; commit refused (skip once with --no-verify)")
            if label.startswith("environment"):
                print(f"aisec pre-commit: set up once with: python3.12 {KIT / 'tools' / 'bootstrap.py'} --repo {root}")
            return 1
    print("aisec pre-commit: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
