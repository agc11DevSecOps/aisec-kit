#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""Set up the kit's tool environment once, the same way CI does.

    python3.12 tools/bootstrap.py                      # environment in ~/.venvs/aisec-tools
    python3.12 tools/bootstrap.py --repo .             # and the pre-commit hook of this clone
    python3.12 tools/bootstrap.py --profiles own-models --repo .

Steps, each one checked before the next:
  1. Find a Python that matches the lock files (3.12). Ubuntu 22.04 ships 3.10 as
     `python3`, so the version is checked, never assumed.
  2. Create the virtual environment and install requirements-tools-lock.txt with
     --require-hashes (and, for own-models, requirements-model-tools-lock.txt in <venv>-models).
  3. Install the pinned binaries (osv-scanner, opengrep) into the environment's bin
     directory, each verified against its SHA-256 in config/binary-tools.json.
  4. With --repo, write .git/hooks/pre-commit as a two-line wrapper that runs the hook
     with this environment's Python by path, so it works without activating anything.
     An existing hook that is not ours is left alone unless --force.
  5. Run `aisec.py doctor` with the new environment and report what is still missing.

Only the standard library is used, so any python3 can run it with --python.
"""
from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

KIT = Path(__file__).resolve().parents[1]
LOCK_PYTHON = "3.12"
HOOK_MARK = "# aisec-kit pre-commit wrapper"


def python_version(python: str) -> str | None:
    """"major.minor" of an interpreter, or None when it cannot be run."""
    try:
        done = subprocess.run([python, "-c", "import sys; print('%d.%d' % sys.version_info[:2])"],
                              capture_output=True, text=True, timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return done.stdout.strip() if done.returncode == 0 else None


def find_python(explicit: str | None) -> str:
    """The interpreter to build the environment with: the one given, or the first that is 3.12."""
    candidates = [explicit] if explicit else [f"python{LOCK_PYTHON}", sys.executable, "python3"]
    tried = []
    for candidate in candidates:
        version = python_version(candidate)
        tried.append(f"{candidate}: {version or 'not found'}")
        if version == LOCK_PYTHON:
            return candidate
    raise SystemExit(f"bootstrap: need Python {LOCK_PYTHON} (the lock files are compiled for it); "
                     f"tried {'; '.join(tried)}. Install it (Ubuntu: apt install python{LOCK_PYTHON} "
                     f"python{LOCK_PYTHON}-venv) or pass --python.")


def hook_script(venv: Path) -> str:
    """The pre-commit wrapper: runs tools/pre_commit.py with the environment's Python by path."""
    return (f"#!/bin/sh\n{HOOK_MARK}; regenerate with tools/bootstrap.py --repo\n"
            f'exec "{venv / "bin" / "python"}" "{KIT / "tools" / "pre_commit.py"}" "$@"\n')


def install_hook(repo: Path, venv: Path, force: bool) -> str:
    """Write the pre-commit wrapper into the clone's hooks folder (worktrees included); refuse to
    replace a hook that is not ours unless `force`. Returns the hook's path."""
    git_dir = subprocess.run(["git", "-C", str(repo), "rev-parse", "--git-path", "hooks"],
                             capture_output=True, text=True, check=False)
    if git_dir.returncode != 0:
        raise SystemExit(f"bootstrap: {repo} is not a git repository")
    hooks = Path(git_dir.stdout.strip())
    hooks = hooks if hooks.is_absolute() else (repo / hooks)
    hook = hooks / "pre-commit"
    if hook.is_symlink() or hook.exists():
        current = hook.read_text(encoding="utf-8", errors="replace") if hook.is_file() else ""
        ours = HOOK_MARK in current or (hook.is_symlink() and hook.resolve() == (KIT / "tools" / "pre_commit.py"))
        if not ours and not force:
            raise SystemExit(f"bootstrap: {hook} exists and is not the aisec hook; "
                             "keep it, or rerun with --force to replace it")
        hook.unlink()
    hooks.mkdir(parents=True, exist_ok=True)
    hook.write_text(hook_script(venv), encoding="utf-8")
    hook.chmod(0o755)
    return str(hook)


def run(cmd: list[str]) -> None:
    """Run one setup step, echoing it; stop the bootstrap if it fails."""
    print("bootstrap: " + " ".join(cmd), flush=True)
    if subprocess.run(cmd, check=False).returncode != 0:
        raise SystemExit(f"bootstrap: step failed: {' '.join(cmd)}")


def main(argv: list[str] | None = None) -> int:
    """Command line: the five steps in the module docstring. Returns doctor's exit code."""
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--venv", type=Path, default=Path.home() / ".venvs" / "aisec-tools")
    ap.add_argument("--python", help=f"interpreter to build the environment with (must be {LOCK_PYTHON})")
    ap.add_argument("--profiles", default="", help="comma-separated; own-models adds the model tools")
    ap.add_argument("--repo", type=Path, help="also install the pre-commit hook in this clone")
    ap.add_argument("--force", action="store_true", help="replace a pre-commit hook that is not ours")
    args = ap.parse_args(argv)
    venv = args.venv.expanduser().resolve()
    python = find_python(args.python)
    if not (venv / "bin" / "python").exists():
        run([python, "-m", "venv", str(venv)])
    venv_python = str(venv / "bin" / "python")
    if python_version(venv_python) != LOCK_PYTHON:
        raise SystemExit(f"bootstrap: {venv} was built with Python {python_version(venv_python)}; "
                         f"remove it or choose another --venv")
    profiles = {p.strip() for p in args.profiles.split(",") if p.strip()}
    run([venv_python, "-m", "pip", "install", "-q", "--require-hashes", "-r", str(KIT / "requirements-tools-lock.txt")])
    if "own-models" in profiles:
        # A separate environment, as in CI: the model-tools lock pins versions (rich) that differ from
        # the tools lock, and one shared environment would match neither. aisec.py finds it by name.
        models = venv.with_name(venv.name + "-models")
        if not (models / "bin" / "python").exists():
            run([python, "-m", "venv", str(models)])
        run([str(models / "bin" / "python"), "-m", "pip", "install", "-q", "--require-hashes", "-r",
             str(KIT / "requirements-model-tools-lock.txt")])
    for tool in ("osv-scanner", "opengrep"):
        run([venv_python, str(KIT / "tools" / "install_binary.py"), tool, "--dest", str(venv / "bin")])
    if args.repo:
        print(f"bootstrap: pre-commit hook -> {install_hook(args.repo.resolve(), venv, args.force)}")
    doctor = [venv_python, str(KIT / "aisec.py"), "doctor", "--root", str((args.repo or Path.cwd()).resolve())]
    if profiles:
        doctor += ["--profiles", ",".join(sorted(profiles))]
    print("bootstrap: " + " ".join(doctor), flush=True)
    status = subprocess.run(doctor, check=False).returncode
    print(f"bootstrap: done. Use it with: source {venv / 'bin' / 'activate'}"
          + ("" if status == 0 else " (doctor reports gaps above)"))
    return status


if __name__ == "__main__":
    raise SystemExit(main())
