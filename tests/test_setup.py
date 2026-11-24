# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""First-run experience: aisec.py doctor, tools/bootstrap.py and the pre-commit hook's messages.

These are the failures a new user meets before any gate runs (the wrong Python, a
missing tool, another project's environment active), so each must be named with its
fix instead of surfacing later as "evidence file not found".
"""

from __future__ import annotations

import contextlib
import io
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
for sub in ("core", "tools", ""):
    sys.path.insert(0, str(KIT / sub))

import aisec  # noqa: E402
import bootstrap  # noqa: E402
import pre_commit  # noqa: E402

CURRENT = f"{sys.version_info.major}.{sys.version_info.minor}"


def fake_tools(directory: Path, names: list[str]) -> None:
    for name in names:
        tool = directory / name
        tool.write_text("#!/bin/sh\necho fake 1.0\n", encoding="utf-8")
        tool.chmod(tool.stat().st_mode | stat.S_IEXEC)


class DoctorTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "repo"
        self.bin = Path(tmp.name) / "bin"
        self.root.mkdir()
        self.bin.mkdir()
        (self.root / "app.py").write_text("print('hi')\n", encoding="utf-8")
        (self.root / ".github" / "workflows").mkdir(parents=True)
        (self.root / ".github" / "workflows" / "ci.yml").write_text("on: push\n", encoding="utf-8")

    def doctor(self, *extra: str, path: str | None = None) -> tuple[int, str]:
        out = io.StringIO()
        env = {"PATH": path if path is not None else str(self.bin)}
        with mock.patch.dict(os.environ, env), mock.patch.object(aisec, "use_own_bin_dir"), \
                contextlib.redirect_stdout(out):
            code = aisec.main(["doctor", "--root", str(self.root), *extra])
        return code, out.getvalue()

    def test_names_every_missing_tool_with_its_fix(self) -> None:
        with mock.patch.object(aisec, "LOCK_PYTHON", CURRENT):
            code, out = self.doctor()
        self.assertEqual(code, 1)
        for tool in ("zizmor", "detect-secrets", "opengrep", "bandit", "osv-scanner"):
            self.assertIn(f"[missing] {tool}", out)
        self.assertIn("tools/install_binary.py opengrep", out)
        self.assertIn("--require-hashes -r requirements-tools-lock.txt", out)
        self.assertIn("stage pr: 5 missing", out)

    def test_ready_when_every_tool_is_on_path(self) -> None:
        fake_tools(self.bin, ["zizmor", "detect-secrets", "opengrep", "bandit", "osv-scanner"])
        with mock.patch.object(aisec, "LOCK_PYTHON", CURRENT):
            code, out = self.doctor()
        self.assertEqual(code, 0, out)
        self.assertIn("stage pr: ready", out)
        self.assertIn(f"[ok     ] bandit ({self.bin / 'bandit'})", out)

    def test_wrong_python_is_missing_even_with_all_tools(self) -> None:
        fake_tools(self.bin, ["zizmor", "detect-secrets", "opengrep", "bandit", "osv-scanner"])
        with mock.patch.object(aisec, "LOCK_PYTHON", "3.99"):
            code, out = self.doctor()
        self.assertEqual(code, 1)
        self.assertIn(f"[missing] Python {CURRENT}", out)
        self.assertIn("python3.99 tools/bootstrap.py", out)

    def test_steps_that_do_not_apply_are_skipped_not_missing(self) -> None:
        (self.root / ".github" / "workflows" / "ci.yml").unlink()
        fake_tools(self.bin, ["detect-secrets", "opengrep", "bandit", "osv-scanner"])
        with mock.patch.object(aisec, "LOCK_PYTHON", CURRENT):
            code, out = self.doctor()
        self.assertEqual(code, 0, out)
        self.assertIn("[skip   ] pipeline-zizmor: not applicable here", out)
        self.assertNotIn("[missing] zizmor", out)

    def test_profile_tools_are_checked_only_when_the_profile_is_declared(self) -> None:
        with mock.patch.object(aisec, "LOCK_PYTHON", CURRENT):
            _, plain = self.doctor("--stage", "supply_chain")
            _, models = self.doctor("--stage", "supply_chain", "--profiles", "own-models",
                                    "--var", "model_dir=models")
        self.assertNotIn("modelscan", plain)
        self.assertIn("[missing] modelscan", models)
        self.assertIn("requirements-model-tools-lock.txt", models)

    def test_other_commands_still_need_a_stage(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as raised:
            aisec.main(["run", "--root", str(self.root)])
        self.assertEqual(raised.exception.code, 2)

    def test_interpreter_bin_dir_goes_first_on_path(self) -> None:
        with mock.patch.dict(os.environ, {"PATH": "/usr/bin"}):
            aisec.use_own_bin_dir()
            aisec.use_own_bin_dir()  # idempotent
            parts = os.environ["PATH"].split(os.pathsep)
        self.assertEqual(parts, [str(Path(sys.executable).parent), "/usr/bin"])

    def test_every_external_tool_of_a_wrapped_step_is_declared(self) -> None:
        config = aisec.load_config(aisec.DEFAULT_CONFIG)
        declared = {s["id"]: s.get("requires_tools", []) for s in config["steps"]}
        self.assertEqual(declared["sast-bandit"], ["bandit"])
        self.assertEqual(declared["deps-osv"], ["osv-scanner"])
        self.assertEqual(declared["model-scan"], ["modelscan"])
        self.assertEqual(declared["model-verify"], ["model_signing"])


class BootstrapTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def test_refuses_a_python_that_does_not_match_the_locks(self) -> None:
        with mock.patch.object(bootstrap, "LOCK_PYTHON", "3.99"), self.assertRaises(SystemExit) as raised:
            bootstrap.find_python(sys.executable)
        message = str(raised.exception.code)
        self.assertIn("need Python 3.99", message)
        self.assertIn(f"{sys.executable}: {CURRENT}", message)
        self.assertIn("apt install python3.99 python3.99-venv", message)

    def test_accepts_the_matching_python_and_reports_absent_ones(self) -> None:
        with mock.patch.object(bootstrap, "LOCK_PYTHON", CURRENT):
            self.assertEqual(bootstrap.find_python(sys.executable), sys.executable)
        self.assertIsNone(bootstrap.python_version(str(self.tmp / "no-such-python")))

    def git_repo(self) -> Path:
        repo = self.tmp / "repo"
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
        return repo

    def test_hook_runs_the_environment_python_by_path(self) -> None:
        repo, venv = self.git_repo(), self.tmp / "venv"
        hook = Path(bootstrap.install_hook(repo, venv, force=False))
        text = hook.read_text(encoding="utf-8")
        self.assertTrue(os.access(hook, os.X_OK))
        self.assertIn(bootstrap.HOOK_MARK, text)
        self.assertIn(f'exec "{venv / "bin" / "python"}" "{KIT / "tools" / "pre_commit.py"}"', text)
        bootstrap.install_hook(repo, self.tmp / "other", force=False)  # ours: replaced without --force
        self.assertIn(str(self.tmp / "other"), hook.read_text(encoding="utf-8"))

    def test_someone_elses_hook_is_kept_unless_forced(self) -> None:
        repo = self.git_repo()
        hook = repo / ".git" / "hooks" / "pre-commit"
        hook.write_text("#!/bin/sh\necho theirs\n", encoding="utf-8")
        with self.assertRaises(SystemExit) as raised:
            bootstrap.install_hook(repo, self.tmp / "venv", force=False)
        self.assertIn("not the aisec hook", str(raised.exception.code))
        self.assertIn("echo theirs", hook.read_text(encoding="utf-8"))
        bootstrap.install_hook(repo, self.tmp / "venv", force=True)
        self.assertIn(bootstrap.HOOK_MARK, hook.read_text(encoding="utf-8"))

    def test_the_old_symlinked_hook_counts_as_ours(self) -> None:
        repo = self.git_repo()
        hook = repo / ".git" / "hooks" / "pre-commit"
        hook.symlink_to(KIT / "tools" / "pre_commit.py")
        bootstrap.install_hook(repo, self.tmp / "venv", force=False)
        self.assertFalse(hook.is_symlink())
        self.assertIn(bootstrap.HOOK_MARK, hook.read_text(encoding="utf-8"))

    def test_outside_a_git_repository_it_says_so(self) -> None:
        with self.assertRaises(SystemExit) as raised:
            bootstrap.install_hook(self.tmp, self.tmp / "venv", force=False)
        self.assertIn("is not a git repository", str(raised.exception.code))

    def test_lock_files_are_compiled_for_the_python_both_tools_require(self) -> None:
        self.assertEqual(bootstrap.LOCK_PYTHON, aisec.LOCK_PYTHON)
        for lock in KIT.glob("requirements-*-lock.txt"):
            header = lock.read_text(encoding="utf-8").splitlines()[1]
            self.assertIn(f"--python-version {aisec.LOCK_PYTHON}", header, lock.name)


class HookMessagesTest(unittest.TestCase):
    def test_missing_tools_and_tool_errors_reach_the_user(self) -> None:
        script = ("print('[missing] zizmor'); print('          fix: pip install x'); "
                  "print('[tool_error  ] sast-opengrep - exit 2'); print('noise'); "
                  "print('aisec doctor: stage pr: 1 missing'); raise SystemExit(1)")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            ok = pre_commit.run("environment", [sys.executable, "-c", script], Path.cwd())
        self.assertFalse(ok)
        text = out.getvalue()
        for line in ("[missing] zizmor", "fix: pip install x", "[tool_error  ] sast-opengrep", "1 missing"):
            self.assertIn(line, text)
        self.assertNotIn("noise", text)


if __name__ == "__main__":
    unittest.main()
