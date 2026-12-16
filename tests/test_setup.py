# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""First-run experience: aisec.py doctor, tools/bootstrap.py and the pre-commit hook's messages.

These are the failures a new user meets before any gate runs (the wrong Python, a
missing tool, another project's environment active), so each must be named with its
fix instead of surfacing later as "evidence file not found".
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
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
                mock.patch.object(aisec, "environment_row", return_value=("tool environment", "ok", "")), \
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
        self.assertIn(f"--require-hashes -r {KIT}/requirements-tools-lock.txt", out)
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
        self.assertIn("bootstrap.py --profiles own-models", models)

    def test_a_variable_an_enforcing_profile_gate_needs_is_missing_not_skipped(self) -> None:
        with mock.patch.object(aisec, "LOCK_PYTHON", CURRENT):
            code, out = self.doctor("--stage", "evaluation", "--profiles", "mcp-agent", path=sys.executable)
            _, plain = self.doctor("--stage", "evaluation", path=sys.executable)
            _, advisory = self.doctor("--profiles", "coding-agent")
        self.assertEqual(code, 1, out)
        self.assertIn("[missing] guardrail-regression: variable not set: eval_target", out)
        self.assertIn("set agent_model in .aisec/vars.json", out)
        self.assertNotIn("guardrail-regression", plain)  # no profile declared: G8 does not apply
        self.assertIn("[skip   ] llm-reliability", advisory)  # G13 is advisory: skipping it blocks nothing

    def test_files_a_declared_profile_needs_are_missing_not_skipped(self) -> None:
        """llm-app without its .aisec files: the doctor names them, as the run would block on G7 and G10."""
        (self.root / ".aisec").mkdir()
        (self.root / ".aisec" / "profiles.json").write_text('{"profiles": ["llm-app"]}', encoding="utf-8")
        with mock.patch.object(aisec, "LOCK_PYTHON", CURRENT):
            code, out = self.doctor(path=sys.executable)
        self.assertEqual(code, 1, out)
        self.assertIn("[missing] reviewed-artifacts: no .aisec/reviewed_artifacts.json", out)
        self.assertIn("[missing] .aisec/agents.manifest.json: not found", out)
        self.assertIn("examples/dot-aisec", out)

    def test_g9_needs_agentdojo_importable_by_agent_python(self) -> None:
        with mock.patch.object(aisec, "LOCK_PYTHON", CURRENT):
            _, out = self.doctor("--stage", "evaluation", "--profiles", "mcp-agent", "--var", "eval_target=http:x",
                                 "--var", "agent_model=m", "--var", f"agent_python={sys.executable}",
                                 path=sys.executable)
        importable = importlib.util.find_spec("agentdojo") is not None
        self.assertIn("[ok     ] agentdojo importable" if importable else "[missing] agentdojo importable", out)
        if not importable:
            self.assertIn("requirements-agent-eval-lock.txt", out)

    def test_an_environment_that_drifted_from_the_lock_is_named_with_its_fix(self) -> None:
        sys.path.insert(0, str(KIT / "producers"))
        import env_drift
        lock = KIT / "requirements-tools-lock.txt"
        pins = env_drift.lock_pins(lock.read_text(encoding="utf-8"))
        old = dict(pins, bandit="1.0.0")
        old.pop("zizmor")
        with mock.patch.object(aisec.sys, "prefix", "/venv"), mock.patch.object(aisec.sys, "base_prefix", "/usr"), \
                mock.patch.object(env_drift, "installed", return_value={**old, "something-else": "1"}):
            check, status, fix = aisec.environment_row(lock)
        self.assertEqual(status, "missing")
        self.assertIn("2 differ", check)
        self.assertIn(f"bandit 1.0.0 (lock {pins['bandit']})", check)
        self.assertIn("zizmor missing", check)
        self.assertIn(f"--require-hashes -r {KIT}/requirements-tools-lock.txt", fix)
        with mock.patch.object(aisec.sys, "prefix", "/venv"), mock.patch.object(aisec.sys, "base_prefix", "/usr"), \
                mock.patch.object(env_drift, "installed", return_value={**pins, "extra": "1"}):
            self.assertEqual(aisec.environment_row(lock)[1], "ok")  # extras are not drift
        with mock.patch.object(aisec.sys, "prefix", "/usr"), mock.patch.object(aisec.sys, "base_prefix", "/usr"):
            self.assertEqual(aisec.environment_row(lock)[1], "skip")

    def test_other_commands_still_need_a_stage(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as raised:
            aisec.main(["run", "--root", str(self.root)])
        self.assertEqual(raised.exception.code, 2)

    def test_interpreter_bin_dir_goes_first_on_path(self) -> None:
        # A folder that is not the interpreter's, so the test holds when Python itself is in /usr/bin.
        with mock.patch.dict(os.environ, {"PATH": "/opt/elsewhere/bin"}), \
                mock.patch.object(aisec, "models_bin_dir", return_value=Path("/nonexistent-models/bin")):
            aisec.use_own_bin_dir()
            aisec.use_own_bin_dir()  # idempotent
            parts = os.environ["PATH"].split(os.pathsep)
        self.assertEqual(parts, [str(Path(sys.executable).parent), "/opt/elsewhere/bin"])

    def test_the_model_tools_environment_is_found_next_to_the_tool_environment(self) -> None:
        """bootstrap --profiles own-models puts them in <venv>-models; the kit adds it to PATH, last."""
        self.assertEqual(aisec.models_bin_dir().parent.name, Path(sys.executable).parent.parent.name + "-models")
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"PATH": "/opt/elsewhere/bin"}), \
                mock.patch.object(aisec, "models_bin_dir", return_value=Path(tmp)):
            aisec.use_own_bin_dir()
            aisec.use_own_bin_dir()
            parts = os.environ["PATH"].split(os.pathsep)
        self.assertEqual(parts, [str(Path(sys.executable).parent), "/opt/elsewhere/bin", tmp])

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


class HookChecksTest(unittest.TestCase):
    def test_a_client_commit_runs_the_gates_but_not_the_kit_tests(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            labels = [label for label, _ in pre_commit.checks_for(Path(tmp))]
        self.assertEqual(labels, ["environment (aisec.py doctor)", "PR gates"])

    def test_a_commit_in_the_kit_also_runs_its_tests(self) -> None:
        labels = [label for label, _ in pre_commit.checks_for(KIT)]
        self.assertEqual(labels[:3], ["environment (aisec.py doctor)", "kit tests", "PR gates"])

    def test_the_gates_run_exactly_as_in_ci(self) -> None:
        """No --policy: aisec.py picks .aisec/policy.json itself and checks it against the kit's policy."""
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / ".aisec").mkdir()
            for name in ("policy.json", "exceptions.json"):
                (Path(tmp) / ".aisec" / name).write_text("{}", encoding="utf-8")
            gates = dict(pre_commit.checks_for(Path(tmp)))["PR gates"]
        self.assertEqual(gates[1:], [str(KIT / "aisec.py"), "run", "--stage", "pr", "--root", tmp])



def running(pid: int) -> bool:
    """Alive and not a zombie (a killed orphan waits for init to reap it, which some containers never do)."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    state = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True).stdout.strip()
    return bool(state) and not state.startswith("Z")


class StepTimeoutTest(unittest.TestCase):
    """A step that overruns is stopped with everything it started, and network steps get one retry."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def step(self, script: str, **extra) -> dict:
        path = self.dir / "tool.py"
        path.write_text(textwrap.dedent(script), encoding="utf-8")
        return {"id": "slow", "stage": "pr", "argv": [sys.executable, str(path)], "evidence": "out.json",
                "_skip": None, **extra}

    def test_timeout_kills_the_children_too(self) -> None:
        pidfile = self.dir / "child.pid"
        step = self.step(f"""
            import subprocess, sys, time
            child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
            open({str(pidfile)!r}, "w").write(str(child.pid))
            time.sleep(60)
        """, timeout_seconds=2)
        started = time.monotonic()
        record = aisec.run_step(step, self.dir, {})
        # Killing only the direct child leaves the grandchild holding the output pipe, and the
        # step then waits for it: the timeout would not stop anything.
        self.assertLess(time.monotonic() - started, 15)
        self.assertEqual(record["status"], "timeout")
        child = int(pidfile.read_text())
        time.sleep(0.2)
        self.assertFalse(running(child), "the step's child outlived the timeout")

    def test_a_time_limit_can_come_from_a_variable(self) -> None:
        # G1's full scan gets hours on a schedule and minutes on a pull request.
        step = self.step("import time; time.sleep(60)", timeout_seconds="{secrets_timeout}")
        started = time.monotonic()
        self.assertEqual(aisec.run_step(step, self.dir, {"secrets_timeout": "1"})["status"], "timeout")
        self.assertLess(time.monotonic() - started, 15)
        for bad in ("", "0", "ten", "-5"):
            with self.assertRaises(aisec.ConfigError):
                aisec._timeout_seconds({"id": "s", "timeout_seconds": "{t}"}, {"t": bad})

    def test_network_step_is_retried_once_and_says_who_was_slow(self) -> None:
        counter = self.dir / "tries"
        step = self.step(f"""
            import pathlib, time
            p = pathlib.Path({str(counter)!r}); p.write_text(str(int(p.read_text() or 0) + 1) if p.exists() else "1")
            time.sleep(60)
        """, timeout_seconds=1, retries=1, network="PyPI")
        record = aisec.run_step(step, self.dir, {})
        self.assertEqual(record["status"], "timeout")
        self.assertEqual(counter.read_text(), "2")
        self.assertIn("PyPI answered too slowly; tried 2 times", record["detail"])

    def test_network_step_that_errors_once_then_succeeds_passes(self) -> None:
        counter = self.dir / "tries"
        step = self.step(f"""
            import json, pathlib, sys
            p = pathlib.Path({str(counter)!r}); n = int(p.read_text()) + 1 if p.exists() else 1; p.write_text(str(n))
            if n == 1:
                sys.exit(3)  # service unreachable
            pathlib.Path("out.json").write_text(json.dumps({{"ok": True}}))
        """, retries=1, network="api.osv.dev", ok_exit_codes=[0])
        record = aisec.run_step(step, self.dir, {})
        self.assertEqual(record["status"], "ran", record)
        self.assertEqual(counter.read_text(), "2")

    def test_steps_without_network_are_not_retried(self) -> None:
        counter = self.dir / "tries"
        step = self.step(f"""
            import pathlib, sys
            p = pathlib.Path({str(counter)!r}); p.write_text("x" + (p.read_text() if p.exists() else ""))
            sys.exit(3)
        """, retries=1, ok_exit_codes=[0])
        record = aisec.run_step(step, self.dir, {})
        self.assertEqual(record["status"], "tool_error")
        self.assertEqual(counter.read_text(), "x")

    def test_a_step_gets_the_environment_its_config_declares(self) -> None:
        step = self.step("""
            import os, pathlib
            pathlib.Path("out.json").write_text(os.environ["AISEC_INTENT_MODEL"])
        """, env={"AISEC_INTENT_MODEL": "{intent_model}"})
        record = aisec.run_step(step, self.dir, {"intent_model": "qwen3:8b"})
        self.assertEqual(record["status"], "ran", record)
        self.assertEqual((self.dir / "out.json").read_text(), "qwen3:8b")

    def test_network_steps_have_short_limits(self) -> None:
        steps = {s["id"]: s for s in aisec.load_config(aisec.DEFAULT_CONFIG)["steps"]}
        for step_id in ("deps-pip-audit", "deps-osv"):
            self.assertLessEqual(steps[step_id]["timeout_seconds"] * (1 + steps[step_id]["retries"]), 360, step_id)
            self.assertTrue(steps[step_id]["network"], step_id)



class FailFastTest(unittest.TestCase):
    """In the expensive stages a run stops once an enforced gate already blocks; pr reports everything."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.ran = self.root / "ran.txt"

        def step(step_id: str, stage: str, ok: bool) -> dict:
            body = (f"open({str(self.ran)!r}, 'a').write({step_id!r} + '\\n'); "
                    + (f"import json; json.dump({{'findings': []}}, open('reports/aisec/{step_id}.json', 'w'))"
                       if ok else "raise SystemExit(3)"))
            return {"id": step_id, "stage": stage, "argv": ["{python}", "-c", body], "ok_exit_codes": [0],
                    "evidence": f"{{evidence_dir}}/{step_id}.json"}

        config = {"evidence_dir": "reports/aisec", "fail_fast_stages": ["evaluation"], "vars": {},
                  "steps": [step("first", "evaluation", False), step("second", "evaluation", True),
                            step("p1", "pr", False), step("p2", "pr", True)]}
        gates = [{"id": f"G-{i}", "stage": st, "adapter": "findings", "mode": "enforce",
                  "evidence": f"reports/aisec/{i}.json"} for i, st in
                 (("first", "evaluation"), ("second", "evaluation"), ("p1", "pr"), ("p2", "pr"))]
        (self.root / "config.json").write_text(json.dumps(config), encoding="utf-8")
        (self.root / "policy.json").write_text(json.dumps({"schema_version": "1", "policy_version": "t",
                                                           "gates": gates}), encoding="utf-8")

    def run_stage(self, stage: str, *extra: str) -> tuple[int, str, list]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = aisec.main(["run", "--stage", stage, "--root", str(self.root), "--config",
                               str(self.root / "config.json"), "--policy", str(self.root / "policy.json"),
                               "--summary", str(self.root / "summary.md"), *extra])
        ran = self.ran.read_text().split() if self.ran.exists() else []
        return code, (self.root / "summary.md").read_text(), ran

    def test_an_expensive_stage_stops_at_the_first_blocking_gate(self) -> None:
        code, summary, ran = self.run_stage("evaluation")
        self.assertEqual(code, 1)
        self.assertEqual(ran, ["first"])  # "second" never started
        self.assertIn("**Stopped early (fail fast):** G-first already blocks after first; not run: second", summary)
        report = json.loads((self.root / "reports/aisec/report-evaluation.json").read_text())
        self.assertEqual({s["id"]: s["status"] for s in report["steps"]}["second"], "not_run")

    def test_pr_runs_every_step_so_the_developer_sees_everything(self) -> None:
        code, summary, ran = self.run_stage("pr")
        self.assertEqual((code, ran), (1, ["p1", "p2"]))
        self.assertNotIn("Stopped early", summary)

    def test_a_block_on_the_last_step_does_not_claim_an_early_stop(self) -> None:
        config = json.loads((self.root / "config.json").read_text())
        config["steps"] = [s for s in config["steps"] if s["id"] != "second"]
        (self.root / "config.json").write_text(json.dumps(config))
        code, summary, ran = self.run_stage("evaluation")
        self.assertEqual((code, ran), (1, ["first"]))
        self.assertNotIn("Stopped early", summary)

    def test_the_default_can_be_overridden_either_way(self) -> None:
        self.assertEqual(self.run_stage("evaluation", "--no-fail-fast")[2], ["first", "second"])
        self.ran.unlink()
        self.assertEqual(self.run_stage("pr", "--fail-fast")[2], ["p1"])

    def test_the_kit_fails_fast_where_steps_are_expensive(self) -> None:
        config = aisec.load_config(aisec.DEFAULT_CONFIG)
        self.assertEqual(config["fail_fast_stages"], ["supply_chain", "evaluation"])


if __name__ == "__main__":
    unittest.main()
