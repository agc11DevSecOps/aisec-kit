#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""aisec - portable security pipeline for LLM and agent workflows.

One CLI runs the same stages on a laptop and in GitHub Actions (GitLab CI and Jenkins: planned for 1.1):

    aisec.py plan --stage pr                 show what would run
    aisec.py run  --stage pr                 produce evidence, then evaluate the gates
    aisec.py run  --stage evaluation --profiles llm-app,mcp-agent
    aisec.py doctor [--stage pr]             check Python and every tool the stage needs

Each step is a fixed argument list (no shell) that writes one evidence file. A
tool that is missing, fails or times out simply leaves no valid evidence, and
the gate engine fails closed on it. The CLI never decides: `core/gate_engine.py`
does, from files, against the versioned policy.

Exit codes: 0 all blocking gates passed, 1 a blocking gate failed, 2 bad configuration.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

KIT = Path(__file__).resolve().parent
# The kit's version, from its one source: the VERSION file. It goes into every report.
VERSION = (KIT / "VERSION").read_text(encoding="utf-8").strip()
sys.path.insert(0, str(KIT / "core"))

import gate_engine

DEFAULT_CONFIG = KIT / "config" / "aisec.config.json"
DEFAULT_POLICY = KIT / "policy" / "ai-security-gates.v2.json"
STAGES = ("pr", "supply_chain", "evaluation", "release")
# Variables that must never reach a scanner or an evaluation step.
SCRUBBED_ENV_MARKERS = ("TOKEN", "SECRET", "PASSWORD", "CREDENTIAL", "PRIVATE_KEY")
ALLOWED_SECRET_ENV = {"AISEC_API_KEY"}  # only for steps that declare `needs_api_key`


class ConfigError(ValueError):
    """A config, variable or profile declaration that cannot be used: the run stops before any step (exit 2)."""


def load_config(path: Path) -> dict:
    """Read the steps config and refuse a step without id, stage, argv or evidence, with an unknown
    stage, a duplicate id, or an argv that is not a list of strings (steps never run through a shell)."""
    try:
        config = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ConfigError(f"cannot read config: {error}") from error
    if not isinstance(config.get("steps"), list):
        raise ConfigError("config must define a steps list")
    seen = set()
    for step in config["steps"]:
        for key in ("id", "stage", "argv", "evidence"):
            if key not in step:
                raise ConfigError(f"step is missing {key!r}: {step.get('id')}")
        if step["stage"] not in STAGES:
            raise ConfigError(f"{step['id']}: unknown stage {step['stage']!r}")
        if not isinstance(step["argv"], list) or not all(isinstance(a, str) for a in step["argv"]):
            raise ConfigError(f"{step['id']}: argv must be a list of strings (no shell)")
        if step["id"] in seen:
            raise ConfigError(f"duplicate step id {step['id']}")
        seen.add(step["id"])
    return config


def substitute(value: str, variables: dict[str, str]) -> str:
    """Replace {name} placeholders with their variables. A core placeholder left unresolved
    ({root}, {kit}, {evidence_dir}, {python}, {today}) is a config error, never a literal path."""
    for key, replacement in variables.items():
        value = value.replace("{" + key + "}", replacement)
    if "{" in value and "}" in value and any(f"{{{k}}}" in value for k in BUILTIN_VARS):
        raise ConfigError(f"unresolved placeholder in {value!r}")
    return value


BUILTIN_VARS = {"root", "kit", "python", "evidence_dir", "today"}
KNOWN_PROFILES = {"llm-app", "mcp-agent", "coding-agent", "own-models"}
LOCK_PYTHON = "3.12"  # every requirements-*-lock.txt is compiled for this version (see their headers)
BINARY_TOOLS = {"osv-scanner", "opengrep", "agentgateway"}  # installed by tools/install_binary.py


def use_own_bin_dir() -> None:
    """Put the interpreter's own bin directory first on PATH.

    The kit's Python tools (zizmor, pip-audit, bandit, detect-secrets) live next to the
    interpreter of the environment they were installed into. Running that interpreter by
    path, as the pre-commit hook and CI do, then finds them without activating anything.
    """
    own = str(Path(sys.executable).parent)
    if os.environ.get("PATH", "").split(os.pathsep)[:1] != [own]:
        os.environ["PATH"] = own + os.pathsep + os.environ.get("PATH", "")
    # The model tools (own-models) live in a sibling environment, as in CI: their lock pins versions
    # (rich) that differ from the tools lock, so sharing one environment would break both.
    models = models_bin_dir()
    if models.is_dir() and str(models) not in os.environ["PATH"].split(os.pathsep):
        os.environ["PATH"] = os.environ["PATH"] + os.pathsep + str(models)


def models_bin_dir() -> Path:
    """bin/ of the model-tools environment bootstrap builds next to the tool environment (<venv>-models)."""
    venv = Path(sys.executable).parent.parent
    return venv.with_name(venv.name + "-models") / "bin"


def doctor(steps: list[dict], variables: dict[str, str], required: frozenset[str] = frozenset()
           ) -> list[tuple[str, str, str]]:
    """Return (check, status, fix) rows; status is "ok", "missing" or "skip".

    `required` holds the evidence paths of the enforcing gates that apply to the declared
    profiles: a step that feeds one of them and cannot run (a variable or a file missing) is
    missing, not skipped, because the run would block on that gate.
    """
    rows = []
    version = f"{sys.version_info.major}.{sys.version_info.minor}"
    if version == LOCK_PYTHON:
        rows.append((f"Python {version} ({sys.executable})", "ok", ""))
    else:
        rows.append((f"Python {version} ({sys.executable})", "missing",
                     f"the lock files are for Python {LOCK_PYTHON}: python{LOCK_PYTHON} tools/bootstrap.py"))
    try:
        import yaml  # noqa: F401 - only checking that it imports
        rows.append(("PyYAML", "ok", ""))
    except ImportError:
        rows.append(("PyYAML", "missing", "pip install --require-hashes -r requirements-tools-lock.txt"))
    rows.append(environment_row(KIT / "requirements-tools-lock.txt"))
    seen = set()
    for step in steps:
        if step["_skip"]:
            if substitute(step.get("evidence", ""), variables) in required:
                rows.append((f"{step['id']}: {step['_skip']}", "missing", _skip_fix(step, variables)))
            else:
                rows.append((f"{step['id']}: not applicable here ({step['_skip']})", "skip", ""))
            continue
        for module in step.get("requires_imports", []):
            rows.append(_import_row(substitute(step["argv"][0], variables), module))
        first = substitute(step["argv"][0], variables)
        tools = ([] if first == sys.executable or first.startswith("{") else [first]) + step.get("requires_tools", [])
        for tool in tools:
            if tool in seen:
                continue
            seen.add(tool)
            rows.append(_tool_row(tool))
    return rows


def _input_rows(steps: list[dict], variables: dict[str, str], required: frozenset[str], root: Path
                ) -> list[tuple[str, str, str]]:
    """Files in .aisec/ that an enforcing gate reads directly (G10's agents.manifest.json): missing ones
    would block the run, so the doctor names them."""
    produced = {substitute(step.get("evidence", ""), variables) for step in steps}
    # A step's `reads` are its own inputs (G15's .aisec/mcp-gateway.json): without them it runs and blocks.
    read = {path for step in steps if substitute(step.get("evidence", ""), variables) in required
            for path in step.get("reads", [])}
    rows = []
    for path in sorted(p for p in (required | read) if p.startswith(".aisec/") and p not in produced):
        if not (root / path).is_file():
            fix = (f"create {path} (example in {KIT}/examples/dot-aisec): an enforcing gate of the "
                   "declared profiles reads it, and the run would block without it")
            rows.append((f"{path}: not found", "missing", fix))
    return rows


def _skip_fix(step: dict, variables: dict[str, str]) -> str:
    """How to make a step that an enforcing gate needs runnable: set its variables or create its file."""
    needed = [v for v in step.get("requires_vars", []) if not variables.get(v)]
    why = "an enforcing gate of the declared profiles needs this step, and the run would block without it"
    if needed:
        return f"set {', '.join(needed)} in .aisec/vars.json (or --var): {why}"
    return f"create {step['applies_if_exists']} (examples in {KIT}/examples/dot-aisec): {why}"


def _import_row(python: str, module: str) -> tuple[str, str, str]:
    """Doctor row: can this interpreter import the module a step needs (AgentDojo for G9)?"""
    found = shutil.which(python) or python
    done = subprocess.run([found, "-c", f"import {module}"], capture_output=True, check=False) \
        if Path(found).exists() else None
    if done is not None and done.returncode == 0:
        return (f"{module} importable by {found}", "ok", "")
    fix = (f"python3.12 -m venv ~/.venvs/aisec-agent && ~/.venvs/aisec-agent/bin/pip install --require-hashes "
           f"-r {KIT}/requirements-agent-eval-lock.txt, then run with "
           "--var agent_python=$HOME/.venvs/aisec-agent/bin/python (a path on this machine, so not in "
           ".aisec/vars.json; in CI the evaluation job sets it)")
    return (f"{module} importable by {python}", "missing", fix)


def environment_row(lock: Path) -> tuple[str, str, str]:
    """Does this interpreter's environment hold exactly what the lock pins? (producers/env_drift.py)

    A tool environment that predates the lock passes every other check and still runs old
    scanners; this row catches it. Extra packages are not drift: one environment may serve
    several locks (bootstrap adds the model tools to it for own-models).
    """
    name = f"tool environment matches {lock.name}"
    if sys.prefix == sys.base_prefix:
        return (f"{name}: not a virtual environment ({sys.executable})", "skip", "")
    sys.path.insert(0, str(KIT / "producers"))
    import env_drift
    try:
        drift = env_drift.compare(env_drift.lock_pins(lock.read_text(encoding="utf-8")),
                                  env_drift.installed(sys.executable))
    except (OSError, subprocess.SubprocessError, ValueError) as error:
        return (f"{name}: cannot check ({error})", "missing", "python3.12 tools/bootstrap.py")
    wrong = [f"{n} {have} (lock {want})" for n, have, want in drift["different"]] + \
            [f"{n} missing" for n in drift["missing"]]
    if not wrong:
        return (name, "ok", "")
    return (f"{name}: {len(wrong)} differ: {', '.join(wrong[:3])}{' ...' if len(wrong) > 3 else ''}", "missing",
            f"{sys.executable} -m pip install --require-hashes -r {lock} (or rerun python3.12 {KIT}/tools/bootstrap.py)")


def _tool_row(tool: str) -> tuple[str, str, str]:
    """Doctor row for one tool: where it is, or the command that installs it."""
    found = shutil.which(tool)
    if found:
        return (f"{tool} ({found})", "ok", "")
    # Fixes name absolute paths: they work from any folder, not only from the kit's.
    if tool in BINARY_TOOLS:
        return (tool, "missing", f"{sys.executable} {KIT}/tools/install_binary.py {tool} --dest {Path(sys.executable).parent}")
    if tool in ("modelscan", "model_signing"):
        fix = (f"python3.12 {KIT}/tools/bootstrap.py --profiles own-models "
               f"(the model tools get their own environment, {models_bin_dir().parent})")
        return (tool, "missing", fix)
    return (tool, "missing", f"{sys.executable} -m pip install --require-hashes -r {KIT}/requirements-tools-lock.txt")


def select_steps(config: dict, stage: str, profiles: set[str], root: Path, variables: dict[str, str]) -> list[dict]:
    """The stage's steps for the declared profiles, each marked `_skip` with the reason it cannot run
    here (no file it applies to, or a required variable not set), or None."""
    selected = []
    for step in config["steps"]:
        if step["stage"] != stage:
            continue
        if step.get("profiles") and not set(step["profiles"]) & profiles:
            continue
        reason = None
        if step.get("applies_if_exists") and not any(root.glob(step["applies_if_exists"])):
            reason = f"no {step['applies_if_exists']}"
        missing = [v for v in step.get("requires_vars", []) if not variables.get(v)]
        if missing:
            reason = f"variable not set: {', '.join(missing)}"
        selected.append({**step, "_skip": reason})
    return selected


def scrubbed_env(needs_api_key: bool) -> dict[str, str]:
    """This process's environment without anything that looks like a credential (TOKEN, SECRET,
    PASSWORD, CREDENTIAL, PRIVATE_KEY, *_KEY). Only a step that declares `needs_api_key` keeps
    AISEC_API_KEY: scanners never see the CI's secrets."""
    env = {}
    for key, value in os.environ.items():
        sensitive = any(marker in key.upper() for marker in SCRUBBED_ENV_MARKERS) or key.upper().endswith("_KEY")
        if sensitive and not (needs_api_key and key in ALLOWED_SECRET_ENV):
            continue
        env[key] = value
    return env


def tool_version(argv: list[str] | None, env: dict[str, str]) -> str | None:
    """The version line a tool prints, for the report; None when it is missing or does not answer."""
    if not argv or shutil.which(argv[0]) is None:
        return None
    try:
        out = subprocess.run(argv, capture_output=True, text=True, timeout=30, env=env, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return version_line((out.stdout or out.stderr).strip().splitlines(), Path(argv[0]).name)


def version_line(lines: list[str], tool: str) -> str | None:
    """The line that states the tool's version: one naming the tool, else one saying "version", else the last.

    Bandit prints "bandit 1.9.4" and then "python version = ...": the line naming the tool wins.
    """
    for wanted in (lambda line: tool.lower() in line.lower(), lambda line: "version" in line.lower()):
        named = [line for line in lines if wanted(line)]
        if named:
            return named[0].strip()[:120]
    return lines[-1].strip()[:120] if lines else None


def blocking_gates_of(step: dict, policy: dict, root: Path, exceptions: list, stage: str, today, profiles,
                      variables: dict[str, str]) -> list[str]:
    """The enforced gates fed by this step's evidence that already block."""
    evidence = substitute(step.get("evidence", ""), variables)
    if not evidence:
        return []
    return [r.gate_id for r in gate_engine.evaluate(policy, root, exceptions, stage, today, profiles)
            if r.evidence == evidence and r.blocks]


def run_bounded(argv: list[str], cwd: Path, env: dict[str, str], timeout: int) -> subprocess.CompletedProcess:
    """Run a step in its own process group, and kill the whole group if it overruns.

    subprocess.run(timeout=...) only kills the direct child: pip-audit's pip, or a scanner's
    workers, would be left running after the step is reported as timed out.
    """
    with subprocess.Popen(argv, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                          start_new_session=True) as process:
        try:
            stdout, stderr = process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.communicate()
            raise
    return subprocess.CompletedProcess(argv, process.returncode, stdout, stderr)


def _timeout_seconds(step: dict, variables: dict[str, str]) -> int:
    """The step's time limit in seconds (900 by default). It may be a variable, such as
    "{secrets_timeout}", so a scheduled full scan can be given hours and a pull request minutes."""
    value = substitute(str(step.get("timeout_seconds", 900)), variables)
    if not value.isdigit() or int(value) < 1:
        raise ConfigError(f"step {step['id']}: timeout_seconds must be a positive whole number, not {value!r}")
    return int(value)


def _attempt(step: dict, argv: list[str], root: Path, env: dict[str, str], evidence: Path,
             started: float, record: dict) -> subprocess.CompletedProcess | dict:
    """Run the step's tool, with the retries a network step is allowed.

    Returns the last completed process, or the record of a step that timed out on every
    attempt or could not start. A retry first removes what the failed attempt wrote.
    """
    timeout = int(step.get("timeout_seconds", 900))
    attempts = 1 + int(step.get("retries", 0))
    allowed = step.get("ok_exit_codes")
    for attempt in range(1, attempts + 1):
        if attempt > 1 and evidence.exists():
            evidence.unlink()  # the retry's own result, or none
        try:
            completed = run_bounded(argv, root, env, timeout)
        except subprocess.TimeoutExpired:
            if attempt < attempts:
                continue
            detail = f"no result within {timeout} s"
            if step.get("network"):
                detail += f" ({step['network']} answered too slowly; tried {attempts} times)"
            return {**record, "status": "timeout", "seconds": round(time.time() - started, 1), "detail": detail}
        except OSError as error:
            return {**record, "status": "failed_to_start", "detail": str(error)[:200]}
        if allowed is None or completed.returncode in allowed or attempt == attempts or not step.get("network"):
            break
        # A network step that errored (service unreachable, rate limit): one more try.
    return completed


def _last_stderr_lines(completed: subprocess.CompletedProcess) -> str:
    """The tool's last two stderr lines, which usually say why it failed."""
    return " | ".join(completed.stderr.strip().splitlines()[-2:])[:300]


def run_step(step: dict, root: Path, variables: dict[str, str]) -> dict:
    """Run one evidence-producing step and return its record for the report.

    The evidence file is always this run's own: a stale one is removed first (unless the
    step declares `static_evidence`), and a tool that fails outside `ok_exit_codes` leaves no
    evidence behind, so the gate fails closed instead of reading an empty report as clean.
    Statuses: skipped, tool_missing, timeout, failed_to_start, tool_error, ran.
    """
    record = {"id": step["id"], "tool": substitute(step.get("tool", step["argv"][0]), variables),
              "evidence": substitute(step["evidence"], variables)}
    if step["_skip"]:
        _drop_stale_evidence(step, root, variables)
        return {**record, "status": "skipped", "detail": step["_skip"]}
    argv = [substitute(a, variables) for a in step["argv"]]
    evidence = root / substitute(step["evidence"], variables)
    evidence.parent.mkdir(parents=True, exist_ok=True)
    if evidence.exists() and not step.get("static_evidence"):
        evidence.unlink()  # never let a stale file from an earlier run pass as fresh evidence
    if shutil.which(argv[0]) is None:
        return {**record, "status": "tool_missing", "detail": f"{argv[0]} is not installed"}
    env = scrubbed_env(bool(step.get("needs_api_key")))
    env.update({key: substitute(value, variables) for key, value in step.get("env", {}).items()})
    step = {**step, "timeout_seconds": _timeout_seconds(step, variables)}
    started = time.time()
    completed = _attempt(step, argv, root, env, evidence, started, record)
    if isinstance(completed, dict):
        return completed
    allowed = step.get("ok_exit_codes")
    if allowed is not None and completed.returncode not in allowed:
        # The tool failed (network, crash, bad input). Some scanners still write a valid,
        # empty report in that case (OSV-Scanner exits 127 with "results": []), which would
        # read as "no findings". Discard it so the gate fails closed on missing evidence.
        if evidence.exists():
            evidence.unlink()
        return {**record, "status": "tool_error", "exit_status": completed.returncode,
                "seconds": round(time.time() - started, 1), "detail": _last_stderr_lines(completed)}
    if step.get("capture_stdout"):
        evidence.write_text(completed.stdout, encoding="utf-8")
    version_argv = [substitute(a, variables) for a in step["version_argv"]] if step.get("version_argv") else None
    record = _ran_record(record, completed, evidence, started, tool_version(version_argv, env))
    notes = producer_notes(argv, completed.stderr)
    return {**record, "notes": notes} if notes else record


def _drop_stale_evidence(step: dict, root: Path, variables: dict[str, str]) -> None:
    """A skipped step produces nothing this run, so whatever sits at its evidence path (a file left by
    an earlier run, or one committed to the repository) must not be judged as if it were fresh."""
    if step.get("static_evidence"):
        return
    evidence = root / substitute(step["evidence"], variables)
    if evidence.is_file():
        evidence.unlink()


def producer_notes(argv: list[str], stderr: str) -> list[str]:
    """The kit's own producers say what they decided on stderr ("secrets_scope: cannot find the merge
    base ... scanning the whole repository"): those lines, and only those, belong in the output and report."""
    stems = {Path(a).stem for a in argv if "/producers/" in a and a.endswith(".py")}
    return [line for line in stderr.splitlines() if line.split(":", 1)[0] in stems]


def _ran_record(record: dict, completed: subprocess.CompletedProcess, evidence: Path, started: float,
                version: str | None) -> dict:
    """The record of a step that ran: exit status, time, tool version and the evidence's hash.

    The exit status is informational (scanners exit non-zero when they find issues). When the
    tool left no usable evidence, its last stderr lines say why; the gate fails closed on it.
    """
    record = {**record, "status": "ran", "exit_status": completed.returncode,
              "seconds": round(time.time() - started, 1), "tool_version": version,
              "evidence_sha256": hashlib.sha256(evidence.read_bytes()).hexdigest() if evidence.is_file() else None}
    empty = not evidence.is_file() or evidence.stat().st_size == 0
    if empty and completed.stderr.strip():
        record["detail"] = _last_stderr_lines(completed)
    return record


def _parser() -> argparse.ArgumentParser:
    """The command line: plan, run, evaluate or doctor, for one stage of one repository."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", action="version", version=f"aisec-kit {VERSION}")
    parser.add_argument("command", choices=["plan", "run", "evaluate", "doctor"],
                        help="plan: list the steps; run: produce evidence, then judge it; evaluate: judge the "
                             "evidence already in reports/aisec without running anything; doctor: check the tools")
    parser.add_argument("--stage", choices=STAGES, help="required except for doctor (default pr)")
    parser.add_argument("--root", type=Path, default=Path.cwd(), help="repository under test")
    parser.add_argument("--config", type=Path, help="default: .aisec/aisec.config.json, else the kit's")
    parser.add_argument("--policy", type=Path,
                        help="default: .aisec/policy.json, checked against the kit's policy (a dropped or relaxed "
                             "kit gate blocks), else the kit's. A policy given here is taken as it is, unchecked")
    parser.add_argument("--exceptions", type=Path, help="default: .aisec/exceptions.json")
    parser.add_argument("--profiles", help="comma-separated: llm-app,mcp-agent,coding-agent,own-models")
    parser.add_argument("--var", action="append", default=[], metavar="KEY=VALUE", help="override a config variable")
    parser.add_argument("--summary", type=Path, help="append the Markdown summary here")
    parser.add_argument("--today", help="override today's date (UTC) for reproducible runs")
    parser.add_argument("--fail-fast", action=argparse.BooleanOptionalAction, default=None,
                        help="stop at the first step whose enforced gate already blocks (default: on for the stages "
                             "in the config's fail_fast_stages, supply_chain and evaluation; off for pr, which reports "
                             "everything at once)")
    return parser


def _variables(config: dict, root: Path, local: Path, overrides: list[str]) -> dict[str, str]:
    """Config variables, then the repository's .aisec/vars.json, then --var KEY=VALUE, each overriding the last."""
    variables = {**{k: str(v) for k, v in config.get("vars", {}).items()},
                 "root": str(root), "kit": str(KIT), "python": sys.executable,
                 "evidence_dir": config.get("evidence_dir", "reports/aisec")}
    overlay = local / "vars.json"  # per-repository variables without copying the whole config
    if overlay.is_file():
        overlay_vars = json.loads(overlay.read_text(encoding="utf-8"))
        if not isinstance(overlay_vars, dict):
            raise ConfigError(".aisec/vars.json needs an object: {\"name\": \"value\", ...}")
        # The built-ins say where the kit, the repository and the evidence are. A pull request that could
        # move them (say evidence_dir to a folder of committed fake reports) would choose its own verdict.
        builtin = sorted(set(overlay_vars) & BUILTIN_VARS)
        if builtin:
            raise ConfigError(f".aisec/vars.json cannot set built-in variables {builtin}: the kit sets them "
                              "(an operator can still pass --var)")
        variables.update({k: str(v) for k, v in overlay_vars.items()})
    for item in overrides:
        key, sep, value = item.partition("=")
        if not sep:
            raise ConfigError(f"--var needs KEY=VALUE, got {item!r}")
        variables[key] = value
    return variables


def _profiles(option: str | None, local: Path, config: dict) -> set[str]:
    """The declared system profiles: --profiles, else .aisec/profiles.json, else the config's.

    No profile declared means only the universal gates run; profile gates are opt-in.
    """
    if option is not None and option != "":
        declared, source = [p.strip() for p in option.split(",") if p.strip()], "--profiles"
        if not declared:
            # " " or "," would otherwise declare no profile and switch every profile gate off.
            raise ConfigError(f"--profiles {option!r} names no profile; leave it out to read .aisec/profiles.json")
    elif (local / "profiles.json").is_file():
        data = json.loads((local / "profiles.json").read_text(encoding="utf-8"))
        declared, source = (data.get("profiles") if isinstance(data, dict) else None), ".aisec/profiles.json"
        if not isinstance(declared, list) or not all(isinstance(p, str) for p in declared):
            raise ConfigError(".aisec/profiles.json needs {\"profiles\": [\"llm-app\", ...]}")
    else:
        return set(config.get("profiles") or [])
    # A misspelt profile would silently drop every gate of the profile meant: refuse it instead.
    unknown = set(declared) - KNOWN_PROFILES
    if unknown:
        raise ConfigError(f"{source}: unknown profiles {sorted(unknown)}; known: {sorted(KNOWN_PROFILES)}")
    return set(declared)


def required_evidence(policy: dict, stage: str, profiles: set[str]) -> frozenset[str]:
    """Evidence paths of the enforcing gates of this stage that apply to the declared profiles."""
    # A gate with applies_if_exists is N/A when its file is absent, so its step may be skipped.
    return frozenset(g["evidence"] for g in policy["gates"] if g.get("mode") == "enforce"
                     and g["stage"] == stage and not g.get("applies_if_exists")
                     and (not g.get("profiles") or set(g["profiles"]) & profiles))


def _print_doctor(steps: list[dict], variables: dict[str, str], stage: str,
                  required: frozenset[str] = frozenset(), root: Path | None = None) -> int:
    """`doctor`: one line per check with its fix; 1 when something the stage needs is missing."""
    rows = doctor(steps, variables, required) + (_input_rows(steps, variables, required, root) if root else [])
    for check, status, fix in rows:
        print(f"[{status:<7}] {check}" + (f"\n          fix: {fix}" if fix else ""))
    bad = [r for r in rows if r[1] == "missing"]
    print(f"aisec doctor: stage {stage}: " + (f"{len(bad)} missing; the gates would fail closed on them"
                                              if bad else "ready"))
    return 1 if bad else 0


def _print_plan(steps: list[dict], variables: dict[str, str]) -> int:
    """`plan`: each step, whether it would run, and its command line."""
    for step in steps:
        state = f"skip ({step['_skip']})" if step["_skip"] else "run"
        print(f"{step['id']:<24} {state:<34} {' '.join(substitute(a, variables) for a in step['argv'])}")
    return 0


def _run_steps(steps: list[dict], root: Path, variables: dict[str, str], fail_fast: bool,
               gate_args: tuple) -> tuple[list[dict], str | None]:
    """Run the steps in order and return their records, and why the run stopped early (or None).

    With fail_fast, once a step's enforced gate already blocks, the remaining steps are
    recorded as not_run instead of spending minutes on a result that is already decided.
    """
    records, stopped = [], None
    for step in steps:
        if stopped:
            # Not run this time, so whatever an earlier run left at its evidence path must not be
            # judged as this run's: its gate then reports MISSING, as for a skipped step.
            _drop_stale_evidence(step, root, variables)
            records.append({"id": step["id"], "stage": step["stage"], "status": "not_run",
                            "detail": f"stopped early: {stopped}"})
            print(f"[{'not_run':<12}] {step['id']} - stopped early: {stopped}", file=sys.stderr)
            continue
        record = run_step(step, root, variables)
        records.append(record)
        print(f"[{record['status']:<12}] {record['id']}"
              + (f" - {record['detail']}" if record.get("detail") else ""), file=sys.stderr)
        for note in record.get("notes", []):
            print(f"{'':15}{note}", file=sys.stderr)
        if fail_fast and not step["_skip"]:
            blocking = blocking_gates_of(step, *gate_args, variables)
            if blocking:
                stopped = f"{', '.join(blocking)} already blocks after {step['id']}"
    return records, stopped


def _gate_results(policy: dict, explicit_policy: bool, policy_path: Path, root: Path, exceptions: list[dict],
                  stage: str, today: dt.date, profiles: set[str]) -> list:
    """The verdict on every gate of the stage, plus gates a repository copy of the policy dropped
    and gates a policy switched off (shown as accepted risks)."""
    results = gate_engine.evaluate(policy, root, exceptions, stage, today, profiles)
    kit_policy = gate_engine.load_policy(DEFAULT_POLICY)
    if not explicit_policy and policy_path.resolve() != DEFAULT_POLICY.resolve():
        # The repository's own copy (.aisec/policy.json) must not silently drop gates added to the kit
        # later. An explicit --policy is the operator's choice and is taken as given.
        floor = gate_engine.gates_missing_from(policy, kit_policy, stage, profiles, today)
        # A gate the repository relaxed to advisory is reported once, as the floor's blocking row.
        relaxed = {r.gate_id for r in floor}
        results = [r for r in results if r.gate_id not in relaxed] + floor
    return results + gate_engine.accepted_risks(policy, kit_policy, stage, profiles, today)


def _exceptions_path(option: Path | None, local: Path) -> Path:
    """--exceptions, else .aisec/exceptions.json. A file named on the command line must exist: a typo
    would otherwise run with no exceptions and no word about it."""
    if option is not None and not option.is_file():
        raise ConfigError(f"--exceptions {option}: no such file")
    return option or local / "exceptions.json"


def _root_is_a_directory(root: Path) -> bool:
    """A --root that does not exist is a configuration error (exit 2), not a run that creates it."""
    if root.resolve().is_dir():
        return True
    print(f"aisec configuration error: --root {root} is not a directory", file=sys.stderr)
    return False


def _repository_file_or(own: Path, kit_default: Path) -> Path:
    """The repository's own copy in .aisec/ when it has one, otherwise the kit's file."""
    return own if own.is_file() else kit_default


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    """The parsed command line; --stage is required except for doctor, which defaults to pr."""
    parser = _parser()
    args = parser.parse_args(argv)
    if args.stage is None:
        if args.command != "doctor":
            parser.error("--stage is required")
        args.stage = "pr"
    return args


def main(argv: list[str] | None = None) -> int:
    """Command line entry point: 0 when no enforced gate blocks, 1 when one does, 2 on a configuration error."""
    args = _parse_args(argv)
    use_own_bin_dir()

    root = args.root.resolve()
    if not _root_is_a_directory(args.root):
        return 2
    local = root / ".aisec"
    config_path = args.config or _repository_file_or(local / "aisec.config.json", DEFAULT_CONFIG)
    policy_path = args.policy or _repository_file_or(local / "policy.json", DEFAULT_POLICY)
    try:
        config = load_config(config_path)
        today = dt.date.fromisoformat(args.today) if args.today else gate_engine.utc_today()
        policy = gate_engine.load_policy(policy_path, today)
        exceptions = gate_engine.load_exceptions(_exceptions_path(args.exceptions, local), today)
        variables = {**_variables(config, root, local, args.var), "today": today.isoformat()}
        profiles = _profiles(args.profiles, local, config)
        steps = select_steps(config, args.stage, profiles, root, variables)
        for step in steps:
            _timeout_seconds(step, variables)  # a bad limit is a config error before anything runs
    except (ConfigError, gate_engine.PolicyError, ValueError) as error:
        print(f"aisec configuration error: {error}", file=sys.stderr)
        return 2

    if args.command == "doctor":
        return _print_doctor(steps, variables, args.stage, required_evidence(policy, args.stage, profiles), root)
    if args.command == "plan":
        return _print_plan(steps, variables)

    evidence_dir = root / variables["evidence_dir"]
    evidence_dir.mkdir(parents=True, exist_ok=True)
    records, stopped = [], None
    if args.command == "run":
        fail_fast = args.fail_fast if args.fail_fast is not None else args.stage in config.get("fail_fast_stages", [])
        records, stopped = _run_steps(steps, root, variables, fail_fast,
                                      (policy, root, exceptions, args.stage, today, profiles))
    results = _gate_results(policy, args.policy is not None, policy_path, root, exceptions, args.stage, today, profiles)
    report = _report(args.stage, profiles, today, policy, policy_path, config_path, records, results)
    (evidence_dir / f"report-{args.stage}.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    summary = _summary(results, policy, records, stopped)
    if args.summary:
        with args.summary.open("a", encoding="utf-8") as handle:
            handle.write(summary)
    print(summary)
    return 1 if report["blocked"] else 0


def _report(stage: str, profiles: set[str], today: dt.date, policy: dict, policy_path: Path, config_path: Path,
            records: list[dict], results: list) -> dict:
    """The JSON report kept as evidence: which policy and config (by hash), each step's record and each gate's verdict."""
    return {
        "kit": "aisec-kit",
        "kit_version": VERSION,
        "stage": stage,
        "profiles": sorted(profiles),
        "evaluated_on": today.isoformat(),
        "policy_version": policy.get("policy_version"),
        "policy_sha256": hashlib.sha256(policy_path.read_bytes()).hexdigest(),
        "config_sha256": hashlib.sha256(config_path.read_bytes()).hexdigest(),
        "blocked": any(r.blocks for r in results),
        "steps": records,
        "gates": [r.__dict__ for r in results],
    }


def _summary(results: list, policy: dict, records: list[dict], stopped: str | None) -> str:
    """The Markdown summary, with a note when fail fast left steps out (only then: a block on
    the last step stops nothing)."""
    summary = gate_engine.render_markdown(results, str(policy.get("policy_version")), VERSION)
    not_run = [r["id"] for r in records if r["status"] == "not_run"]
    if not_run:
        summary += (f"\n**Stopped early (fail fast):** {stopped}; not run: {', '.join(not_run)}. "
                    "The stage is blocked either way; fix this first, then run it again.\n")
    return summary


if __name__ == "__main__":
    raise SystemExit(main())
