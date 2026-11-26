#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""aisec - portable security pipeline for LLM and agent workflows.

One CLI runs the same stages on a laptop, GitHub Actions, GitLab CI or Jenkins:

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
sys.path.insert(0, str(KIT / "core"))

import gate_engine  # noqa: E402

DEFAULT_CONFIG = KIT / "config" / "aisec.config.json"
DEFAULT_POLICY = KIT / "policy" / "ai-security-gates.v2.json"
STAGES = ("pr", "supply_chain", "evaluation", "release")
# Variables that must never reach a scanner or an evaluation step.
SCRUBBED_ENV_MARKERS = ("TOKEN", "SECRET", "PASSWORD", "CREDENTIAL", "PRIVATE_KEY")
ALLOWED_SECRET_ENV = {"AISEC_API_KEY"}  # only for steps that declare `needs_api_key`


class ConfigError(ValueError):
    pass


def load_config(path: Path) -> dict:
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
    for key, replacement in variables.items():
        value = value.replace("{" + key + "}", replacement)
    if "{" in value and "}" in value and any(f"{{{k}}}" in value for k in ("root", "kit", "evidence_dir", "python")):
        raise ConfigError(f"unresolved placeholder in {value!r}")
    return value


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


def doctor(steps: list[dict], variables: dict[str, str]) -> list[tuple[str, str, str]]:
    """Return (check, status, fix) rows; status is "ok", "missing" or "skip"."""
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
            rows.append((f"{step['id']}: not applicable here ({step['_skip']})", "skip", ""))
            continue
        first = substitute(step["argv"][0], variables)
        tools = ([] if first == sys.executable or first.startswith("{") else [first]) + step.get("requires_tools", [])
        for tool in tools:
            if tool in seen:
                continue
            seen.add(tool)
            rows.append(_tool_row(tool))
    return rows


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
            f"pip install --require-hashes -r {lock.name} (or rerun python3.12 tools/bootstrap.py)")


def _tool_row(tool: str) -> tuple[str, str, str]:
    found = shutil.which(tool)
    if found:
        return (f"{tool} ({found})", "ok", "")
    if tool in BINARY_TOOLS:
        return (tool, "missing", f"python3 tools/install_binary.py {tool} --dest <venv>/bin")
    if tool in ("modelscan", "model_signing"):
        return (tool, "missing", "pip install --require-hashes -r requirements-model-tools-lock.txt")
    return (tool, "missing", "pip install --require-hashes -r requirements-tools-lock.txt")


def select_steps(config: dict, stage: str, profiles: set[str], root: Path, variables: dict[str, str]) -> list[dict]:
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
    env = {}
    for key, value in os.environ.items():
        sensitive = any(marker in key.upper() for marker in SCRUBBED_ENV_MARKERS) or key.upper().endswith("_KEY")
        if sensitive and not (needs_api_key and key in ALLOWED_SECRET_ENV):
            continue
        env[key] = value
    return env


def tool_version(argv: list[str] | None, env: dict[str, str]) -> str | None:
    if not argv or shutil.which(argv[0]) is None:
        return None
    try:
        out = subprocess.run(argv, capture_output=True, text=True, timeout=30, env=env, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    lines = (out.stdout or out.stderr).strip().splitlines()
    # Most tools print one line; multi-line ones (osv-scanner) name the version on a line saying so.
    named = [line for line in lines if "version" in line.lower()]
    return (named[0] if named else lines[-1])[:120] if lines else None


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


def run_step(step: dict, root: Path, variables: dict[str, str]) -> dict:
    record = {"id": step["id"], "tool": step.get("tool", step["argv"][0]), "evidence": step["evidence"]}
    if step["_skip"]:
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
    started = time.time()
    timeout = int(step.get("timeout_seconds", 900))
    attempts = 1 + int(step.get("retries", 0))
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
        allowed = step.get("ok_exit_codes")
        if allowed is None or completed.returncode in allowed or attempt == attempts or not step.get("network"):
            break
        # A network step that errored (service unreachable, rate limit): one more try.
    allowed = step.get("ok_exit_codes")
    if allowed is not None and completed.returncode not in allowed:
        # The tool failed (network, crash, bad input). Some scanners still write a valid,
        # empty report in that case (OSV-Scanner exits 127 with "results": []), which would
        # read as "no findings". Discard it so the gate fails closed on missing evidence.
        if evidence.exists():
            evidence.unlink()
        detail = " | ".join(completed.stderr.strip().splitlines()[-2:])[:300]
        return {**record, "status": "tool_error", "exit_status": completed.returncode,
                "seconds": round(time.time() - started, 1), "detail": detail}
    if step.get("capture_stdout"):
        evidence.write_text(completed.stdout, encoding="utf-8")
    record.update({
        "status": "ran",
        "exit_status": completed.returncode,  # informational: scanners exit non-zero when they find issues
        "seconds": round(time.time() - started, 1),
        "tool_version": tool_version([substitute(a, variables) for a in step["version_argv"]], env)
        if step.get("version_argv") else None,
        "evidence_sha256": hashlib.sha256(evidence.read_bytes()).hexdigest() if evidence.is_file() else None,
    })
    empty = not evidence.is_file() or evidence.stat().st_size == 0
    if empty and completed.stderr.strip():
        # Why there is no usable evidence; the gate will fail closed on it.
        record["detail"] = " | ".join(completed.stderr.strip().splitlines()[-2:])[:300]
    return record


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=["plan", "run", "evaluate", "doctor"])
    parser.add_argument("--stage", choices=STAGES, help="required except for doctor (default pr)")
    parser.add_argument("--root", type=Path, default=Path.cwd(), help="repository under test")
    parser.add_argument("--config", type=Path)
    parser.add_argument("--policy", type=Path)
    parser.add_argument("--exceptions", type=Path)
    parser.add_argument("--profiles", help="comma-separated: llm-app,mcp-agent,coding-agent,own-models")
    parser.add_argument("--var", action="append", default=[], metavar="KEY=VALUE", help="override a config variable")
    parser.add_argument("--summary", type=Path, help="append the Markdown summary here")
    parser.add_argument("--today", help="override today's date for reproducible runs")
    parser.add_argument("--fail-fast", action=argparse.BooleanOptionalAction, default=None,
                        help="stop at the first step whose enforced gate already blocks (default: on for the stages "
                             "in the config's fail_fast_stages, supply_chain and evaluation; off for pr, which reports "
                             "everything at once)")
    args = parser.parse_args(argv)
    if args.stage is None:
        if args.command != "doctor":
            parser.error("--stage is required")
        args.stage = "pr"
    use_own_bin_dir()

    root = args.root.resolve()
    local = root / ".aisec"
    config_path = args.config or (local / "aisec.config.json" if (local / "aisec.config.json").is_file() else DEFAULT_CONFIG)
    policy_path = args.policy or (local / "policy.json" if (local / "policy.json").is_file() else DEFAULT_POLICY)
    exceptions_path = args.exceptions or local / "exceptions.json"
    try:
        config = load_config(config_path)
        policy = gate_engine.load_policy(policy_path)
        exceptions = gate_engine.load_exceptions(exceptions_path)
        variables = {**{k: str(v) for k, v in config.get("vars", {}).items()},
                     "root": str(root), "kit": str(KIT), "python": sys.executable,
                     "evidence_dir": config.get("evidence_dir", "reports/aisec")}
        overlay = local / "vars.json"  # per-repository variables without copying the whole config
        if overlay.is_file():
            variables.update({k: str(v) for k, v in json.loads(overlay.read_text(encoding="utf-8")).items()})
        for item in args.var:
            key, sep, value = item.partition("=")
            if not sep:
                raise ConfigError(f"--var needs KEY=VALUE, got {item!r}")
            variables[key] = value
        # No profile declared means only the universal gates run; profile gates are opt-in.
        # Precedence: --profiles, then .aisec/profiles.json (declared once per repository), then the config.
        if args.profiles:
            profiles = {p.strip() for p in args.profiles.split(",") if p.strip()}
        elif (local / "profiles.json").is_file():
            declared = json.loads((local / "profiles.json").read_text(encoding="utf-8")).get("profiles")
            if not isinstance(declared, list) or not all(isinstance(p, str) for p in declared):
                raise ConfigError(".aisec/profiles.json needs {\"profiles\": [\"llm-app\", ...]}")
            unknown = set(declared) - KNOWN_PROFILES
            if unknown:
                raise ConfigError(f".aisec/profiles.json: unknown profiles {sorted(unknown)}")
            profiles = set(declared)
        else:
            profiles = set(config.get("profiles") or [])
        today = dt.date.fromisoformat(args.today) if args.today else dt.date.today()
        steps = select_steps(config, args.stage, profiles, root, variables)
    except (ConfigError, gate_engine.PolicyError, ValueError) as error:
        print(f"aisec configuration error: {error}", file=sys.stderr)
        return 2

    if args.command == "doctor":
        rows = doctor(steps, variables)
        for check, status, fix in rows:
            print(f"[{status:<7}] {check}" + (f"\n          fix: {fix}" if fix else ""))
        bad = [r for r in rows if r[1] == "missing"]
        print(f"aisec doctor: stage {args.stage}: " + (f"{len(bad)} missing; the gates would fail closed on them"
                                                       if bad else "ready"))
        return 1 if bad else 0

    if args.command == "plan":
        for step in steps:
            state = f"skip ({step['_skip']})" if step["_skip"] else "run"
            print(f"{step['id']:<24} {state:<34} {' '.join(substitute(a, variables) for a in step['argv'])[:110]}")
        return 0

    evidence_dir = root / variables["evidence_dir"]
    evidence_dir.mkdir(parents=True, exist_ok=True)
    records = []
    stopped = None
    fail_fast = args.fail_fast if args.fail_fast is not None else args.stage in config.get("fail_fast_stages", [])
    if args.command == "run":
        for step in steps:
            if stopped:
                records.append({"id": step["id"], "stage": step["stage"], "status": "not_run",
                                "detail": f"stopped early: {stopped}"})
                print(f"[{'not_run':<12}] {step['id']} - stopped early: {stopped}", file=sys.stderr)
                continue
            record = run_step(step, root, variables)
            records.append(record)
            print(f"[{record['status']:<12}] {record['id']}"
                  + (f" - {record['detail']}" if record.get("detail") else ""), file=sys.stderr)
            if fail_fast and not step["_skip"]:
                blocking = blocking_gates_of(step, policy, root, exceptions, args.stage, today, profiles, variables)
                if blocking:
                    stopped = f"{', '.join(blocking)} already blocks after {step['id']}"

    results = gate_engine.evaluate(policy, root, exceptions, args.stage, today, profiles)
    if args.policy is None and policy_path.resolve() != DEFAULT_POLICY.resolve():
        # The repository's own copy (.aisec/policy.json) must not silently drop gates added to the kit
        # later. An explicit --policy is the operator's choice and is taken as given.
        results += gate_engine.gates_missing_from(policy, gate_engine.load_policy(DEFAULT_POLICY),
                                                  args.stage, profiles, today)
    # Every gate a policy switches off is shown as an accepted risk, whichever policy is in use.
    results += gate_engine.accepted_risks(policy, gate_engine.load_policy(DEFAULT_POLICY), args.stage, profiles, today)
    report = {
        "kit": "aisec-pipeline",
        "stage": args.stage,
        "profiles": sorted(profiles),
        "evaluated_on": today.isoformat(),
        "policy_version": policy.get("policy_version"),
        "policy_sha256": hashlib.sha256(policy_path.read_bytes()).hexdigest(),
        "config_sha256": hashlib.sha256(config_path.read_bytes()).hexdigest(),
        "blocked": any(r.blocks for r in results),
        "steps": records,
        "gates": [r.__dict__ for r in results],
    }
    (evidence_dir / f"report-{args.stage}.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    summary = gate_engine.render_markdown(results, str(policy.get("policy_version")))
    not_run = [r["id"] for r in records if r["status"] == "not_run"]
    if not_run:  # only when something was actually left out: a block on the last step stops nothing
        summary += (f"\n**Stopped early (fail fast):** {stopped}; not run: {', '.join(not_run)}. "
                    "The stage is blocked either way; fix this first, then run it again.\n")
    if args.summary:
        with args.summary.open("a", encoding="utf-8") as handle:
            handle.write(summary)
    print(summary)
    return 1 if report["blocked"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
