# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""Find AI coding agents wired into CI in ways that prompt injection can exploit.

The exploitable pattern (PromptPwnd, "Comment and Control") needs two things at
once: an agent that reads attacker-controlled text (issue, PR title, comment)
and a job that holds secrets or a write token. This producer reads workflow
files as data and reports that combination and its ingredients. It never runs a
workflow, an agent or a model.

Output contract: {"producer": "agent-ci-guard", "findings": [{rule, severity, location, title}]}
Requires PyYAML (producer-side dependency; the gate engine stays standard library).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

import yaml

AGENT_ACTIONS = re.compile(
    r"^(anthropics/claude-code(-base)?-action|openai/codex-action|google-github-actions/run-gemini-cli|"
    r"google-gemini/gemini-cli-action|all-hands-ai/openhands[\w-]*|github/copilot[\w-]*|"
    r"sourcegraph/amp[\w-]*|block/goose[\w-]*)(@|$)", re.IGNORECASE)
# The command alone or by a path (./node_modules/.bin/claude, $HOME/.local/bin/aider), then an option,
# a subcommand or a quoted prompt.
AGENT_CLI = re.compile(
    r"(^|[\s;&|(])([\w.~${}/-]*/)?(claude|codex|gemini|aider|opencode|cursor-agent|goose|openhands|amp)"
    r"\s+(-|exec|run|-p|\"|')", re.IGNORECASE)
# The same agents started through a package runner, the way their own docs often show it:
# `npx @anthropic-ai/claude-code -p ...`, `npm exec -y @google/gemini-cli`, `uvx --from aider-chat aider`.
AGENT_PACKAGES = re.compile(
    r"(^|[\s;&|(])(npx|bunx|bun\s+x|pnpx|pnpm\s+dlx|pnpm\s+exec|yarn\s+dlx|npm\s+exec|npm\s+x|uvx|pipx\s+run)\b[^\n;&|]*?"
    r"(@anthropic-ai/claude-code|@openai/codex|@google/gemini-cli|aider-chat|opencode-ai|@sourcegraph/amp|"
    r"cursor-agent|goose-ai|openhands-ai)\b", re.IGNORECASE)
UNTRUSTED_TRIGGERS = {"pull_request_target", "issues", "issue_comment", "pull_request_review",
                      "pull_request_review_comment", "discussion", "discussion_comment", "workflow_run"}
UNTRUSTED_FIELDS = re.compile(
    r"\$\{\{[^}]*github\.(event\.(issue|pull_request|comment|review|discussion|head_commit)\.[\w.]*"
    r"(title|body|message|ref|label|name|email)|head_ref)[^}]*\}\}", re.IGNORECASE)
GITLAB_UNTRUSTED = re.compile(
    r"\$\{?(CI_MERGE_REQUEST_TITLE|CI_MERGE_REQUEST_DESCRIPTION|CI_COMMIT_MESSAGE|CI_COMMIT_TITLE|"
    r"CI_COMMIT_DESCRIPTION|CI_MERGE_REQUEST_SOURCE_BRANCH_NAME|CI_COMMIT_REF_NAME)\}?")
APPROVAL_BYPASS = re.compile(
    r"--dangerously-skip-permissions|--yolo|--full-auto|danger-full-access|bypassPermissions|"
    r"--dangerously-bypass-approvals-and-sandbox|approval[-_]policy[\"'\s:=]+never", re.IGNORECASE)
TOOL_LIMIT = re.compile(r"allowed[-_]?tools|disallowed[-_]?tools|--sandbox|sandbox[-_]mode|read-only|permission-mode", re.IGNORECASE)
SECRET_REF = re.compile(r"\$\{\{\s*secrets\.(?!GITHUB_TOKEN\b)\w+", re.IGNORECASE)
SHA_PIN = re.compile(r"@[0-9a-f]{40}$")
WRITE_SCOPES = {"contents", "pull-requests", "issues", "actions", "id-token", "packages", "deployments"}


def runs_an_agent(script: str) -> bool:
    """Does this shell text start a coding agent, by its command or through a package runner?"""
    return bool(AGENT_CLI.search(script) or AGENT_PACKAGES.search(script))


def _finding(rule: str, severity: str, location: str, title: str) -> dict:
    """One finding in the evidence format the gate engine reads."""
    return {"rule": rule, "severity": severity, "location": location, "title": title}


def _triggers(workflow: dict) -> set[str]:
    """The events that start a workflow, whichever way `on:` is written."""
    on = workflow.get("on", workflow.get(True))  # YAML 1.1 parses the bare key `on` as True
    if isinstance(on, str):
        return {on}
    if isinstance(on, list):
        return {str(item) for item in on}
    if isinstance(on, dict):
        return {str(key) for key in on}
    return set()


def _write_permissions(perms: object) -> tuple[bool, bool]:
    """Return (has_write, is_declared)."""
    if perms is None:
        return True, False  # undeclared: the token may default to read/write
    if isinstance(perms, str):
        return perms == "write-all", True
    if isinstance(perms, dict):
        return any(v == "write" and k in WRITE_SCOPES for k, v in perms.items()), True
    return True, False


def _agent_steps(job: dict, root: Path | None = None) -> list[tuple[int, dict]]:
    """(index, step) of every step that runs a known coding agent: as an action, on the command line,
    or inside a local composite action it calls (`uses: ./.github/actions/x`), which is then judged
    with the action's steps folded into the calling step."""
    steps = []
    for index, step in enumerate(job.get("steps") or []):
        if not isinstance(step, dict):
            continue
        uses = str(step.get("uses", ""))
        inner = local_action_steps(root, uses) if root is not None and uses.startswith("./") else []
        if root is not None:
            step = with_scripts(root, step)
            inner = [with_scripts(root, s) for s in inner]
        if inner and any(_is_agent_step(s) for s in inner):
            steps.append((index, {**step, "composite_steps": inner}))
        elif _is_agent_step(step):
            steps.append((index, step))
    return steps


def _is_agent_step(step: dict) -> bool:
    """Does this step run a coding agent, as a known action, on its command line, or in a
    repository script that its command line runs (folded in as `script_text`)?"""
    script = re.sub(r"[\"'`,\[\]()]", " ", str(step.get("script_text", "")))  # ["claude", "-p"], os.system("…")
    return bool(AGENT_ACTIONS.match(str(step.get("uses", "")))
                or runs_an_agent(str(step.get("run", ""))) or runs_an_agent(script))


SCRIPT_REF = re.compile(r"(?<![\w$/{-])(\.{0,2}/?[\w.-]+(?:/[\w.-]+)*\.(?:sh|bash|zsh|py|js|mjs|cjs|ts|ps1|rb|pl))\b")
MAX_SCRIPT_BYTES = 1_000_000


def with_scripts(root: Path, step: dict) -> dict:
    """The step with the text of the repository scripts its `run` names (`./scripts/triage.sh`,
    `bash ci/run.sh`, `python tools/x.py`) as `script_text`: an agent started from a script is
    still started by this step."""
    run = str(step.get("run", ""))
    texts, base = [], root.resolve()
    for name in dict.fromkeys(m.group(1) for m in SCRIPT_REF.finditer(run)):
        path = (base / name).resolve()
        if path.is_relative_to(base) and path.is_file() and path.stat().st_size <= MAX_SCRIPT_BYTES:
            texts.append(path.read_text(encoding="utf-8", errors="replace"))
    return {**step, "script_text": "\n".join(texts)} if texts else step


def local_action_steps(root: Path, uses: str, depth: int = 0) -> list[dict]:
    """The steps of a local composite action (`./path` with an action.yml or action.yaml), with the
    local actions it calls in turn expanded (three levels at most); [] when it is not one."""
    folder = (root / uses.removeprefix("./")).resolve()
    if depth > 3 or not folder.is_relative_to(root.resolve()):
        return []
    for name in ("action.yml", "action.yaml"):
        if (folder / name).is_file():
            try:
                action = yaml.safe_load((folder / name).read_text(encoding="utf-8"))
            except (yaml.YAMLError, UnicodeDecodeError):
                return [{"run": "unparseable local action", "uses": uses}]
            break
    else:
        return []
    runs = action.get("runs") if isinstance(action, dict) else None
    steps = [s for s in (runs.get("steps") or []) if isinstance(s, dict)] if isinstance(runs, dict) else []
    expanded = []
    for step in steps:
        expanded.append(step)
        if str(step.get("uses", "")).startswith("./"):
            expanded += local_action_steps(root, str(step["uses"]), depth + 1)
    return expanded


def _job_findings(job: dict, workflow: dict, untrusted: list[str], where: str) -> list[dict]:
    """The job around an agent: attacker-controlled triggers, and what the agent can act with
    (a write token, secrets, or permissions nobody declared)."""
    findings = []
    has_write, declared = _write_permissions(job.get("permissions", workflow.get("permissions")))
    has_secrets = bool(SECRET_REF.search(json.dumps(job, default=str)))
    if untrusted and (has_write or has_secrets):
        findings.append(_finding("untrusted-trigger-with-privilege", "CRITICAL", where,
                                 f"agent runs on {', '.join(untrusted)} with "
                                 f"{'a write token' if has_write else 'secrets'}: injected text can act with them"))
    elif untrusted:
        findings.append(_finding("untrusted-trigger", "HIGH", where,
                                 f"agent runs on {', '.join(untrusted)}, which carries attacker-controlled text"))
    if not declared:
        findings.append(_finding("permissions-not-declared", "HIGH", where,
                                 "no explicit permissions for a job that runs an agent"))
    elif has_write:
        findings.append(_finding("write-permission", "MEDIUM", where,
                                 "agent job holds a write-scoped token; require human review of its output"))
    return findings


def _agent_step_findings(step: dict, where: str) -> list[dict]:
    """One agent step: untrusted text in its prompt, approvals or sandbox switched off, no tool
    restriction, and an action referenced by a tag that can move."""
    findings = []
    step_text = json.dumps(step, default=str)
    if UNTRUSTED_FIELDS.search(step_text):
        findings.append(_finding("untrusted-text-in-prompt", "HIGH", where,
                                 "issue/PR text is interpolated into the agent step"))
    if APPROVAL_BYPASS.search(step_text):
        findings.append(_finding("approval-bypass", "HIGH", where,
                                 "agent runs with approvals or sandbox disabled"))
    if not TOOL_LIMIT.search(step_text):
        findings.append(_finding("no-tool-restriction", "MEDIUM", where,
                                 "no tool allow-list or sandbox setting on the agent step"))
    uses = str(step.get("uses", ""))
    if uses and not uses.startswith("./") and not SHA_PIN.search(uses):
        findings.append(_finding("agent-action-not-pinned", "MEDIUM", where,
                                 "agent action referenced by a mutable tag"))
    return findings


def scan_github_workflow(path: Path, rel: str, root: Path | None = None) -> list[dict]:
    """Every job of a GitHub Actions workflow that runs a coding agent: the job's exposure
    (_job_findings), then each agent step (_agent_step_findings)."""
    try:
        workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError:
        return [_finding("unparseable-workflow", "HIGH", rel, "workflow could not be parsed; not evaluated")]
    if not isinstance(workflow, dict) or not isinstance(workflow.get("jobs"), dict):
        return []
    findings = []
    untrusted = sorted(_triggers(workflow) & UNTRUSTED_TRIGGERS)
    for job_name, job in workflow["jobs"].items():
        if not isinstance(job, dict):
            continue
        where = f"{rel}:{job_name}"
        for job_where, agent_job, agent_steps in _agent_jobs(job, where, root):
            findings += _job_findings(agent_job, workflow, untrusted, job_where)
            for index, step in agent_steps:
                findings += _agent_step_findings(step, f"{job_where}:step{index + 1}")
    return findings


def _agent_jobs(job: dict, where: str, root: Path | None, depth: int = 0) -> list[tuple[str, dict, list]]:
    """(location, job, agent steps) for this job, and for the jobs of a local reusable workflow it
    calls (`uses: ./.github/workflows/x.yml`), three levels deep. A called job is judged with the
    caller's triggers and the caller's token: the attacker's text arrives with the caller's event."""
    uses = str(job.get("uses", ""))
    if not (root is not None and uses.startswith("./") and depth < 3):
        steps = _agent_steps(job, root)
        return [(where, job, steps)] if steps else []
    called = local_workflow_jobs(root, uses)
    found = []
    for name, inner in called.items():
        # The called job's token can only narrow the caller's: judge with the caller's grant unless
        # the called job declares its own, and with whatever the caller passes in (secrets, with).
        merged = {**inner, "caller_secrets": job.get("secrets"), "caller_with": job.get("with")}
        granted = inner.get("permissions", job.get("permissions"))
        if granted is not None:  # else the caller's workflow-level permissions apply, as for any job
            merged["permissions"] = granted
        found += _agent_jobs(merged, f"{where}->{uses}:{name}", root, depth + 1)
    return found


def local_workflow_jobs(root: Path, uses: str) -> dict:
    """The jobs of a local reusable workflow (`./.github/workflows/x.yml`, optional @ref ignored)."""
    path = (root / uses.removeprefix("./").split("@", 1)[0]).resolve()
    if not path.is_relative_to(root.resolve()) or not path.is_file():
        return {}
    try:
        workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (yaml.YAMLError, UnicodeDecodeError):
        return {"unparseable": {"steps": [{"run": "unparseable reusable workflow"}]}}
    jobs = workflow.get("jobs") if isinstance(workflow, dict) else None
    return {k: v for k, v in jobs.items() if isinstance(v, dict)} if isinstance(jobs, dict) else {}


def scan_gitlab_ci(path: Path, rel: str) -> list[dict]:
    """Every GitLab CI job whose scripts run a coding agent: merge request or commit text passed to it,
    approvals or sandbox switched off, no tool restriction."""
    try:
        config = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError:
        return [_finding("unparseable-workflow", "HIGH", rel, "pipeline could not be parsed; not evaluated")]
    findings = []
    for job_name, job in (config or {}).items() if isinstance(config, dict) else []:
        if not isinstance(job, dict):
            continue
        script = "\n".join(str(line) for key in ("before_script", "script", "after_script")
                           for line in (job.get(key) or []) if not isinstance(line, (dict, list)))
        if not runs_an_agent(script):
            continue
        where = f"{rel}:{job_name}"
        if GITLAB_UNTRUSTED.search(script):
            findings.append(_finding("untrusted-text-in-prompt", "HIGH", where,
                                     "merge request or commit text is passed to the agent"))
        if APPROVAL_BYPASS.search(script):
            findings.append(_finding("approval-bypass", "HIGH", where, "agent runs with approvals or sandbox disabled"))
        if not TOOL_LIMIT.search(script):
            findings.append(_finding("no-tool-restriction", "MEDIUM", where, "no tool allow-list or sandbox setting"))
    return findings


def scan(root: Path) -> dict:
    """All GitHub Actions workflows and the GitLab CI file of a repository; never runs any of them."""
    findings, scanned = [], []
    workflow_dir = root / ".github" / "workflows"
    for path in sorted(workflow_dir.glob("*.y*ml")) if workflow_dir.is_dir() else []:
        rel = path.relative_to(root).as_posix()
        scanned.append(rel)
        findings += scan_github_workflow(path, rel, root)
    for name in (".gitlab-ci.yml", ".gitlab-ci.yaml"):
        if (root / name).is_file():
            scanned.append(name)
            findings += scan_gitlab_ci(root / name, name)
    return {"producer": "agent-ci-guard", "scanned": scanned, "findings": findings}


def main(argv: list[str] | None = None) -> int:
    """Command line: write the G11 findings for --root to --out. Always exits 0: the gate decides."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    report = scan(args.root.resolve())
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"agent-ci-guard: {len(report['scanned'])} files, {len(report['findings'])} findings", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
