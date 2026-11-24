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
    r"sourcegraph/amp[\w-]*|block/goose[\w-]*)(@|$)", re.I)
AGENT_CLI = re.compile(
    r"(^|[\s;&|(])(claude|codex|gemini|aider|opencode|cursor-agent|goose|openhands|amp)\s+(-|exec|run|-p|\")", re.I)
UNTRUSTED_TRIGGERS = {"pull_request_target", "issues", "issue_comment", "pull_request_review",
                      "pull_request_review_comment", "discussion", "discussion_comment", "workflow_run"}
UNTRUSTED_FIELDS = re.compile(
    r"\$\{\{[^}]*github\.(event\.(issue|pull_request|comment|review|discussion|head_commit)\.[\w.]*"
    r"(title|body|message|ref|label|name|email)|head_ref)[^}]*\}\}", re.I)
GITLAB_UNTRUSTED = re.compile(
    r"\$\{?(CI_MERGE_REQUEST_TITLE|CI_MERGE_REQUEST_DESCRIPTION|CI_COMMIT_MESSAGE|CI_COMMIT_TITLE|"
    r"CI_COMMIT_DESCRIPTION|CI_MERGE_REQUEST_SOURCE_BRANCH_NAME|CI_COMMIT_REF_NAME)\}?")
APPROVAL_BYPASS = re.compile(
    r"--dangerously-skip-permissions|--yolo|--full-auto|danger-full-access|bypassPermissions|"
    r"--dangerously-bypass-approvals-and-sandbox|approval[-_]policy[\"'\s:=]+never", re.I)
TOOL_LIMIT = re.compile(r"allowed[-_]?tools|disallowed[-_]?tools|--sandbox|sandbox[-_]mode|read-only|permission-mode", re.I)
SECRET_REF = re.compile(r"\$\{\{\s*secrets\.(?!GITHUB_TOKEN\b)\w+", re.I)
SHA_PIN = re.compile(r"@[0-9a-f]{40}$")
WRITE_SCOPES = {"contents", "pull-requests", "issues", "actions", "id-token", "packages", "deployments"}


def _finding(rule: str, severity: str, location: str, title: str) -> dict:
    return {"rule": rule, "severity": severity, "location": location, "title": title}


def _triggers(workflow: dict) -> set[str]:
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


def scan_github_workflow(path: Path, rel: str) -> list[dict]:
    try:
        workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError:
        return [_finding("unparseable-workflow", "HIGH", rel, "workflow could not be parsed; not evaluated")]
    if not isinstance(workflow, dict) or not isinstance(workflow.get("jobs"), dict):
        return []
    findings = []
    triggers = _triggers(workflow)
    untrusted = sorted(triggers & UNTRUSTED_TRIGGERS)
    for job_name, job in workflow["jobs"].items():
        if not isinstance(job, dict):
            continue
        agent_steps = []
        for index, step in enumerate(job.get("steps") or []):
            if not isinstance(step, dict):
                continue
            uses, run = str(step.get("uses", "")), str(step.get("run", ""))
            if AGENT_ACTIONS.match(uses) or AGENT_CLI.search(run):
                agent_steps.append((index, step))
        if not agent_steps:
            continue
        where = f"{rel}:{job_name}"
        job_text = json.dumps(job, default=str)
        has_write, declared = _write_permissions(job.get("permissions", workflow.get("permissions")))
        has_secrets = bool(SECRET_REF.search(job_text))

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
        for index, step in agent_steps:
            step_text = json.dumps(step, default=str)
            step_where = f"{where}:step{index + 1}"
            if UNTRUSTED_FIELDS.search(step_text):
                findings.append(_finding("untrusted-text-in-prompt", "HIGH", step_where,
                                         "issue/PR text is interpolated into the agent step"))
            if APPROVAL_BYPASS.search(step_text):
                findings.append(_finding("approval-bypass", "HIGH", step_where,
                                         "agent runs with approvals or sandbox disabled"))
            if not TOOL_LIMIT.search(step_text):
                findings.append(_finding("no-tool-restriction", "MEDIUM", step_where,
                                         "no tool allow-list or sandbox setting on the agent step"))
            uses = str(step.get("uses", ""))
            if uses and not uses.startswith("./") and not SHA_PIN.search(uses):
                findings.append(_finding("agent-action-not-pinned", "MEDIUM", step_where,
                                         "agent action referenced by a mutable tag"))
    return findings


def scan_gitlab_ci(path: Path, rel: str) -> list[dict]:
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
        if not AGENT_CLI.search(script):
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
    findings, scanned = [], []
    workflow_dir = root / ".github" / "workflows"
    for path in sorted(workflow_dir.glob("*.y*ml")) if workflow_dir.is_dir() else []:
        rel = path.relative_to(root).as_posix()
        scanned.append(rel)
        findings += scan_github_workflow(path, rel)
    for name in (".gitlab-ci.yml", ".gitlab-ci.yaml"):
        if (root / name).is_file():
            scanned.append(name)
            findings += scan_gitlab_ci(root / name, name)
    return {"producer": "agent-ci-guard", "scanned": scanned, "findings": findings}


def main(argv: list[str] | None = None) -> int:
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
