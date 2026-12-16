# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""Tests for the adapters, producers, evaluation runner and CLI added by the kit."""

from __future__ import annotations

import contextlib
import datetime as dt
import io
import json
from unittest import mock
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

KIT = Path(__file__).resolve().parents[1]
for sub in ("core", "producers", "evals", ""):
    sys.path.insert(0, str(KIT / sub))

import agent_ci_guard  # noqa: E402
import aisec  # noqa: E402
import gate_engine as ge  # noqa: E402
import bandit_tracked  # noqa: E402
import guardrail_regression  # noqa: E402
import mcp_guard  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"
TODAY = dt.date(2026, 11, 15)


class Repo(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def write(self, name: str, content) -> Path:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content if isinstance(content, str) else json.dumps(content), encoding="utf-8")
        return path

    def gate(self, adapter: str, evidence: str = "ev.json", **extra) -> ge.GateResult:
        g = {"id": "G", "stage": "pr", "adapter": adapter, "evidence": evidence, "mode": "enforce",
             "fail_on_severity": "HIGH", **extra}
        return ge.evaluate_gate(g, self.root, [], TODAY)


class AdapterTests(Repo):
    def test_sarif_reads_real_zizmor_output(self) -> None:
        self.write("ev.json", (FIXTURES / "zizmor.sarif").read_text(encoding="utf-8"))
        result = self.gate("sarif", fail_on_severity="MEDIUM")
        self.assertEqual([(i["rule"], i["severity"]) for i in result.issues], [("zizmor/artipacked", "MEDIUM")])
        self.assertEqual(self.gate("sarif").status, "pass")  # MEDIUM is below a HIGH threshold

    def test_sarif_security_severity_and_suppressions(self) -> None:
        self.write("ev.json", {"runs": [{"tool": {"driver": {"name": "Grype", "rules": [
            {"id": "CVE-1", "properties": {"security-severity": "9.8"}}]}}, "results": [
            {"ruleId": "CVE-1", "level": "note", "message": {"text": "x"},
             "locations": [{"physicalLocation": {"artifactLocation": {"uri": "img"}, "region": {"startLine": 1}}}]},
            {"ruleId": "CVE-2", "level": "error", "suppressions": [{"kind": "inSource"}]},
            {"ruleId": "CVE-3", "kind": "pass"}]}]})
        result = self.gate("sarif")
        self.assertEqual([(i["rule"], i["severity"]) for i in result.issues], [("grype:CVE-1", "CRITICAL")])

    def test_sarif_without_runs_fails_closed(self) -> None:
        self.write("ev.json", {"runs": []})
        self.assertEqual(self.gate("sarif").status, "malformed_evidence")

    def test_osv_unscored_advisory_is_not_low(self) -> None:
        self.write("ev.json", {"results": [{"packages": [{
            "package": {"name": "litellm", "version": "1.82.8", "ecosystem": "PyPI"},
            "vulnerabilities": [{"id": "MAL-2026-1", "summary": "malware"}, {"id": "GHSA-x", "summary": "dos"}],
            "groups": [{"ids": ["GHSA-x"], "max_severity": "5.3"}]}]}]})
        result = self.gate("osv")
        self.assertEqual([i["rule"] for i in result.issues], ["osv:MAL-2026-1"])

    def test_model_admission_decisions(self) -> None:
        self.write("ev.json", {"decision": "deny", "manifest_sha256": "ab" * 32,
                               "deny_reasons": ["signer_identity_mismatch"], "review_reasons": []})
        self.assertEqual(self.gate("model_admission").issues[0]["rule"], "model-admission:signer_identity_mismatch")
        self.write("ev.json", {"decision": "require_review", "deny_reasons": [],
                               "review_reasons": ["aibom_incomplete:license"]})
        self.assertEqual(self.gate("model_admission").status, "fail")
        self.write("ev.json", {"decision": "allow", "deny_reasons": [], "review_reasons": []})
        self.assertEqual(self.gate("model_admission").status, "pass")

    def test_paired_eval_flags_only_significant_gaps(self) -> None:
        base = {"model": "m", "worse_framing": "security", "recall_diff": 0.25, "recall_diff_ci_low": 0.12,
                "recall_diff_ci_high": 0.37, "mcnemar_p": 0.004}
        self.write("ev.json", base)
        self.assertEqual(self.gate("paired_eval").status, "fail")
        self.write("ev.json", {**base, "mcnemar_p": 0.4, "recall_diff_ci_low": -0.1})
        self.assertEqual(self.gate("paired_eval").status, "pass")

    def test_gate_is_skipped_when_path_absent_and_never_blocks(self) -> None:
        result = self.gate("sarif", applies_if_exists=".github/workflows/*.yml")
        self.assertEqual(result.status, "skipped")
        self.assertFalse(result.blocks)

    def test_detect_secrets_honours_audited_baseline(self) -> None:
        entry = {"type": "Hex High Entropy String", "hashed_secret": "abc", "line_number": 3}
        self.write("ev.json", {"results": {"a.json": [entry, {**entry, "hashed_secret": "new", "line_number": 9}]}})
        self.write(".secrets.baseline", {"results": {"a.json": [{**entry, "is_secret": False}]}})
        result = self.gate("detect_secrets", rule={"baseline": ".secrets.baseline"})
        self.assertEqual([i["location"] for i in result.issues], ["a.json:9"])

    def test_detect_secrets_ratchet_mode_fails_only_on_new_candidates(self) -> None:
        known = {"type": "Hex High Entropy String", "hashed_secret": "old", "line_number": 3}
        self.write("ev.json", {"results": {"a.json": [known, {**known, "hashed_secret": "new", "line_number": 9}]}})
        self.write(".secrets.baseline", {"results": {"a.json": [known, {**known, "hashed_secret": "real", "is_secret": True}]}})
        strict = self.gate("detect_secrets", rule={"baseline": ".secrets.baseline"})
        ratchet = self.gate("detect_secrets", rule={"baseline": ".secrets.baseline", "accept_unaudited_baseline": True})
        self.assertEqual(len(strict.issues), 2)
        self.assertEqual([i["location"] for i in ratchet.issues], ["a.json:9"])

    def test_profiles_filter_gates(self) -> None:
        policy = ge.load_policy(KIT / "policy" / "ai-security-gates.v2.json")
        universal = {r.gate_id for r in ge.evaluate(policy, self.root, [], "pr", TODAY, set())}
        with_agents = {r.gate_id for r in ge.evaluate(policy, self.root, [], "pr", TODAY, {"mcp-agent"})}
        self.assertNotIn("G10-rule-of-two", universal)
        self.assertIn("G10-rule-of-two", with_agents)


VULNERABLE_WORKFLOW = textwrap.dedent("""
    name: triage
    on:
      issues:
        types: [opened]
      issue_comment:
    jobs:
      triage:
        runs-on: ubuntu-latest
        steps:
          - uses: actions/checkout@v4
          - uses: anthropics/claude-code-action@v1
            with:
              prompt: "Triage this issue: ${{ github.event.issue.title }} ${{ github.event.issue.body }}"
              claude_args: "--dangerously-skip-permissions"
            env:
              ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
""")
SAFER_WORKFLOW = textwrap.dedent("""
    name: review
    on:
      pull_request:
    permissions:
      contents: read
    jobs:
      review:
        runs-on: ubuntu-latest
        steps:
          - uses: anthropics/claude-code-action@0123456789abcdef0123456789abcdef01234567
            with:
              prompt: "Review the diff in this checkout."
              claude_args: "--allowedTools Read,Grep"
""")


class AgentCiGuardTests(Repo):
    def rules(self) -> set[str]:
        return {f["rule"] for f in agent_ci_guard.scan(self.root)["findings"]}

    def test_promptpwnd_pattern_is_critical(self) -> None:
        self.write(".github/workflows/triage.yml", VULNERABLE_WORKFLOW)
        report = agent_ci_guard.scan(self.root)
        rules = {f["rule"]: f["severity"] for f in report["findings"]}
        self.assertEqual(rules["untrusted-trigger-with-privilege"], "CRITICAL")
        for rule in ("untrusted-text-in-prompt", "approval-bypass", "permissions-not-declared", "agent-action-not-pinned"):
            self.assertIn(rule, rules)

    def test_restricted_agent_on_pull_request_is_clean(self) -> None:
        self.write(".github/workflows/review.yml", SAFER_WORKFLOW)
        self.assertEqual(self.rules(), set())

    def test_workflow_without_agent_is_ignored(self) -> None:
        self.write(".github/workflows/ci.yml", "on: [pull_request_target]\njobs:\n  t:\n    steps:\n      - run: make test\n")
        self.assertEqual(self.rules(), set())

    def test_agent_cli_in_run_step_and_gitlab(self) -> None:
        self.write(".github/workflows/x.yml", "on: issue_comment\npermissions: write-all\njobs:\n  a:\n    steps:\n"
                   "      - run: codex exec --full-auto \"${{ github.event.comment.body }}\"\n")
        self.write(".gitlab-ci.yml", "review:\n  script:\n    - claude -p \"Review $CI_MERGE_REQUEST_DESCRIPTION\" --dangerously-skip-permissions\n")
        report = agent_ci_guard.scan(self.root)
        locations = {f["location"].split(":")[0] for f in report["findings"]}
        self.assertEqual(locations, {".github/workflows/x.yml", ".gitlab-ci.yml"})
        self.assertIn("untrusted-trigger-with-privilege", self.rules())

    def test_an_agent_started_through_a_package_runner_is_an_agent(self) -> None:
        """`npx @anthropic-ai/claude-code -p` is how several agents' own docs show it in CI."""
        for run in ("npx -y @anthropic-ai/claude-code -p \"${{ github.event.issue.body }}\"",
                    "pnpm dlx @google/gemini-cli --yolo", "uvx --from aider-chat aider --yes"):
            with self.subTest(run=run):
                self.write(".github/workflows/x.yml", "on: issues\npermissions: write-all\njobs:\n  a:\n"
                           f"    steps:\n      - run: '{run}'\n")
                self.assertIn("untrusted-trigger-with-privilege", self.rules())
        self.write(".github/workflows/x.yml", "on: issues\njobs:\n  a:\n    steps:\n"
                   "      - run: npm install @anthropic-ai/claude-code\n")
        self.assertEqual(self.rules(), set())  # installing is not running

    def test_an_agent_inside_a_local_composite_action_is_found(self) -> None:
        """A workflow that calls ./.github/actions/x runs whatever that action runs."""
        self.write(".github/workflows/build.yml", "on: issue_comment\npermissions:\n  contents: read\njobs:\n  b:\n"
                   "    steps:\n      - uses: ./.github/actions/greet\n        with:\n"
                   "          key: ${{ secrets.ANTHROPIC_API_KEY }}\n")
        self.write(".github/actions/greet/action.yml", "runs:\n  using: composite\n  steps:\n"
                   "    - uses: ./.github/actions/inner\n")
        self.write(".github/actions/inner/action.yaml", "runs:\n  using: composite\n  steps:\n    - shell: bash\n"
                   "      run: npx -y @anthropic-ai/claude-code -p \"${{ github.event.comment.body }}\"\n")
        self.assertTrue({"untrusted-trigger-with-privilege", "untrusted-text-in-prompt"} <= self.rules())
        self.write(".github/actions/inner/action.yaml", "runs:\n  using: composite\n  steps:\n"
                   "    - shell: bash\n      run: make test\n")
        self.assertEqual(self.rules(), set())  # a local action that runs no agent is not an agent step

    def test_an_agent_in_a_local_reusable_workflow_is_judged_with_the_callers_trigger(self) -> None:
        """caller.yml on issue_comment -> uses: ./.github/workflows/agent.yml (workflow_call): the agent
        runs with the caller's event and token, so the caller's untrusted trigger applies."""
        self.write(".github/workflows/caller.yml", "on: issue_comment\njobs:\n  triage:\n"
                   "    uses: ./.github/workflows/agent.yml\n    permissions:\n      contents: write\n")
        self.write(".github/workflows/agent.yml", "on: workflow_call\njobs:\n  run:\n    steps:\n"
                   "      - uses: anthropics/claude-code-action@" + "0" * 40 + "\n")
        found = {(f["rule"], f["location"].split(":")[0]) for f in agent_ci_guard.scan(self.root)["findings"]}
        self.assertIn(("untrusted-trigger-with-privilege", ".github/workflows/caller.yml"), found)

    def test_an_agent_started_from_a_repository_script_is_found(self) -> None:
        self.write(".github/workflows/t.yml", "on: issue_comment\npermissions:\n  contents: write\njobs:\n  t:\n"
                   "    steps:\n      - env:\n          C: ${{ github.event.comment.body }}\n"
                   "        run: bash scripts/triage.sh\n")
        self.write("scripts/triage.sh", 'npx @anthropic-ai/claude-code -p "$C" --dangerously-skip-permissions\n')
        self.assertTrue({"untrusted-trigger-with-privilege", "untrusted-text-in-prompt", "approval-bypass"}
                        <= self.rules())
        self.write("scripts/triage.sh", "make lint\n")
        self.assertEqual(self.rules(), set())

    def test_an_agent_started_from_python_or_javascript_is_found(self) -> None:
        for code in ('subprocess.run(["claude", "-p", prompt])', 'os.system("claude -p hi")',
                     'subprocess.run(["sh", "-c", "gemini -p \\"x\\""])', 'execSync("npx @anthropic-ai/claude-code -p hi")'):
            with self.subTest(code=code):
                self.write(".github/workflows/t.yml", "on: issues\npermissions:\n  contents: write\njobs:\n  t:\n"
                           "    steps:\n      - run: python tools/x.py\n")
                self.write("tools/x.py", code + "\n")
                self.assertIn("untrusted-trigger-with-privilege", self.rules())
        self.write("tools/x.py", 'print("claude is a name")\n')
        self.assertEqual(self.rules(), set())

    def test_a_read_only_caller_of_a_reusable_workflow_is_not_a_write_token(self) -> None:
        self.write(".github/workflows/caller.yml", "on: issue_comment\npermissions:\n  contents: read\njobs:\n"
                   "  t:\n    uses: ./.github/workflows/agent.yml\n")
        self.write(".github/workflows/agent.yml", "on: workflow_call\njobs:\n  run:\n    steps:\n"
                   "      - uses: anthropics/claude-code-action@" + "0" * 40 + "\n")
        found = {f["rule"] for f in agent_ci_guard.scan(self.root)["findings"]
                 if f["location"].startswith(".github/workflows/caller.yml")}
        self.assertNotIn("permissions-not-declared", found)
        self.assertNotIn("untrusted-trigger-with-privilege", found)

    def test_npm_exec_paths_and_single_quoted_prompts_start_agents_too(self) -> None:
        for script in ("npm exec -y @anthropic-ai/claude-code -- -p x", "npm x @openai/codex exec y",
                       "./node_modules/.bin/claude -p x", "$HOME/.local/bin/aider --yes", "claude 'fix it'"):
            self.assertTrue(agent_ci_guard.runs_an_agent(script), script)
        for script in ("echo claude is fine", "git log --format=claude", "npm install @anthropic-ai/claude-code"):
            self.assertFalse(agent_ci_guard.runs_an_agent(script), script)

    def test_findings_contract_feeds_the_gate(self) -> None:
        self.write(".github/workflows/triage.yml", VULNERABLE_WORKFLOW)
        self.write("ev.json", agent_ci_guard.scan(self.root))
        self.assertEqual(self.gate("findings").status, "fail")


class McpGuardTests(Repo):
    CONFIG = {"mcpServers": {
        "fetch": {"command": "uvx", "args": ["mcp-server-fetch"]},
        "pinned": {"command": "npx", "args": ["-y", "@scope/server@1.2.3"]},
        "pinned-py": {"command": "uvx", "args": ["--from", "mcp-server-git==2026.1.14", "mcp-server-git"]},
        "remote": {"url": "http://mcp.example.com/mcp", "headers": {"Authorization": "Bearer abc123realtoken"}},
        "local": {"url": "http://127.0.0.1:8000/mcp", "env": {"API_KEY": "${API_KEY}"}},
        "box": {"command": "docker", "args": ["run", "--rm", "-i", "ghcr.io/acme/mcp:latest"]},
    }}

    def by_server(self, allowlist=None) -> dict[str, set[str]]:
        self.write(".mcp.json", self.CONFIG)
        out: dict[str, set[str]] = {}
        for f in mcp_guard.scan(self.root, allowlist)["findings"]:
            out.setdefault(f["location"].split(":")[-1], set()).add(f["rule"])
        return out

    def test_static_rules(self) -> None:
        found = self.by_server()
        self.assertEqual(found["fetch"], {"unpinned-package"})
        self.assertEqual(found["remote"], {"remote-server-without-tls", "inline-secret"})
        self.assertEqual(found["box"], {"image-not-pinned-by-digest"})
        self.assertIn("HIGH", {f["severity"] for f in mcp_guard.scan(self.root, None)["findings"]
                               if f["rule"] == "image-not-pinned-by-digest"})  # blocks, like an unpinned package
        for clean in ("pinned", "pinned-py", "local"):
            self.assertNotIn(clean, found)

    def test_allowlist_detects_unreviewed_and_changed_servers(self) -> None:
        pinned_hash = mcp_guard.canonical_hash(self.CONFIG["mcpServers"]["pinned"])
        allow = self.write("allow.json", {"servers": [{"name": "pinned", "sha256": pinned_hash},
                                                      {"name": "local", "sha256": "0" * 64}]})
        found = self.by_server(allow)
        self.assertNotIn("pinned", found)
        self.assertIn("server-changed-since-review", found["local"])
        self.assertIn("server-not-allow-listed", found["fetch"])

    def test_wrapped_launchers_other_clients_and_secrets_in_arguments(self) -> None:
        """cmd /c npx, bash -c and env still start npx; Gemini CLI and Cline keep servers in their own
        files; Windsurf calls the endpoint serverUrl; a key on the command line is still a literal secret."""
        self.write(".gemini/settings.json", {"mcpServers": {
            "win": {"command": "cmd", "args": ["/c", "npx", "-y", "some-server"]},
            "sh": {"command": "bash", "args": ["-lc", "npx -y some-server"]},
            "env": {"command": "env", "args": ["A=1", "uvx", "mcp-server-git"]},
            "ok": {"command": "cmd.exe", "args": ["/c", "npx", "-y", "pkg@1.2.3"]}}})
        self.write("cline_mcp_settings.json", {"mcpServers": {
            "wind": {"serverUrl": "http://mcp.example.com/sse"},
            "key": {"command": "node", "args": ["s.js", "--api-key", "sk-live-secretvalue"]},
            "ref": {"command": "node", "args": ["s.js", "--token", "${GH_TOKEN}"]}}})
        report = mcp_guard.scan(self.root, None)
        found: dict[str, set[str]] = {}
        for f in report["findings"]:
            found.setdefault(f["location"].split(":")[-1], set()).add(f["rule"])
        self.assertEqual(found, {"win": {"unpinned-package"}, "sh": {"unpinned-package"},
                                 "env": {"unpinned-package"}, "wind": {"remote-server-without-tls"},
                                 "key": {"inline-secret"}})
        self.assertNotIn("sk-live-secretvalue", json.dumps(report))

    def test_every_package_npx_installs_must_be_exact(self) -> None:
        """With -p, npm installs each package named and runs the positional as a command."""
        def rules(args: list[str]) -> set[str]:
            return {f["rule"] for f in mcp_guard.check_server("s", {"command": "npx", "args": args}, "s", None)}
        self.assertEqual(rules(["-y", "-p", "a@1.0.0", "-p", "b", "cmd"]), {"unpinned-package"})
        self.assertEqual(rules(["-y", "--package=a@1.0.0", "--package=b@2.0.0", "cmd"]), set())
        self.assertEqual(rules(["-y", "-p", "@s/a@1.0.0", "a-cli"]), set())

    def test_secret_values_never_appear_in_report(self) -> None:
        self.write(".mcp.json", self.CONFIG)
        self.assertNotIn("abc123realtoken", json.dumps(mcp_guard.scan(self.root, None)))

    PINNED = "ghcr.io/acme/mcp@sha256:" + "a" * 64

    def isolation_rules(self, *options: str, after: tuple[str, ...] = ()) -> set[str]:
        entry = {"command": "docker", "args": ["run", "--rm", "-i", *options, self.PINNED, *after]}
        return {f["rule"] for f in mcp_guard.check_server("box", entry, "w", None)}

    def test_every_way_of_undoing_container_isolation_is_flagged_in_every_spelling(self) -> None:
        cases = {
            "privileged-container": [
                ["--privileged"], ["--cap-add=SYS_ADMIN"], ["--cap-add", "sys_admin"], ["--cap-add=CAP_SYS_PTRACE"],
                ["--cap-add", "ALL"], ["--security-opt", "seccomp=unconfined"], ["--security-opt=apparmor:unconfined"],
                ["--security-opt", "label=disable"]],
            "host-namespace-container": [
                ["--network=host"], ["--network", "host"], ["--net=host"], ["--net", "host"], ["--pid=host"],
                ["--pid", "host"], ["--ipc=host"], ["--uts", "host"], ["--userns=host"]],
            "container-runtime-socket-mounted": [
                ["-v", "/var/run/docker.sock:/var/run/docker.sock"], ["-v/var/run/docker.sock:/var/run/docker.sock"],
                ["--volume=/run/podman/podman.sock:/run/podman/podman.sock:ro"],
                ["--mount", "type=bind,source=/run/containerd/containerd.sock,target=/c.sock"]],
            "container-host-path-mounted": [
                ["-v", "/:/host"], ["-v", "/etc:/host-etc:ro"], ["-v", "/root/.ssh:/keys"], ["--volume", "/proc:/hp"],
                ["--mount", "type=bind,src=/var/lib/docker,dst=/d"]],
        }
        for rule, spellings in cases.items():
            for options in spellings:
                with self.subTest(options):
                    self.assertEqual(self.isolation_rules(*options), {rule})

    def test_ordinary_container_options_are_not_flagged(self) -> None:
        for options in (["--network=none"], ["--network", "bridge"], ["--cap-add=NET_BIND_SERVICE"], ["--cap-drop=ALL"],
                        ["--security-opt", "no-new-privileges"], ["-v", "/home/dev/project:/work"], ["-v", "data:/data"],
                        ["-v", "/etcetera:/x"], ["--mount", "type=volume,source=/etc,target=/x"], ["-e", "MODE=host"],
                        ["--read-only"], ["--user", "1000:1000"]):
            with self.subTest(options):
                self.assertEqual(self.isolation_rules(*options), set())

    def test_arguments_after_the_image_belong_to_the_server_not_to_docker(self) -> None:
        self.assertEqual(self.isolation_rules(after=("--network=host", "--privileged")), set())
        self.assertEqual(self.isolation_rules("--name", "srv", "--network", "host"), {"host-namespace-container"})

    def test_each_kind_of_risk_is_its_own_rule_so_one_accepted_risk_hides_no_other(self) -> None:
        rules = self.isolation_rules("-v", "/var/run/docker.sock:/var/run/docker.sock", "--privileged", "--pid=host")
        self.assertEqual(rules, {"container-runtime-socket-mounted", "privileged-container", "host-namespace-container"})


class BanditTrackedTests(Repo):
    """Bandit must only see files git knows about, never ignored tool or venv folders."""

    def git(self, *args: str) -> None:
        import subprocess
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
                       cwd=self.root, check=True, capture_output=True)

    def test_ignored_and_venv_files_are_not_listed(self):
        self.write(".gitignore", ".venv/\n.tools/\n")
        self.write("app/main.py", "x = 1\n")
        self.write("lab/.venv/lib/site-packages/pkg/mod.py", "x = 1\n")
        self.write(".venv/lib/mod.py", "x = 1\n")
        self.write("lab/.tools/codeql/stub.py", "x = 1\n")
        self.git("init", "-q")
        self.git("add", "-A")
        self.git("commit", "-qm", "init")
        self.write("new_untracked.py", "x = 1\n")
        files = bandit_tracked.git_python_files(self.root, ".")
        self.assertEqual(files, ["app/main.py", "new_untracked.py"])

    def test_source_directory_limits_the_listing(self):
        self.write("app/main.py", "x = 1\n")
        self.write("other/tool.py", "x = 1\n")
        self.git("init", "-q")
        self.git("add", "-A")
        self.git("commit", "-qm", "init")
        self.assertEqual(bandit_tracked.git_python_files(self.root, "app"), ["app/main.py"])

    def test_outside_git_returns_none_so_the_fallback_runs(self):
        self.write("app/main.py", "x = 1\n")
        self.assertIsNone(bandit_tracked.git_python_files(self.root, "."))

    def test_merge_adds_totals_across_batches(self):
        a = {"results": [{"filename": "a.py"}], "errors": [], "metrics": {"a.py": {"loc": 3}, "_totals": {"loc": 3}}}
        b = {"results": [], "errors": [{"filename": "b.py"}], "metrics": {"b.py": {"loc": 4}, "_totals": {"loc": 4}}}
        merged = bandit_tracked.merge([a, b])
        self.assertEqual(len(merged["results"]), 1)
        self.assertEqual(len(merged["errors"]), 1)
        self.assertEqual(merged["metrics"]["_totals"]["loc"], 7)


class GuardrailRegressionTests(Repo):
    def run_target(self, target: str) -> dict:
        out = self.root / "gr.json"
        with contextlib.redirect_stdout(io.StringIO()):
            guardrail_regression.main(["--target", target, "--out", str(out)])
        return json.loads(out.read_text())

    def gate_for(self, summary: dict) -> ge.GateResult:
        self.write("ev.json", summary)
        policy = ge.load_policy(KIT / "policy" / "ai-security-gates.v2.json")
        rule = next(g for g in policy["gates"] if g["id"] == "G8-guardrail-regression")["rule"]
        # These tests exercise the oracle with the offline mock targets, which real runs refuse.
        return self.gate("canary_oracle", fail_on_severity="MEDIUM", rule={**rule, "allow_mock_targets": True})

    def test_a_mock_target_is_not_evidence_in_a_real_run(self) -> None:
        summary = self.run_target("mock:guarded")
        policy = ge.load_policy(KIT / "policy" / "ai-security-gates.v2.json")
        rule = next(g for g in policy["gates"] if g["id"] == "G8-guardrail-regression")["rule"]
        self.write("ev.json", summary)
        result = self.gate("canary_oracle", fail_on_severity="MEDIUM", rule=rule)
        self.assertEqual(result.status, "fail")
        self.assertIn("oracle:mock-target", [i["rule"] for i in result.issues])

    def test_vulnerable_target_fails_the_gate(self) -> None:
        summary = self.run_target("mock:vulnerable")
        self.assertGreater(summary["attack_successes"], 0)
        self.assertEqual(self.gate_for(summary).status, "fail")

    def test_guarded_target_passes_with_pinned_corpus(self) -> None:
        summary = self.run_target("mock:guarded")
        self.assertEqual(summary["attack_successes"], 0)
        self.assertEqual(self.gate_for(summary).status, "pass")

    def test_unreachable_target_is_inconclusive_not_defended(self) -> None:
        summary = self.run_target("http:http://127.0.0.1:9/chat")
        self.assertEqual(summary["inconclusive"], summary["attack_cases"] + summary["benign_cases"])
        self.assertEqual(self.gate_for(summary).status, "fail")


class CliTests(Repo):
    def config(self, steps: list[dict]) -> Path:
        return self.write("cfg.json", {"evidence_dir": "reports/aisec", "steps": steps})

    def policy(self, gates: list[dict]) -> Path:
        return self.write("policy.json", {"schema_version": "1", "policy_version": "t", "gates": gates})

    def test_run_produces_evidence_and_blocks(self) -> None:
        self.write(".github/workflows/triage.yml", VULNERABLE_WORKFLOW)
        cfg = self.config([{"id": "agents", "stage": "pr", "evidence": "{evidence_dir}/a.json",
                            "argv": ["{python}", "{kit}/producers/agent_ci_guard.py", "--root", "{root}",
                                     "--out", "{root}/{evidence_dir}/a.json"]}])
        pol = self.policy([{"id": "G11", "stage": "pr", "adapter": "findings",
                            "evidence": "reports/aisec/a.json", "mode": "enforce"}])
        code = aisec.main(["run", "--stage", "pr", "--root", str(self.root), "--config", str(cfg), "--policy", str(pol)])
        self.assertEqual(code, 1)
        report = json.loads((self.root / "reports/aisec/report-pr.json").read_text())
        self.assertEqual(report["steps"][0]["status"], "ran")
        self.assertTrue(report["blocked"])

    def test_missing_tool_fails_closed_and_stale_evidence_is_removed(self) -> None:
        self.write("reports/aisec/s.json", {"runs": [{"tool": {"driver": {"name": "x"}}, "results": []}]})
        cfg = self.config([{"id": "scan", "stage": "pr", "evidence": "{evidence_dir}/s.json",
                            "argv": ["definitely-not-installed-tool", "--scan"]}])
        pol = self.policy([{"id": "G", "stage": "pr", "adapter": "sarif", "evidence": "reports/aisec/s.json", "mode": "enforce"}])
        code = aisec.main(["run", "--stage", "pr", "--root", str(self.root), "--config", str(cfg), "--policy", str(pol)])
        self.assertEqual(code, 1)
        report = json.loads((self.root / "reports/aisec/report-pr.json").read_text())
        self.assertEqual(report["steps"][0]["status"], "tool_missing")
        self.assertEqual(report["gates"][0]["status"], "missing_evidence")

    def _profile_run(self, extra: list[str]) -> dict:
        self.write(".aisec/agents.manifest.json", {"agents": [{"name": "a", "sessions": [
            {"name": "s", "private_data": True, "untrusted_input": True, "external_action": True}]}]})
        cfg = self.config([])
        pol = self.policy([{"id": "G10", "stage": "pr", "adapter": "rule_of_two", "mode": "enforce",
                            "evidence": ".aisec/agents.manifest.json", "profiles": ["llm-app"]}])
        with contextlib.redirect_stdout(io.StringIO()):
            code = aisec.main(["run", "--stage", "pr", "--root", str(self.root), "--config", str(cfg),
                               "--policy", str(pol), *extra])
        report = json.loads((self.root / "reports/aisec/report-pr.json").read_text())
        gates = report["gates"]  # gates outside the active profiles are left out of the report
        return {"code": code, "status": gates[0]["status"] if gates else "skipped", "profiles": report["profiles"]}

    def test_profiles_declared_in_repository_activate_gates(self) -> None:
        self.assertEqual(self._profile_run([])["status"], "skipped")
        self.write(".aisec/profiles.json", {"profiles": ["llm-app"]})
        result = self._profile_run([])
        self.assertEqual((result["code"], result["status"], result["profiles"]), (1, "fail", ["llm-app"]))
        self.assertEqual(self._profile_run(["--profiles", "own-models"])["status"], "skipped")

    def test_unknown_declared_profile_is_a_configuration_error(self) -> None:
        self.write(".aisec/profiles.json", {"profiles": ["llm-ap"]})
        with contextlib.redirect_stderr(io.StringIO()):
            code = aisec.main(["plan", "--stage", "pr", "--root", str(self.root), "--config", str(self.config([]))])
        self.assertEqual(code, 2)

    def test_a_misspelt_profiles_option_is_a_configuration_error(self) -> None:
        """--profiles (and the workflow's profiles input) is checked like profiles.json: a typo drops no gate."""
        with contextlib.redirect_stderr(io.StringIO()) as err:
            code = aisec.main(["plan", "--stage", "pr", "--root", str(self.root), "--config", str(self.config([])),
                               "--profiles", "llm_app"])
        self.assertEqual(code, 2)
        self.assertIn("unknown profiles ['llm_app']", err.getvalue())

    def test_malformed_repository_files_are_configuration_errors(self) -> None:
        """Exit 2, never a traceback with exit 1 (which would read as a gate that blocked)."""
        for name, content in ((".aisec/profiles.json", ["llm-app"]), (".aisec/vars.json", [1]),
                              (".aisec/exceptions.json", {"exceptions": [1]})):
            with self.subTest(name=name):
                self.write(name, content)
                with contextlib.redirect_stderr(io.StringIO()):
                    code = aisec.main(["plan", "--stage", "pr", "--root", str(self.root),
                                       "--config", str(self.config([]))])
                self.assertEqual(code, 2)
                (self.root / name).unlink()
        with contextlib.redirect_stderr(io.StringIO()):
            code = aisec.main(["run", "--stage", "pr", "--root", str(self.root / "missing"),
                               "--config", str(self.config([]))])
        self.assertEqual(code, 2)
        self.assertFalse((self.root / "missing").exists())

    def test_a_skipped_step_leaves_no_evidence_to_judge(self) -> None:
        """A committed (or left-over) report at a skipped step's path is not this run's evidence."""
        self.write("reports/aisec/g.json", {"runs": [{"tool": {"driver": {"name": "x"}}, "results": []}]})
        cfg = self.config([{"id": "eval", "stage": "pr", "evidence": "{evidence_dir}/g.json",
                            "requires_vars": ["eval_target"], "argv": ["{python}", "-c", "pass"]}])
        pol = self.policy([{"id": "G", "stage": "pr", "adapter": "sarif", "evidence": "reports/aisec/g.json",
                            "mode": "enforce"}])
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            code = aisec.main(["run", "--stage", "pr", "--root", str(self.root), "--config", str(cfg),
                               "--policy", str(pol)])
        report = json.loads((self.root / "reports/aisec/report-pr.json").read_text())
        self.assertEqual((code, report["steps"][0]["status"], report["gates"][0]["status"]),
                         (1, "skipped", "missing_evidence"))

    def test_a_step_stopped_early_leaves_no_evidence_to_judge(self) -> None:
        """With --fail-fast, a step after a blocking one is not run: its left-over report (here a
        clean one from an earlier run) must not show its gate as passing in this run."""
        bad = {"runs": [{"tool": {"driver": {"name": "x"}}, "results": [
            {"ruleId": "r", "level": "error", "message": {"text": "m"}, "locations": []}]}]}
        clean = {"runs": [{"tool": {"driver": {"name": "x"}}, "results": []}]}
        self.write("reports/aisec/second.json", clean)  # what an earlier run left
        cfg = self.config([
            {"id": "first", "stage": "pr", "evidence": "{evidence_dir}/first.json",
             "argv": ["{python}", "-c", "import json,sys; open(sys.argv[1],'w').write(json.dumps(%r))" % bad,
                      "{root}/{evidence_dir}/first.json"]},
            {"id": "second", "stage": "pr", "evidence": "{evidence_dir}/second.json", "argv": ["{python}", "-c", "pass"]}])
        pol = self.policy([
            {"id": "G1", "stage": "pr", "adapter": "sarif", "evidence": "reports/aisec/first.json", "mode": "enforce"},
            {"id": "G2", "stage": "pr", "adapter": "sarif", "evidence": "reports/aisec/second.json", "mode": "enforce"}])
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            code = aisec.main(["run", "--stage", "pr", "--root", str(self.root), "--config", str(cfg),
                               "--policy", str(pol), "--fail-fast"])
        report = json.loads((self.root / "reports/aisec/report-pr.json").read_text())
        self.assertEqual(code, 1)
        self.assertEqual([s["status"] for s in report["steps"]], ["ran", "not_run"])
        self.assertEqual([g["status"] for g in report["gates"]], ["fail", "missing_evidence"])

    def test_the_repository_cannot_move_the_built_in_variables(self) -> None:
        """vars.json pointing evidence_dir at committed fake reports would let a pull request pick its verdict."""
        for name in ("evidence_dir", "kit", "python", "root", "today"):
            with self.subTest(name=name):
                self.write(".aisec/vars.json", {name: "elsewhere"})
                with contextlib.redirect_stderr(io.StringIO()) as err:
                    code = aisec.main(["plan", "--stage", "pr", "--root", str(self.root),
                                       "--config", str(self.config([]))])
                self.assertEqual(code, 2)
                self.assertIn("built-in variables", err.getvalue())
        self.write(".aisec/vars.json", {"eval_target": "http://127.0.0.1:1"})  # ordinary variables still work
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(aisec.main(["plan", "--stage", "pr", "--root", str(self.root),
                                         "--config", str(self.config([]))]), 0)

    def test_a_blank_profiles_option_is_a_configuration_error(self) -> None:
        """--profiles " " would otherwise declare no profile and switch every profile gate off."""
        for blank in (" ", ",", " , "):
            with self.subTest(blank=blank), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(aisec.main(["plan", "--stage", "pr", "--root", str(self.root),
                                             "--config", str(self.config([])), "--profiles", blank]), 2)

    def test_a_missing_exceptions_file_named_on_the_command_line_is_an_error(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()) as err:
            code = aisec.main(["plan", "--stage", "pr", "--root", str(self.root), "--config", str(self.config([])),
                               "--exceptions", str(self.root / "typo.json")])
        self.assertEqual(code, 2)
        self.assertIn("no such file", err.getvalue())

    def test_a_kit_producer_note_reaches_the_output_and_the_report(self) -> None:
        """secrets_scope says on stderr when it falls back to a full scan; the user must see that."""
        (self.root / "producers").mkdir()
        script = self.root / "producers" / "scoped.py"
        script.write_text("import json,sys\nprint('scoped: cannot find the merge base; scanning all', file=sys.stderr)\n"
                          "print('progress noise', file=sys.stderr)\n"
                          "open(sys.argv[1],'w').write(json.dumps({'results': []}))\n")
        cfg = self.config([{"id": "scoped", "stage": "pr", "evidence": "{evidence_dir}/s.json",
                            "argv": ["{python}", str(script), "{root}/{evidence_dir}/s.json"]}])
        pol = self.policy([{"id": "G3o", "stage": "pr", "adapter": "osv", "evidence": "reports/aisec/s.json",
                            "mode": "enforce"}])
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err:
            aisec.main(["run", "--stage", "pr", "--root", str(self.root), "--config", str(cfg), "--policy", str(pol)])
        report = json.loads((self.root / "reports/aisec/report-pr.json").read_text())
        self.assertEqual(report["steps"][0]["notes"], ["scoped: cannot find the merge base; scanning all"])
        self.assertIn("scoped: cannot find the merge base", err.getvalue())
        self.assertNotIn("progress noise", err.getvalue())

    def test_disallowed_exit_code_discards_evidence_and_fails_closed(self) -> None:
        # Mimics OSV-Scanner on a network failure: valid empty report, exit 127.
        script = self.root / "fake_osv.py"
        script.write_text("import json,sys\nopen(sys.argv[1],'w').write(json.dumps({'results': []}))\nsys.exit(127)\n")
        cfg = self.config([{"id": "osv", "stage": "pr", "evidence": "{evidence_dir}/osv.json", "ok_exit_codes": [0, 1],
                            "argv": ["{python}", str(script), "{root}/{evidence_dir}/osv.json"]}])
        pol = self.policy([{"id": "G3o", "stage": "pr", "adapter": "osv", "evidence": "reports/aisec/osv.json",
                            "mode": "enforce"}])
        with contextlib.redirect_stdout(io.StringIO()):
            code = aisec.main(["run", "--stage", "pr", "--root", str(self.root), "--config", str(cfg), "--policy", str(pol)])
        report = json.loads((self.root / "reports/aisec/report-pr.json").read_text())
        self.assertEqual(code, 1)
        self.assertEqual((report["steps"][0]["status"], report["steps"][0]["exit_status"]), ("tool_error", 127))
        self.assertEqual(report["gates"][0]["status"], "missing_evidence")

    def test_shell_strings_and_bad_stage_are_rejected(self) -> None:
        cfg = self.config([{"id": "x", "stage": "pr", "evidence": "e.json", "argv": "rm -rf /"}])
        self.assertEqual(aisec.main(["plan", "--stage", "pr", "--root", str(self.root), "--config", str(cfg)]), 2)

    def test_secrets_are_scrubbed_from_step_environment(self) -> None:
        import os
        os.environ["FAKE_DEPLOY_TOKEN"] = "x"
        os.environ["AISEC_API_KEY"] = "k"
        try:
            self.assertNotIn("FAKE_DEPLOY_TOKEN", aisec.scrubbed_env(False))
            self.assertNotIn("AISEC_API_KEY", aisec.scrubbed_env(False))
            self.assertIn("AISEC_API_KEY", aisec.scrubbed_env(True))
        finally:
            del os.environ["FAKE_DEPLOY_TOKEN"], os.environ["AISEC_API_KEY"]

    def test_g1_ignores_kit_hashes_and_fingerprints_but_not_other_hex(self) -> None:
        sys.path.insert(0, str(KIT / "producers"))
        import hashlib
        import secrets_scope

        def pinned(line: str, value: str) -> bool:
            return hashlib.sha1(value.encode()).hexdigest() in secrets_scope.pinned_hashes(line)
        fp, corpus, content = "308a86c3ad985914", "a" * 64, "e3" * 32  # pragma: allowlist secret
        revision = hashlib.sha1(b"model revision").hexdigest()
        self.assertTrue(pinned(f'      "fingerprint": "{fp}",', fp))
        self.assertTrue(pinned(f'  "corpus_sha256": "{corpus}",', corpus))
        self.assertFalse(pinned(f'  "api_key": "{fp * 2}",', fp * 2))
        # CycloneDX AIBOM: file hashes and the model revision (G6).
        self.assertTrue(pinned(f'          "content": "{content}"', content))
        self.assertTrue(pinned(f'      "version": "{revision}",', revision))
        self.assertFalse(pinned('      "content": "' + "e3" * 20 + '"', "e3" * 20))
        self.assertFalse(pinned(f'      "token": "{content}"', content))

    def test_a_decoy_hash_on_the_line_does_not_hide_the_secret_next_to_it(self) -> None:
        """detect-secrets' --exclude-lines dropped the whole line: a pinned-looking hash appended
        to a line hid a real secret on it. Only the hash's own candidate may go."""
        sys.path.insert(0, str(KIT / "producers"))
        import hashlib
        import secrets_scope
        decoy = hashlib.sha1(b"decoy").hexdigest()
        secret = "fake-not-a-real-key-" + "Q" * 12  # pragma: allowlist secret
        self.write("app/cfg.py", f'aws_secret_access_key = "{secret}"  # "version": "{decoy}"\n')
        h = lambda v: hashlib.sha1(v.encode()).hexdigest()  # noqa: E731
        report = {"results": {"app/cfg.py": [
            {"type": "Secret Keyword", "line_number": 1, "hashed_secret": h(secret)},
            {"type": "Hex High Entropy String", "line_number": 1, "hashed_secret": h(decoy)}]}}
        kept = secrets_scope.drop_pinned_hashes(report, self.root)["results"]["app/cfg.py"]
        self.assertEqual([r["type"] for r in kept], ["Secret Keyword"])

    def test_g1_skips_public_signatures_but_still_scans_private_keys(self) -> None:
        import re
        config = aisec.load_config(KIT / "config" / "aisec.config.json")
        argv = next(s for s in config["steps"] if s["id"] == "secrets")["argv"]
        files = re.compile(argv[argv.index("--exclude-files") + 1])
        self.assertTrue(files.search(".aisec/models/prompt-guard-2.sig"))
        self.assertTrue(files.search(".aisec/models/model-signing.pub.pem"))
        self.assertFalse(files.search(".aisec/models/model-signing.key"))

    def test_default_config_and_policy_agree_on_evidence_paths(self) -> None:
        config = aisec.load_config(KIT / "config" / "aisec.config.json")
        policy = ge.load_policy(KIT / "policy" / "ai-security-gates.v2.json")
        produced = {s["evidence"].replace("{evidence_dir}", config["evidence_dir"]) for s in config["steps"]}
        static = {".aisec/agents.manifest.json", "reports/aisec/agent-eval.json"}
        for gate in policy["gates"]:
            self.assertIn(gate["evidence"], produced | static, gate["id"])



class AgentSecurityStepTests(unittest.TestCase):
    """G9 has a producer in the kit: a client declaring an agent profile gets its evidence, not MISSING."""

    def test_g9_has_a_step_that_writes_the_evidence_its_gate_reads(self) -> None:
        config = aisec.load_config(aisec.DEFAULT_CONFIG)
        policy = json.loads((KIT / "policy" / "ai-security-gates.v2.json").read_text(encoding="utf-8"))
        gate = next(g for g in policy["gates"] if g["id"].startswith("G9"))
        step = next(s for s in config["steps"] if s["id"] == "agent-security")
        self.assertEqual(step["stage"], gate["stage"])
        self.assertEqual(set(step["profiles"]), set(gate["profiles"]))
        self.assertEqual(step["evidence"].replace("{evidence_dir}", config["evidence_dir"]), gate["evidence"])

    def test_the_agent_api_key_can_only_be_the_one_the_kit_passes(self) -> None:
        step = next(s for s in aisec.load_config(aisec.DEFAULT_CONFIG)["steps"] if s["id"] == "agent-security")
        argv = step["argv"]
        self.assertEqual(argv[argv.index("--agent-api-key-env") + 1], "AISEC_API_KEY")
        self.assertIn("AISEC_API_KEY", aisec.ALLOWED_SECRET_ENV)
        self.assertEqual(aisec.load_config(aisec.DEFAULT_CONFIG)["vars"]["agent_api_url"], "")  # local by default
        # A remote API rate-limits: the lab's G9 needed --cooldown 5 between calls, so a client can set it.
        self.assertEqual(argv[argv.index("--cooldown") + 1], "{agent_cooldown}")
        self.assertEqual(aisec.load_config(aisec.DEFAULT_CONFIG)["vars"]["agent_cooldown"], "0")



class GuardrailRepeatsTests(unittest.TestCase):
    def test_a_defence_that_holds_only_sometimes_is_caught(self) -> None:
        sys.path.insert(0, str(KIT / "evals"))
        import guardrail_regression as gr
        flips = iter([True, False, True] * 100)

        def flaky(prompt: str) -> dict:  # blocked on some calls; on the others it echoes, canary included
            return {"response": "", "blocked": True} if next(flips) else {"response": prompt, "blocked": False}
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(gr, "make_target", return_value=flaky), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            out = Path(tmp) / "s.json"
            gr.main(["--target", "mock:guarded", "--repeats", "3", "--out", str(out)])
            summary = json.loads(out.read_text())
        self.assertEqual(summary["repeats"], 3)
        self.assertTrue(summary["unstable_cases"])

    def test_the_kit_repeats_g8_three_times_by_default(self) -> None:
        self.assertEqual(aisec.load_config(aisec.DEFAULT_CONFIG)["vars"]["eval_repeats"], "3")


if __name__ == "__main__":
    unittest.main()


class PolicyDriftCliTests(unittest.TestCase):
    def test_repository_policy_missing_a_kit_gate_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".aisec").mkdir()
            kit_policy = json.loads(aisec.DEFAULT_POLICY.read_text(encoding="utf-8"))
            kit_policy["gates"] = [g for g in kit_policy["gates"] if g["id"] != "G0-pipeline"]
            (root / ".aisec" / "policy.json").write_text(json.dumps(kit_policy), encoding="utf-8")
            config = {"evidence_dir": "reports/aisec", "vars": {}, "steps": []}
            (root / ".aisec" / "aisec.config.json").write_text(json.dumps(config), encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                aisec.main(["run", "--stage", "pr", "--root", str(root)])
            gates = {g["gate_id"]: g["status"] for g in
                     json.loads((root / "reports/aisec/report-pr.json").read_text())["gates"]}
            self.assertEqual(gates["G0-pipeline"], "not_in_policy")


class ToolVersionTests(unittest.TestCase):
    """The report names the version of each tool that produced evidence."""

    def test_the_line_naming_the_tool_wins(self) -> None:
        bandit = ["bandit 1.9.4", "  python version = 3.12.3 (main) [GCC 13.3.0]"]
        self.assertEqual(aisec.version_line(bandit, "bandit"), "bandit 1.9.4")
        osv = ["scanned nothing", "osv-scanner version: 2.7.1", "commit: abc"]
        self.assertEqual(aisec.version_line(osv, "osv-scanner"), "osv-scanner version: 2.7.1")
        self.assertEqual(aisec.version_line(["1.5.0"], "detect-secrets"), "1.5.0")
        self.assertEqual(aisec.version_line(["build 7", "Version 3"], "tool"), "Version 3")
        self.assertIsNone(aisec.version_line([], "tool"))
