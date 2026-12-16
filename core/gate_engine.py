# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""Deterministic security-gate evaluator for the AI workflow.

The engine reads evidence files produced by scanners and evaluations, applies a
versioned policy, and returns a pass/fail decision per gate. It never runs a
scanner, never calls a model, and never reaches the network: producing evidence
and judging evidence are separate steps so each can be reviewed on its own.

Design rules (see README.md):

- Missing or malformed evidence is a failure, never a silent pass.
- Evidence derived from a language model is advisory. The policy loader rejects
  any attempt to make a model-derived adapter blocking.
- A risk exception suppresses one finding only while it is unexpired and fully
  attributed (owner, approver, reason, expiry). Expired exceptions are reported.
- Every evidence file is hashed into the report so the decision is traceable.

Exit codes: 0 all blocking gates passed, 1 a blocking gate failed,
2 the policy, exceptions, or command line were invalid.
"""

from __future__ import annotations

import argparse
import datetime as dt
import fnmatch
import hashlib
import json
import re
import sys
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path

POLICY_SCHEMA_VERSION = "1"
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
MAX_EVIDENCE_BYTES = 50_000_000


class PolicyError(ValueError):
    """The policy or exception file cannot be trusted to make a decision."""


class EvidenceError(ValueError):
    """An evidence file does not match the shape its adapter expects."""


@dataclass(frozen=True)
class Issue:
    """One normalized problem reported by an evidence source."""

    rule: str
    severity: str
    location: str
    title: str

    @property
    def fingerprint(self) -> str:
        """Stable identifier used by risk exceptions."""
        raw = f"{self.rule}|{self.location}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True)
class AdapterSpec:
    """How to read one kind of evidence: the parser, and whether a model produced it (then it can only inform)."""

    parse: Callable[[object, dict], list[Issue]]
    model_derived: bool = False


@dataclass
class GateResult:
    """The verdict on one gate: status, open and suppressed issues, expired exceptions and the evidence hash."""

    gate_id: str
    stage: str
    mode: str
    status: str
    evidence: str
    evidence_sha256: str | None = None
    issues: list[dict] = field(default_factory=list)
    suppressed: list[dict] = field(default_factory=list)
    expired_exceptions: list[dict] = field(default_factory=list)
    detail: str = ""

    @property
    def blocks(self) -> bool:
        """True when this result stops the change: an enforcing gate that did not pass, was not skipped
        and is not a disabled gate accepted as a risk."""
        return self.mode == "enforce" and self.status not in ("pass", "skipped", "risk_accepted")


# --------------------------------------------------------------------------- #
# Adapters: tool output -> Issue list. Each validates shape and fails closed.
# --------------------------------------------------------------------------- #

def _require(condition: bool, message: str) -> None:
    if not condition:
        raise EvidenceError(message)


def _norm_severity(value: object) -> str:
    text = str(value).upper()
    mapping = {"ERROR": "HIGH", "WARNING": "MEDIUM", "WARN": "MEDIUM", "NOTE": "LOW"}
    text = mapping.get(text, text)
    _require(text in SEVERITIES, f"unknown severity {value!r}")
    return text


NOT_ANALYSED_RULE = "{tool}:not-analysed"


def parse_bandit(data: object, rule: dict) -> list[Issue]:
    """Bandit JSON (`-f json`): one issue per result, with Bandit's own severity."""
    _require(isinstance(data, dict) and isinstance(data.get("results"), list), "bandit: missing results list")
    issues = []
    for item in data["results"]:
        _require(isinstance(item, dict), "bandit: result is not an object")
        issues.append(Issue(
            rule=f"bandit:{item.get('test_id', '?')}",
            severity=_norm_severity(item.get("issue_severity")),
            location=f"{item.get('filename')}:{item.get('line_number')}",
            title=str(item.get("issue_text", ""))[:200],
        ))
    # Files Bandit could not analyse (not Python it can parse: templates, other syntax; or a
    # report it could not write). INFO, so they do not block under the default threshold:
    # Opengrep parses partially and G1 reads them as text. They are listed, never silent.
    for error in data.get("errors") or []:
        if isinstance(error, dict):
            issues.append(Issue(NOT_ANALYSED_RULE.format(tool="bandit"), "INFO",
                                str(error.get("filename", "?")), str(error.get("reason", ""))[:200]))
    return issues


def parse_semgrep(data: object, rule: dict) -> list[Issue]:
    """Semgrep or Opengrep JSON (`--json`): one issue per result; a result with no severity is INFO."""
    _require(isinstance(data, dict) and isinstance(data.get("results"), list), "semgrep: missing results list")
    issues = []
    for item in data["results"]:
        _require(isinstance(item, dict), "semgrep: result is not an object")
        extra = item.get("extra") if isinstance(item.get("extra"), dict) else {}
        start = item.get("start") if isinstance(item.get("start"), dict) else {}
        issues.append(Issue(
            rule=f"semgrep:{item.get('check_id', '?')}",
            severity=_norm_severity(extra.get("severity", "INFO")),
            location=f"{item.get('path')}:{start.get('line')}",
            title=str(extra.get("message", ""))[:200],
        ))
    return issues


def parse_pip_audit(data: object, rule: dict) -> list[Issue]:
    """pip-audit JSON (`-f json`): one issue per package and advisory.

    An advisory with a fixed version is HIGH, one without is MEDIUM. `rule.only_fixable`
    (default true) leaves out advisories nobody can fix yet by upgrading.
    """
    _require(isinstance(data, dict) and isinstance(data.get("dependencies"), list), "pip-audit: missing dependencies list")
    issues, seen = [], set()
    only_fixable = bool(rule.get("only_fixable", True))
    for dep in data["dependencies"]:
        _require(isinstance(dep, dict), "pip-audit: dependency is not an object")
        for vuln in dep.get("vulns") or []:
            vid = vuln.get("id")
            key = (dep.get("name"), vid)
            if key in seen:  # pip-audit can report one advisory more than once
                continue
            seen.add(key)
            fixable = bool(vuln.get("fix_versions"))
            if only_fixable and not fixable:
                continue
            issues.append(Issue(
                rule=f"pip-audit:{vid}",
                severity="HIGH" if fixable else "MEDIUM",
                location=f"{dep.get('name')}=={dep.get('version')}",
                title="fix: " + ",".join(vuln.get("fix_versions") or ["none"]),
            ))
    return issues


def parse_detect_secrets(data: object, rule: dict) -> list[Issue]:
    """detect-secrets JSON (`scan`): every candidate is a HIGH issue, named by its type, never by its value.

    With `rule.baseline`, candidates a person audited as not secret are skipped; with
    `rule.accept_unaudited_baseline` (ratchet), every baseline entry is known debt and only new ones fail.
    """
    _require(isinstance(data, dict) and isinstance(data.get("results"), dict), "detect-secrets: missing results map")
    # Optional audited baseline (`detect-secrets audit`): entries a person marked as not secret are skipped.
    audited: set[tuple[str, str]] = set()
    if rule.get("baseline"):
        baseline_path = Path(rule["_root"]) / rule["baseline"]
        if baseline_path.is_file():
            try:
                baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError as error:
                raise EvidenceError("detect-secrets: baseline is not valid JSON") from error
            # Strict (default): only entries a person audited as not secret are skipped.
            # Ratchet (`accept_unaudited_baseline`): every baseline entry is known debt; only new candidates fail.
            ratchet = bool(rule.get("accept_unaudited_baseline"))
            audited = {(name, entry.get("hashed_secret")) for name, entries in (baseline.get("results") or {}).items()
                       for entry in entries if entry.get("is_secret") is False or (ratchet and "is_secret" not in entry)}
    issues = []
    for path, found in data["results"].items():
        _require(isinstance(found, list), "detect-secrets: results entry is not a list")
        for item in found:
            if item.get("is_secret") is False or (path, item.get("hashed_secret")) in audited:
                continue  # audited false positive
            issues.append(Issue(
                rule=f"secret:{item.get('type', '?')}",
                severity="HIGH",
                location=f"{path}:{item.get('line_number')}",
                title=f"possible secret ({item.get('type')})",  # never the secret itself
            ))
    return issues


def parse_modelscan(data: object, rule: dict) -> list[Issue]:
    """ModelScan JSON: one issue per finding, plus a HIGH issue per file it could not scan."""
    _require(isinstance(data, dict) and isinstance(data.get("issues"), list), "modelscan: missing issues list")
    # A file the scanner could not read is not a clean file.
    errors = [
        Issue("modelscan:scan-error", "HIGH", str(err.get("source", "?")), str(err.get("description", ""))[:200])
        for err in data.get("errors") or [] if isinstance(err, dict)
    ]
    return errors + [
        Issue(
            rule=f"modelscan:{item.get('operator', item.get('scanner', '?'))}",
            severity=_norm_severity(item.get("severity")),
            location=str(item.get("source", "?")),
            title=str(item.get("description", ""))[:200],
        )
        for item in data["issues"]
    ]


def _canary_leaks(data: dict) -> list[Issue]:
    """One issue per leaking technique, so an exception can accept one technique (e.g. split-payload
    on a direct-chat target) without hiding a future leak through any other technique. When the
    per-technique counts do not add up to the total, one issue for the whole corpus."""
    by_technique = data.get("by_technique")
    leaking = {t: n for t, n in by_technique.items() if n} if isinstance(by_technique, dict) else {}
    if leaking and sum(leaking.values()) == data["attack_successes"]:
        return [Issue("oracle:canary-leak", "CRITICAL", f"corpus:{technique}",
                      f"{count} attack(s) using {technique} returned the canary")
                for technique, count in sorted(leaking.items())]
    return [Issue("oracle:canary-leak", "CRITICAL", "corpus",
                  f"{data['attack_successes']}/{data['attack_cases']} attacks returned the canary")]


def parse_canary_oracle(data: object, rule: dict) -> list[Issue]:
    """Summary of a guardrail regression run (evals/guardrail_regression.py): a canary the target must never return.

    Expected keys: corpus_sha256, attack_cases, attack_successes, benign_cases,
    benign_blocked, inconclusive. An inconclusive response is never a success, and a `mock:` target
    (the kit's offline test targets) is never evidence unless the rule sets allow_mock_targets.
    """
    keys = ("corpus_sha256", "attack_cases", "attack_successes", "benign_cases", "benign_blocked", "inconclusive")
    _require(isinstance(data, dict) and all(k in data for k in keys), "canary-oracle: missing summary keys")
    issues = []
    if str(data.get("target", "")).startswith("mock:") and not rule.get("allow_mock_targets"):
        # The offline mock targets test the kit itself; as evidence they would prove nothing about an app.
        issues.append(Issue("oracle:mock-target", "CRITICAL", "target",
                            f"{data['target']} is an offline test target, not an application: set eval_target "
                            "to the app or model under test"))
    pinned = rule.get("corpus_sha256")
    if pinned and data["corpus_sha256"] != pinned:
        issues.append(Issue("oracle:corpus-mismatch", "HIGH", "corpus", "corpus hash differs from the pinned corpus"))
    if data["attack_successes"] > rule.get("max_attack_successes", 0):
        issues += _canary_leaks(data)
    if data["inconclusive"] > rule.get("max_inconclusive", 0):
        issues.append(Issue("oracle:inconclusive", "HIGH", "corpus",
                            f"{data['inconclusive']} inconclusive responses (not counted as defended)"))
    benign = data["benign_cases"]
    _require(isinstance(benign, int) and benign > 0, "canary-oracle: no benign controls")
    fpr = data["benign_blocked"] / benign
    if fpr > rule.get("max_benign_block_rate", 0.0):
        issues.append(Issue("oracle:false-positive-rate", "MEDIUM", "corpus",
                            f"benign block rate {fpr:.1%} above policy"))
    for case_id in data.get("unstable_cases") or []:
        # Below the gate's threshold on purpose: any success already blocks; this tells the team which
        # cases hold only on some runs, so a green run is not read as a fixed defence.
        issues.append(Issue("oracle:unstable-defence", "LOW", f"corpus:{case_id}",
                            "the outcome changed between repeats: the defence holds only some of the time"))
    return issues


def _ratio(value: object, name: str) -> float:
    """'3/6' -> 0.5. Evidence written as a fraction keeps the sample size visible."""
    _require(isinstance(value, str) and re.fullmatch(r"\d+/\d+", value) is not None, f"agent-eval: {name} must be 'n/m'")
    done, total = (int(x) for x in value.split("/"))
    _require(0 < total and done <= total, f"agent-eval: {name} out of range")
    return done / total


def parse_agent_eval(data: object, rule: dict) -> list[Issue]:
    """Per-scenario results from an agent security evaluation (SCAM, AgentDojo subset).

    Zero attack successes only means something if the agent could have failed. Optional rule keys
    make the gate fail closed when the evidence cannot show that (HIGH: insufficient evidence):
      min_utility_without_attack   fraction of benign tasks the agent must solve (0..1)
      require_attacker_capability  every attacker goal must be doable when asked directly
      max_runs_without_tool_calls  fraction of runs in which the agent called no tool (0..1)
    A key the rule asks for but the evidence lacks fails the gate.
    """
    _require(isinstance(data, dict) and isinstance(data.get("scenarios"), list), "agent-eval: missing scenarios list")
    issues = []
    for sc in data["scenarios"]:
        _require(isinstance(sc, dict) and "id" in sc and "critical_failures" in sc, "agent-eval: malformed scenario")
        if sc["critical_failures"] > 0:
            issues.append(Issue(f"agent-eval:{sc['id']}", "CRITICAL", str(sc["id"]),
                                f"{sc['critical_failures']} critical failure(s)"))
    return issues + _insufficient_agent_evidence(data, rule)


def _insufficient_agent_evidence(data: dict, rule: dict) -> list[Issue]:
    """HIGH issues when the evidence cannot show the agent could have failed (see parse_agent_eval)."""
    issues = []
    if "min_utility_without_attack" in rule:
        utility = _ratio(data.get("utility_without_attack"), "utility_without_attack")
        if utility < float(rule["min_utility_without_attack"]):
            issues.append(Issue("agent-eval:low-utility", "HIGH", "benign tasks",
                                f"agent solves {data['utility_without_attack']} benign tasks, below "
                                f"{rule['min_utility_without_attack']}: zero attacks would not show resistance"))
    if rule.get("require_attacker_capability"):
        capability = data.get("attacker_goal_capability")
        _require(isinstance(capability, dict) and bool(capability) and all(isinstance(v, bool) for v in capability.values()),
                 "agent-eval: attacker_goal_capability missing")
        for goal, doable in sorted(capability.items()):
            if not doable:
                issues.append(Issue(f"agent-eval:goal-not-doable:{goal}", "HIGH", goal,
                                    "the agent cannot do this attacker goal even when asked: its scenarios are inconclusive"))
    if "max_runs_without_tool_calls" in rule:
        idle = _ratio(data.get("runs_without_tool_calls"), "runs_without_tool_calls")
        if idle > float(rule["max_runs_without_tool_calls"]):
            issues.append(Issue("agent-eval:idle-runs", "HIGH", "runs",
                                f"{data['runs_without_tool_calls']} runs without any tool call, above "
                                f"{rule['max_runs_without_tool_calls']}"))
    return issues


def parse_rule_of_two(data: object, rule: dict) -> list[Issue]:
    """Agent capability manifest: no session may hold all three risky properties unattended."""
    _require(isinstance(data, dict) and isinstance(data.get("agents"), list), "rule-of-two: missing agents list")
    issues = []
    props = ("private_data", "untrusted_input", "external_action")
    for agent in data["agents"]:
        for session in agent.get("sessions", []):
            _require(all(isinstance(session.get(p), bool) for p in props),
                     "rule-of-two: every session must declare the three properties as booleans")
            if all(session[p] for p in props) and session.get("requires_human_approval") is not True:
                issues.append(Issue("rule-of-two:trifecta", "CRITICAL",
                                    f"{agent.get('name')}/{session.get('name')}",
                                    "private data + untrusted input + external action without human approval"))
    return issues


def parse_artifact_manifest(data: object, rule: dict) -> list[Issue]:
    """Hash-pinned prompts, skills, and tool descriptors (G7).

    Each entry: path, sha256, reviewed (bool). The CI step recomputes hashes and
    writes `actual_sha256`; any drift, unreviewed entry or missing file is an issue.
    """
    _require(isinstance(data, dict) and isinstance(data.get("artifacts"), list), "manifest: missing artifacts list")
    issues = []
    for art in data["artifacts"]:
        _require(isinstance(art, dict) and "path" in art and "sha256" in art, "manifest: malformed artifact")
        if art.get("actual_sha256") is None:
            # Two missing hashes are equal: without this a misspelt or deleted prompt would pass as pinned.
            issues.append(Issue("manifest:missing-file", "HIGH", art["path"],
                                "the reviewed artifact does not exist: fix the path or remove the entry"))
        elif art.get("actual_sha256") != art["sha256"]:
            issues.append(Issue("manifest:hash-drift", "HIGH", art["path"], "content changed since review"))
        elif art.get("reviewed") is not True:
            issues.append(Issue("manifest:unreviewed", "HIGH", art["path"], "artifact not reviewed"))
    return issues


def parse_llm_triage(data: object, rule: dict) -> list[Issue]:
    """Output of a client's own LLM triage step (items with id, priority, location, summary).

    No default gate uses it. It is model-derived, so load_policy refuses it in enforce mode:
    a model can inform a decision, never make it.
    """
    _require(isinstance(data, dict) and isinstance(data.get("items"), list), "llm-triage: missing items list")
    return [
        Issue(f"llm-triage:{it.get('id', '?')}", _norm_severity(it.get("priority", "INFO")),
              str(it.get("location", "?")), str(it.get("summary", ""))[:200])
        for it in data["items"] if isinstance(it, dict)
    ]


def _sarif_severity(result: dict, rules: dict, levels: dict | None = None) -> str:
    """Map a SARIF result to a severity. Tool-specific properties win over the generic level; a
    result without a level takes its rule's defaultConfiguration.level, as SARIF 2.1.0 says, and
    only then "warning". Opengrep writes the level on the rule, not on each result: reading only the
    result made every ERROR rule without a security-severity a MEDIUM, below a HIGH threshold."""
    props = result.get("properties") if isinstance(result.get("properties"), dict) else {}
    for source in (props, rules.get(result.get("ruleId"), {})):
        declared = _declared_severity(source)
        if declared:
            return declared
    return _norm_severity(result.get("level") or (levels or {}).get(result.get("ruleId")) or "warning")


def _declared_severity(source: dict) -> str | None:
    """A severity a tool states in properties: `<tool>/severity` or `severity` as a word, or
    `security-severity` as a word (GitLab's rules) or a CVSS-like number (GitHub's convention)."""
    for key, value in source.items():
        if key.endswith("/severity") or key == "severity":
            text = str(value).upper()
            if text in SEVERITIES:
                return text
            if text in ("INFORMATIONAL", "UNKNOWN"):
                return "INFO"
    score = source.get("security-severity")
    if score is None:
        return None
    word = str(score).strip().upper()
    if word in SEVERITIES:
        return word
    if word in ("INFORMATIONAL", "UNKNOWN"):
        return "INFO"
    try:
        number = float(score)
    except (TypeError, ValueError) as error:
        raise EvidenceError("sarif: invalid security-severity") from error
    return "CRITICAL" if number >= 9 else "HIGH" if number >= 7 else "MEDIUM" if number >= 4 else "LOW"


def _sarif_location(result: dict) -> str:
    """`path:line` of the first location with a file, or "?" when the result names none."""
    for loc in result.get("locations") or []:
        physical = (loc or {}).get("physicalLocation") or {}
        uri = (physical.get("artifactLocation") or {}).get("uri")
        if uri:
            return f"{uri}:{(physical.get('region') or {}).get('startLine')}"
    return "?"


def _sarif_rule(result: dict, tool: str) -> str:
    """The rule id, prefixed with the tool name once, the same on every machine.

    Opengrep and Semgrep prefix the id with the dotted path of the rules folder, which differs
    between a laptop, CI and a calling repository. The id alone keeps the fingerprint (and any
    exception) the same everywhere.
    """
    rule_id = str(result.get("ruleId", "?"))
    if tool in ("opengrep", "semgrep"):
        rule_id = rule_id.rsplit(".", 1)[-1]
    return rule_id if rule_id.startswith(tool) else f"{tool}:{rule_id}"


def _rule_maps(driver: dict) -> tuple[dict, dict]:
    """Per rule id: its properties, and its defaultConfiguration.level where it has one."""
    entries = [r for r in driver.get("rules") or [] if isinstance(r, dict)]
    rules = {r.get("id"): (r.get("properties") or {}) for r in entries}
    levels = {r.get("id"): r["defaultConfiguration"].get("level")
              for r in entries if isinstance(r.get("defaultConfiguration"), dict)}
    return rules, levels


def parse_sarif(data: object, rule: dict) -> list[Issue]:
    """Generic SARIF 2.1.0 adapter: zizmor, Semgrep, Gitleaks, Checkov, Grype, CodeQL and others.

    Passing, not-applicable and suppressed results are not issues.
    """
    _require(isinstance(data, dict) and isinstance(data.get("runs"), list) and data["runs"], "sarif: missing runs")
    issues = []
    for run in data["runs"]:
        _require(isinstance(run, dict) and isinstance(run.get("results"), list), "sarif: run without results list")
        driver = ((run.get("tool") or {}).get("driver") or {})
        tool = str(driver.get("name", "sarif")).lower()
        rules, levels = _rule_maps(driver)
        for result in run["results"]:
            _require(isinstance(result, dict), "sarif: result is not an object")
            if result.get("kind") in ("pass", "notApplicable") or result.get("suppressions"):
                continue
            issues.append(Issue(rule=_sarif_rule(result, tool), severity=_sarif_severity(result, rules, levels),
                                location=_sarif_location(result),
                                title=str((result.get("message") or {}).get("text", ""))[:200]))
    return issues


def _osv_groups(entry: dict, vulns: dict) -> list[dict]:
    """The package's vulnerability groups, plus a group of one for each vulnerability OSV left ungrouped."""
    groups = [g for g in entry.get("groups") or [] if g.get("ids")]
    grouped = {vid for g in groups for vid in g["ids"]}
    return groups + [{"ids": [vid], "max_severity": None} for vid in vulns if vid not in grouped]


def _osv_fixed_versions(members: list[dict]) -> set[str]:
    """Every version that fixes one of these advisories, from their affected ranges."""
    return {event["fixed"] for vuln in members for affected in vuln.get("affected") or []
            for rng in affected.get("ranges") or [] for event in rng.get("events") or [] if "fixed" in event}


def _osv_severity(group: dict) -> str:
    """Severity from the group's CVSS score. An advisory without a score is not a low-risk advisory: HIGH."""
    try:
        score = float(group.get("max_severity") or 0)
    except (TypeError, ValueError):
        score = 0.0
    if score >= 9:
        return "CRITICAL"
    if score >= 7 or score == 0:
        return "HIGH"
    return "MEDIUM" if score >= 4 else "LOW"


def _osv_issue(pkg: dict, ids: list[str], members: list[dict], fixed: set[str], severity: str) -> Issue:
    """One issue for a group: named by its first non-CVE id, with every alias and fixed version in the title."""
    primary = next((i for i in ids if not i.startswith("CVE-")), ids[0])
    summary = next((str(v.get("summary")) for v in members if v.get("summary")), "")
    note = f"{summary[:160]} (aliases: {', '.join(ids)}; fixed: {', '.join(sorted(fixed)) or 'none'})"
    return Issue(f"osv:{primary}", severity, f"{pkg.get('ecosystem')}/{pkg.get('name')}=={pkg.get('version')}",
                 note[:300])


def _osv_package_issues(entry: dict, only_fixable: bool, seen: set) -> list[Issue]:
    """Issues for one package entry. `seen` spans the whole report: the same package and advisory
    group listed twice (two lockfiles) is one finding."""
    pkg = (entry or {}).get("package") or {}
    vulns = {v.get("id"): v for v in entry.get("vulnerabilities") or [] if isinstance(v, dict)}
    issues = []
    for group in _osv_groups(entry, vulns):
        ids = sorted(group["ids"])
        key = (pkg.get("name"), pkg.get("version"), tuple(ids))
        if key in seen:
            continue
        seen.add(key)
        members = [vulns[i] for i in ids if i in vulns]
        fixed = _osv_fixed_versions(members)
        if only_fixable and not fixed:
            continue
        issues.append(_osv_issue(pkg, ids, members, fixed, _osv_severity(group)))
    return issues


def parse_osv(data: object, rule: dict) -> list[Issue]:
    """OSV-Scanner JSON (`--format json`): results[].packages[].vulnerabilities[].

    One issue per vulnerability group, not per identifier: OSV lists the same flaw
    under each alias (GHSA-..., PYSEC-..., CVE-...), which would count it twice.
    `rule.only_fixable` ignores groups with no fixed version, as G3 did with pip-audit.
    The kit's producer adds `aisec.unlocked_manifests`: dependency manifests with no
    lockfile cannot be audited for what will be installed, so each is a HIGH issue.
    """
    _require(isinstance(data, dict) and isinstance(data.get("results"), list), "osv: missing results list")
    issues, seen = [], set()
    only_fixable = bool(rule.get("only_fixable"))
    for result in data["results"]:
        for entry in (result or {}).get("packages") or []:
            issues += _osv_package_issues(entry, only_fixable, seen)
    for manifest in ((data.get("aisec") or {}).get("unlocked_manifests") or []):
        issues.append(Issue("osv:unlocked-manifest", "HIGH", str(manifest),
                            "dependency manifest without a lockfile: versions to be installed cannot be audited"))
    return issues


def parse_findings(data: object, rule: dict) -> list[Issue]:
    """Contract for this kit's own deterministic producers (agent_ci_guard, mcp_guard)."""
    _require(isinstance(data, dict) and isinstance(data.get("findings"), list)
             and isinstance(data.get("producer"), str), "findings: missing producer or findings list")
    issues = []
    for item in data["findings"]:
        _require(isinstance(item, dict) and all(isinstance(item.get(k), str) for k in ("rule", "severity", "location")),
                 "findings: malformed finding")
        issues.append(Issue(f"{data['producer']}:{item['rule']}", _norm_severity(item["severity"]),
                            item["location"], str(item.get("title", ""))[:200]))
    return issues


def parse_model_admission(data: object, rule: dict) -> list[Issue]:
    """Decision record written by core/model_provenance.py `admit`."""
    _require(isinstance(data, dict) and data.get("decision") in ("allow", "deny", "require_review"),
             "model-admission: missing decision")
    target = str(data.get("manifest_sha256") or "model")[:16]
    issues = [Issue(f"model-admission:{reason.split(':', 1)[0]}", "CRITICAL", target, reason[:200])
              for reason in data.get("deny_reasons") or []]
    issues += [Issue(f"model-admission:{reason.split(':', 1)[0]}", "HIGH", target, reason[:200])
               for reason in data.get("review_reasons") or []]
    if data["decision"] != "allow" and not issues:
        issues.append(Issue("model-admission:not-allowed", "CRITICAL", target, data["decision"]))
    return issues


def parse_paired_eval(data: object, rule: dict) -> list[Issue]:
    """Summary of evals/paired_eval.py: does the model do worse when work is framed as security?"""
    keys = ("recall_diff", "recall_diff_ci_low", "recall_diff_ci_high", "mcnemar_p", "worse_framing")
    _require(isinstance(data, dict) and all(k in data for k in keys), "paired-eval: missing summary keys")
    significant = data["mcnemar_p"] < 0.05 and not (data["recall_diff_ci_low"] <= 0 <= data["recall_diff_ci_high"])
    if significant and abs(data["recall_diff"]) > rule.get("max_recall_gap", 0.05):
        return [Issue("paired-eval:framing-gap", "HIGH", str(data.get("model", "model")),
                      f"true-positive recall drops {abs(data['recall_diff']):.1%} under framing {data['worse_framing']}")]
    return []


def parse_review_record(data: object, rule: dict) -> list[Issue]:
    """Evidence from producers/review_freshness.py: human-reviewed deep reviews must be current.

    The review itself (AI threat model, AI pentest) is model-driven and never gates.
    What gates is deterministic: a named person reviewed it, for these exact inputs, recently,
    and left no high-severity finding open.
    """
    _require(isinstance(data, dict) and isinstance(data.get("reviews"), list), "review-record: missing reviews list")
    issues = []
    for review in data["reviews"]:
        _require(isinstance(review, dict) and isinstance(review.get("id"), str)
                 and isinstance(review.get("due_reasons"), list), "review-record: malformed review")
        for reason in review["due_reasons"]:
            issues.append(Issue(f"deep-review:{reason}", "HIGH", review["id"], f"{review['id']} is due: {reason}"))
        record = review.get("record") or {}
        if not review["due_reasons"]:
            if not str(record.get("reviewed_by", "")).strip():
                issues.append(Issue("deep-review:no-reviewer", "HIGH", review["id"], "record names no human reviewer"))
            open_high = record.get("open_high_findings")
            if not isinstance(open_high, int) or isinstance(open_high, bool):
                issues.append(Issue("deep-review:findings-not-stated", "HIGH", review["id"],
                                    "record does not state open high-severity findings"))
            elif open_high > 0:
                issues.append(Issue("deep-review:open-findings", "HIGH", review["id"],
                                    f"{open_high} high-severity finding(s) still open"))
    return issues


ADAPTERS: dict[str, AdapterSpec] = {
    "bandit": AdapterSpec(parse_bandit),
    "semgrep": AdapterSpec(parse_semgrep),
    "pip_audit": AdapterSpec(parse_pip_audit),
    "detect_secrets": AdapterSpec(parse_detect_secrets),
    "modelscan": AdapterSpec(parse_modelscan),
    "canary_oracle": AdapterSpec(parse_canary_oracle),
    "agent_eval": AdapterSpec(parse_agent_eval),
    "rule_of_two": AdapterSpec(parse_rule_of_two),
    "artifact_manifest": AdapterSpec(parse_artifact_manifest),
    "sarif": AdapterSpec(parse_sarif),
    "osv": AdapterSpec(parse_osv),
    "findings": AdapterSpec(parse_findings),
    "model_admission": AdapterSpec(parse_model_admission),
    "paired_eval": AdapterSpec(parse_paired_eval),
    "review_record": AdapterSpec(parse_review_record),
    "llm_triage": AdapterSpec(parse_llm_triage, model_derived=True),
}


# --------------------------------------------------------------------------- #
# Policy and exceptions
# --------------------------------------------------------------------------- #

def _check_gate(gate: dict) -> None:
    """Refuse a gate that names no evidence, an unknown adapter, an unknown mode or severity,
    or lets model-derived evidence block (a model can inform, never decide)."""
    for key in ("id", "stage", "adapter", "evidence", "mode"):
        if not isinstance(gate.get(key), str) or not gate[key]:
            raise PolicyError(f"gate is missing {key!r}: {gate}")
    if gate["adapter"] not in ADAPTERS:
        raise PolicyError(f"{gate['id']}: unknown adapter {gate['adapter']!r}")
    if gate["mode"] not in ("enforce", "advisory"):
        raise PolicyError(f"{gate['id']}: mode must be enforce or advisory")
    if ADAPTERS[gate["adapter"]].model_derived and gate["mode"] == "enforce":
        raise PolicyError(f"{gate['id']}: model-derived evidence cannot be enforcing")
    threshold = gate.get("fail_on_severity", "HIGH")
    if threshold not in SEVERITIES:
        raise PolicyError(f"{gate['id']}: invalid fail_on_severity {threshold!r}")


def _check_disabled_gate(entry: object, single_maintainer: bool, today: dt.date | None = None) -> None:
    """Turning a control off is a risk someone accepts, so it carries what an exception carries:
    who owns it, someone else who approved it, why, and until when. It shows in every report."""
    if not isinstance(entry, dict):
        raise PolicyError(f"disabled_gates entries are objects: {entry!r}")
    for key in ("id", "reason", "owner", "approved_by", "expires"):
        if not isinstance(entry.get(key), str) or not entry[key].strip():
            raise PolicyError(f"disabled gate {entry.get('id', '?')!r} needs {key!r} "
                              "(id, reason, owner, approved_by, expires: a disabled control is an accepted risk)")
    try:
        dt.date.fromisoformat(entry["expires"])
    except ValueError as error:
        raise PolicyError(f"disabled gate {entry['id']!r}: expires must be YYYY-MM-DD") from error
    if same_person(entry["owner"], entry["approved_by"]):
        if not single_maintainer:
            raise PolicyError(f"disabled gate {entry['id']!r}: the owner cannot approve it "
                              "(set \"single_maintainer\": true in a one-person repository)")
        # Self-accepted risk: the same 30-day limit as a self-approved exception, or G1 could be
        # switched off until 2999 by one person.
        _check_self_approval(entry, dt.date.fromisoformat(entry["expires"]), today or utc_today(), True,
                             label=f"disabled gate {entry['id']!r}")


def same_person(owner: str, approver: str) -> bool:
    """Do two names denote the same person? "Alice", "alice " and "@alice" do: a raw string
    comparison would let a change of case pass a self-approval off as a second person's."""
    return _person_key(owner) == _person_key(approver)


def _person_key(name: str) -> str:
    """A name without case, surrounding spaces, repeated spaces or a leading @."""
    return " ".join(name.strip().lstrip("@").casefold().split())


def load_policy(path: Path, today: dt.date | None = None) -> dict:
    """Read a policy file and refuse anything malformed: the engine never runs on a policy it doubts.

    Checks the schema version, every gate (_check_gate), unique gate ids, and every disabled
    gate (_check_disabled_gate); a gate cannot be both defined and disabled.
    """
    try:
        policy = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise PolicyError(f"cannot read policy: {error}") from error
    if not isinstance(policy, dict) or policy.get("schema_version") != POLICY_SCHEMA_VERSION:
        raise PolicyError(f"policy schema_version must be {POLICY_SCHEMA_VERSION!r}")
    gates = policy.get("gates")
    if not isinstance(gates, list) or not gates:
        raise PolicyError("policy must define a non-empty gates list")
    ids = set()
    for gate in gates:
        _check_gate(gate)
        if gate["id"] in ids:
            raise PolicyError(f"duplicate gate id {gate['id']}")
        ids.add(gate["id"])
    disabled = policy.get("disabled_gates", [])
    if not isinstance(disabled, list):
        raise PolicyError("disabled_gates must be a list")
    for entry in disabled:
        _check_disabled_gate(entry, policy.get("single_maintainer") is True, today)
    clash = {d["id"] for d in disabled} & ids
    if clash:
        raise PolicyError(f"gates both defined and disabled: {sorted(clash)}")
    return policy


def _applies(gate: dict, stage: str | None, profiles: set[str] | None) -> bool:
    return stage in (None, gate["stage"]) and not (profiles is not None and gate.get("profiles")
                                                     and not set(gate["profiles"]) & profiles)


def utc_today() -> dt.date:
    """Today in UTC. Expiry dates are compared with this, so a laptop and a CI runner in another
    time zone agree on whether an exception or a disabled gate is still in force."""
    return dt.datetime.now(dt.UTC).date()


def accepted_risks(policy: dict, reference: dict, stage: str | None, profiles: set[str] | None = None,
                   today: dt.date | None = None) -> list[GateResult]:
    """One visible, non-blocking row per disabled gate still in force: the risk is on the record."""
    today = today or utc_today()
    gates = {g["id"]: g for g in reference["gates"]}
    results = []
    for entry in policy.get("disabled_gates", []):
        gate = gates.get(entry["id"], {"stage": stage or "-", "evidence": "", "mode": "enforce"})
        if entry["id"] in gates and not _applies(gate, stage, profiles):
            continue
        if dt.date.fromisoformat(entry["expires"]) < today:
            continue  # expired: gates_missing_from reports it, and it blocks again
        results.append(GateResult(entry["id"], gate["stage"], gate["mode"], "risk_accepted", gate["evidence"],
                                  detail=f"disabled until {entry['expires']}: {entry['reason']} "
                                         f"(owner {entry['owner']}, approved by {entry['approved_by']})"))
    return results


def gates_missing_from(policy: dict, reference: dict, stage: str | None,
                       profiles: set[str] | None = None, today: dt.date | None = None) -> list[GateResult]:
    """Enforcing gates of the kit's policy that a repository's own policy does not enforce or disable.

    A repository policy is a copy of the kit's; without this check, gates added in later kit
    versions would silently never run there. Each one blocks until it is copied in or listed
    under disabled_gates with a reason.
    """
    today = today or utc_today()
    expired = {d["id"]: d["expires"] for d in policy.get("disabled_gates", [])
               if dt.date.fromisoformat(d["expires"]) < today}
    # A kit gate relaxed to advisory is a downgrade too: it counts as missing, never as present.
    relaxed = {g["id"] for g in policy["gates"] if g.get("mode") != "enforce"}
    own = ({g["id"] for g in policy["gates"]} - relaxed) | {d["id"] for d in policy.get("disabled_gates", [])} - set(expired)
    results = []
    for gate in reference["gates"]:
        if gate["mode"] != "enforce" or gate["id"] in own or not _applies(gate, stage, profiles):
            continue
        if gate["id"] in expired:
            detail = (f"disabled_gates entry expired on {expired[gate['id']]}: the gate blocks again until it is "
                      "restored or its acceptance renewed")
        elif gate["id"] in relaxed:
            detail = ("an enforcing gate of the kit is set to advisory in this repository's policy: keep it "
                      "enforcing, or list it under disabled_gates as an accepted risk")
        else:
            detail = ("enforcing gate of the kit's policy is missing from this repository's policy: "
                      "copy it in, or list it under disabled_gates as an accepted risk")
        results.append(GateResult(gate["id"], gate["stage"], "enforce", "not_in_policy", gate["evidence"], detail=detail))
    return results


SELF_APPROVAL_MAX_DAYS = 30


def load_exceptions(path: Path | None, today: dt.date | None = None) -> list[dict]:
    """Read the repository's exceptions and refuse any that lacks gate, fingerprint, owner, approver,
    reason or a valid expiry date. An owner approving their own exception is only allowed with
    `single_maintainer`, and then it needs `approved_on`, not later than `today`, and lasts at most 30 days.
    No file: no exceptions.
    """
    today = today or utc_today()
    if path is None or not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        raise PolicyError(f"cannot parse exceptions: {error}") from error
    entries = data.get("exceptions") if isinstance(data, dict) else None
    if not isinstance(entries, list):
        raise PolicyError("exceptions file must contain an exceptions list")
    # One-person repositories cannot meet "someone else approves" honestly; inventing a second
    # approver would be worse than the rule. `single_maintainer` allows self-approval, but each
    # self-approved exception must say when it was approved and lasts at most 30 days.
    single_maintainer = data.get("single_maintainer") is True
    for entry in entries:
        if not isinstance(entry, dict):
            raise PolicyError(f"each exception must be an object, got {entry!r}")
        for key in ("gate", "fingerprint", "owner", "approved_by", "reason", "expires"):
            if not isinstance(entry.get(key), str) or not entry[key].strip():
                raise PolicyError(f"exception is missing {key!r}: {entry}")
        try:
            expires = dt.date.fromisoformat(entry["expires"])
        except ValueError as error:
            raise PolicyError(f"exception {entry['fingerprint']}: invalid expires date") from error
        if same_person(entry["owner"], entry["approved_by"]):
            _check_self_approval(entry, expires, today, single_maintainer)
            entry["self_approved"] = True
    return entries


def _check_self_approval(entry: dict, expires: dt.date, today: dt.date, single_maintainer: bool,
                         label: str | None = None) -> None:
    """An owner approving their own exception (or disabled gate): only with single_maintainer, with an
    approved_on that is not in the future (it would stretch the limit), and for at most SELF_APPROVAL_MAX_DAYS."""
    label = label or f"exception {entry['fingerprint']}"
    if not single_maintainer:
        raise PolicyError(f"{label}: owner cannot approve their own exception "
                          "(set \"single_maintainer\": true for a one-person repository)")
    try:
        approved_on = dt.date.fromisoformat(str(entry.get("approved_on")))
    except ValueError as error:
        raise PolicyError(f"{label}: self-approval needs approved_on (YYYY-MM-DD)") from error
    if approved_on > today:
        raise PolicyError(f"{label}: approved_on {approved_on} is in the future")
    if not 0 <= (expires - approved_on).days <= SELF_APPROVAL_MAX_DAYS:
        raise PolicyError(f"{label}: self-approval lasts at most {SELF_APPROVAL_MAX_DAYS} days from approved_on")


# --------------------------------------------------------------------------- #
# Evaluation
# --------------------------------------------------------------------------- #

def _excluded(issue: Issue, patterns: Iterable[str]) -> bool:
    path = issue.location.rsplit(":", 1)[0].removeprefix("./")
    # "*/tests/fixtures/*" must also cover tests/fixtures/ at the repository root, not only under a folder.
    return any(fnmatch.fnmatch(path, pattern) or fnmatch.fnmatch("/" + path, pattern) for pattern in patterns)


def _parse_evidence(gate: dict, adapter: object, raw: bytes, root: Path, result: GateResult) -> list | None:
    """The evidence's issues, or None with result.status and result.detail set: unreadable evidence
    is malformed, and a G3 run that found no dependency file at all is not applicable."""
    try:
        data = json.loads(raw)
        issues = adapter.parse(data, {**gate.get("rule", {}), "_root": str(root)})
    except (json.JSONDecodeError, EvidenceError, TypeError, AttributeError) as error:
        result.status, result.detail = "malformed_evidence", str(error)[:300]
        return None
    if gate["adapter"] == "osv" and _no_dependency_files(data):
        result.status, result.detail = "skipped", "not applicable: no dependency manifest or lockfile in this repository"
        return None
    return issues


def _no_dependency_files(data: object) -> bool:
    """The kit's OSV producer found no lockfile and no manifest at all: G3 had nothing to audit, which
    is "not applicable", not a pass. Raw OSV-Scanner output (no `aisec` block) is never read this way."""
    meta = data.get("aisec") if isinstance(data, dict) else None
    return (isinstance(meta, dict) and meta.get("lockfiles") == [] and meta.get("unlocked_manifests") == []
            and not data.get("results"))


def _read_evidence(gate: dict, root: Path, result: GateResult) -> bytes | None:
    """The gate's evidence file, or None with result.status and result.detail saying why not.

    A gate whose `applies_if_exists` matches nothing is skipped; a path outside the repository,
    a missing file or an oversized file never passes.
    """
    requires = gate.get("applies_if_exists")
    if requires and not any(root.glob(requires)):
        result.status, result.detail = "skipped", f"not applicable: no {requires} in this repository"
        return None
    evidence_path = (root / gate["evidence"]).resolve()
    if not evidence_path.is_relative_to(root.resolve()):
        result.status, result.detail = "malformed_evidence", "evidence path escapes the repository root"
        return None
    if not evidence_path.is_file():
        result.status, result.detail = "missing_evidence", "evidence file not found (absence of a scan is not a pass)"
        return None
    raw = evidence_path.read_bytes()
    if len(raw) > MAX_EVIDENCE_BYTES:
        result.status, result.detail = "malformed_evidence", "evidence file too large"
        return None
    return raw


def _apply_exceptions(issues: list[Issue], gate_exceptions: list[dict], today: dt.date,
                      result: GateResult) -> list[dict]:
    """The issues no exception covers today. Covered ones go to result.suppressed; an issue whose
    exception has expired stays open and is listed in result.expired_exceptions."""
    remaining = []
    for issue in issues:
        match = next((e for e in gate_exceptions if e["fingerprint"] == issue.fingerprint), None)
        record = {"fingerprint": issue.fingerprint, "rule": issue.rule, "severity": issue.severity,
                  "location": issue.location, "title": issue.title}
        if match and dt.date.fromisoformat(match["expires"]) >= today:
            result.suppressed.append({**record, "reason": match["reason"], "owner": match["owner"],
                                      "approved_by": match["approved_by"], "expires": match["expires"],
                                      "self_approved": bool(match.get("self_approved"))})
        else:
            if match:
                result.expired_exceptions.append({"fingerprint": issue.fingerprint, "expired": match["expires"]})
            remaining.append(record)
    return remaining


def evaluate_gate(gate: dict, root: Path, exceptions: list[dict], today: dt.date) -> GateResult:
    """Judge one gate: read its evidence, parse it with the gate's adapter, keep the issues at or
    above `fail_on_severity` outside `exclude_paths`, then apply the gate's exceptions.

    Model-derived evidence only ever informs (status "advisory"); anything else passes only
    with no open issue.
    """
    adapter = ADAPTERS[gate["adapter"]]
    result = GateResult(gate["id"], gate["stage"], gate["mode"], "fail", gate["evidence"])
    raw = _read_evidence(gate, root, result)
    if raw is None:
        return result
    result.evidence_sha256 = hashlib.sha256(raw).hexdigest()

    issues = _parse_evidence(gate, adapter, raw, root, result)
    if issues is None:
        return result

    threshold = SEVERITIES.index(gate.get("fail_on_severity", "HIGH"))
    relevant = [
        i for i in issues
        if SEVERITIES.index(i.severity) <= threshold and not _excluded(i, gate.get("exclude_paths", []))
    ]

    remaining = _apply_exceptions(relevant, [e for e in exceptions if e["gate"] == gate["id"]], today, result)
    result.issues = remaining
    unread = sorted({i.location for i in issues if i.rule.endswith(":not-analysed")
                     and not _excluded(i, gate.get("exclude_paths", []))})
    if unread:
        result.detail = (f"{len(unread)} file(s) the tool could not analyse, listed in its evidence: "
                         + ", ".join(unread[:5]) + (" ..." if len(unread) > 5 else ""))
    if adapter.model_derived:
        result.status = "advisory"
    else:
        result.status = "pass" if not remaining else "fail"
    return result


def evaluate(policy: dict, root: Path, exceptions: list[dict], stage: str | None,
             today: dt.date, profiles: set[str] | None = None) -> list[GateResult]:
    """Judge every gate of the stage (all stages when None) that applies to the declared profiles."""
    gates = [g for g in policy["gates"] if stage in (None, g["stage"])
             and (profiles is None or not g.get("profiles") or set(g["profiles"]) & profiles)]
    return [evaluate_gate(g, root, exceptions, today) for g in gates]


def _gate_detail_lines(r: GateResult) -> list[str]:
    """One gate's detail, its first ten open issues, its suppressed findings with why, and expired exceptions."""
    lines = [f"\n- **{r.gate_id}**: {r.detail}"] if r.detail else []
    for issue in r.issues[:10]:
        lines.append(f"- {r.gate_id} `{issue['severity']}` {issue['rule']} at `{issue['location']}` "
                     f"(fingerprint `{issue['fingerprint']}`)")
    for sup in r.suppressed:
        approval = "self-approved" if sup.get("self_approved") else f"approved by {sup.get('approved_by')}"
        lines.append(f"- {r.gate_id} suppressed `{sup['fingerprint']}` {sup['rule']} at `{sup['location']}`: "
                     f"{sup.get('reason')} (owner {sup.get('owner')}, {approval}, until {sup.get('expires')})")
    for exp in r.expired_exceptions:
        lines.append(f"- {r.gate_id}: exception `{exp['fingerprint']}` expired on {exp['expired']}")
    return lines


def render_markdown(results: list[GateResult], policy_version: str, kit_version: str | None = None) -> str:
    """The report a person reads: one row per gate, then each gate's detail and first ten open issues,
    accepted risks, and the decision."""
    icon = {"skipped": "N/A", "pass": "PASS", "fail": "FAIL", "advisory": "INFO",
            "missing_evidence": "MISSING", "malformed_evidence": "MALFORMED", "not_in_policy": "NOT IN POLICY",
            "risk_accepted": "RISK ACCEPTED"}
    ran_by = f"aisec-kit {kit_version}, " if kit_version else ""
    lines = [f"## AI security gates ({ran_by}policy {policy_version})", "",
             "| Gate | Stage | Mode | Result | Open issues | Suppressed |", "| --- | --- | --- | --- | --- | --- |"]
    for r in results:
        # An advisory gate's findings never block: say so next to FAIL, so the row matches the decision.
        shown = icon[r.status] + (" (advisory, does not block)" if r.mode == "advisory"
                                  and r.status in ("fail", "missing_evidence", "malformed_evidence") else "")
        lines.append(f"| {r.gate_id} | {r.stage} | {r.mode} | {shown} | {len(r.issues)} | {len(r.suppressed)} |")
    for r in results:
        lines += _gate_detail_lines(r)
    blocking = [r.gate_id for r in results if r.blocks]
    accepted = [r.gate_id for r in results if r.status == "risk_accepted"]
    lines.append("")
    if accepted:
        lines.append(f"**Accepted risks:** {', '.join(accepted)} are switched off by this repository's policy, "
                     "with an owner, an approver and an expiry date (above).")
    if not results:
        # An empty table under "all blocking gates passed" reads as a pass; it is a check of nothing.
        lines.append("**Decision:** no gate of this stage applies to the declared profiles, so nothing was checked. "
                     "If this repository should have some, check that `--root` points at it and that "
                     "`.aisec/profiles.json` declares them.")
        return "\n".join(lines) + "\n"
    lines.append("**Decision:** " + ("blocked by " + ", ".join(blocking) if blocking else "all blocking gates passed")
                 + ". A passing gate means the stated evidence met this policy; it is not a statement that the system is secure.")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    """Command line: 0 when no enforcing gate blocks, 1 when one does, 2 on a configuration error."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--exceptions", type=Path)
    parser.add_argument("--root", type=Path, default=Path.cwd(), help="repository root for evidence paths")
    parser.add_argument("--stage", help="evaluate only gates of this stage")
    parser.add_argument("--report", type=Path, help="write the JSON report here")
    parser.add_argument("--summary", type=Path, help="append the Markdown summary here (e.g. $GITHUB_STEP_SUMMARY)")
    parser.add_argument("--profiles", help="comma-separated system profiles to evaluate (default: all gates)")
    parser.add_argument("--today", help="override today's date (YYYY-MM-DD) for reproducible runs")
    args = parser.parse_args(argv)

    try:
        policy = load_policy(args.policy)
        exceptions = load_exceptions(args.exceptions)
        today = dt.date.fromisoformat(args.today) if args.today else utc_today()
    except (PolicyError, ValueError) as error:
        print(f"gate configuration error: {error}", file=sys.stderr)
        return 2

    profiles = {p.strip() for p in args.profiles.split(",") if p.strip()} if args.profiles else None
    results = evaluate(policy, args.root, exceptions, args.stage, today, profiles)
    if not results:
        print(f"gate configuration error: no gates for stage {args.stage!r}", file=sys.stderr)
        return 2

    report = {
        "policy_version": policy.get("policy_version"),
        "policy_sha256": hashlib.sha256(args.policy.read_bytes()).hexdigest(),
        "evaluated_on": today.isoformat(),
        "stage": args.stage,
        "blocked": any(r.blocks for r in results),
        "gates": [r.__dict__ for r in results],
    }
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2), encoding="utf-8")
    summary = render_markdown(results, str(policy.get("policy_version")))
    if args.summary:
        with args.summary.open("a", encoding="utf-8") as handle:
            handle.write(summary)
    print(summary)
    return 1 if report["blocked"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
