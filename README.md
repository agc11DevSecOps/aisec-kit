<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/aisec-kit-hero-dark.svg">
    <img src="docs/assets/aisec-kit-hero-light.svg" alt="aisec-kit" width="320">
  </picture>
</p>

<p align="center">
  Security gates for AI applications, agents and models. One pinned line<br>
  in your CI; evidence-based verdicts that fail closed.
</p>

<p align="center">
  <a href="https://github.com/agc11DevSecOps/aisec-kit/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/agc11DevSecOps/aisec-kit/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="https://github.com/agc11DevSecOps/aisec-kit/releases/latest"><img alt="Release" src="https://img.shields.io/github/v/release/agc11DevSecOps/aisec-kit"></a>
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-blue"></a>
  <img alt="Python 3.12" src="https://img.shields.io/badge/python-3.12-3776AB">
  <img alt="Test coverage 85%, enforced in CI" src="https://img.shields.io/badge/coverage-85%25-4C9A2A">
  <img alt="Gates G0 to G15" src="https://img.shields.io/badge/gates-G0%E2%80%93G15-5B4BD6">
</p>

<p align="center">
  <a href="docs/QUICKSTART.md">Quickstart</a> ·
  <a href="#gates">Gates</a> ·
  <a href="docs/ARCHITECTURE.md">Architecture</a> ·
  <a href="https://github.com/agc11DevSecOps/aisec-consumer-demo">Demo</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/terminal-evaluation-dark.svg">
    <img src="docs/assets/terminal-evaluation-light.svg" alt="aisec-kit evaluation of the consumer demo: G8 guardrail regression, classifier fingerprint and G9 agent security pass" width="760">
  </picture>
</p>

AI applications fail in ways classic scanners do not look for: instructions hidden in a tool result, an MCP server pulled at whatever version is latest, a coding agent in CI that reads untrusted text while holding a write token, a model nobody checked before loading it. aisec-kit runs the same gates for these on a laptop, in GitHub Actions, GitLab CI or Jenkins, and blocks the merge when the evidence is not there.

Above, the evaluation of the [consumer demo](https://github.com/agc11DevSecOps/aisec-consumer-demo), a guarded chat app: 21 attacks three times each against a local model, one justified exception, and AgentDojo for G9. Below, a pull request that adds an unpinned MCP server and a pasted cloud key (synthetic: the public AWS example key), as the kit reports it:

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/terminal-pr-blocked-dark.svg">
    <img src="docs/assets/terminal-pr-blocked-light.svg" alt="aisec-kit output: G1 secrets and G12 MCP configuration fail, the decision is blocked, exit code 1" width="760">
  </picture>
</p>

- **Start here:** docs/QUICKSTART.md, from nothing to the gates on a laptop and in GitHub Actions, with troubleshooting.
- **Architecture:** docs/ARCHITECTURE.md.
- **What you need, profile by profile, and what the kit supplies:** docs/REQUIREMENTS.md.
- **Every file and what it is for:** docs/INVENTORY.md.
- **License:** Apache-2.0 (LICENSE); third-party material and its licenses in NOTICE.
- **Security reports:** privately through GitHub, see SECURITY.md.

## How it works

Every change goes through the same stages. The cheap, deterministic gates run on every pull request; the model-backed evaluations run on demand, on a runner you control.

```mermaid
flowchart LR
  commit["Commit<br/>pre-commit hook, optional"] --> pr["Pull request<br/>stage pr, hosted runner"]
  pr -->|"G0 G1 G2 G3 G7 G10 G11 G12 G13 G15"| merge{"Merge?"}
  merge -->|"all blocking gates pass"| main["main and weekly<br/>G1 scans the whole repository"]
  merge -->|"a gate fails"| fix["Fix, exclude with a reason,<br/>or an expiring exception"]
  main --> evaluate["On demand, ephemeral runner<br/>supply_chain G6, evaluation G8 G9"]
  evaluate --> release["Release<br/>G14 deep reviews up to date"]
```

Producers only write evidence. One engine decides, from files, with no network:

```mermaid
flowchart LR
  subgraph producers["Producers: write files, decide nothing"]
    scanners["zizmor, detect-secrets,<br/>Opengrep, Bandit, OSV-Scanner"]
    reviews["mcp_guard, agent_ci_guard,<br/>hash_manifest, gateway_guard"]
    evals["guardrail regression,<br/>AgentDojo, ModelScan"]
  end
  producers -->|"evidence files"| engine["core/gate_engine.py<br/>no network, no subprocess"]
  policy["policy.json"] --> engine
  exceptions["exceptions.json<br/>approved, with an expiry"] --> engine
  engine -->|"every blocking gate passed"| pass["exit 0<br/>report with SHA-256 per evidence file"]
  engine -->|"open finding or missing evidence"| block["exit 1<br/>the merge is blocked"]
```

## Use it in CI

One workflow file in your repository calls the kit's reusable workflow, pinned by commit SHA. Nothing changes in your code.

```mermaid
flowchart LR
  subgraph yours["Your repository"]
    workflow[".github/workflows/aisec.yml<br/>one uses: line"]
    config[".aisec/<br/>profiles, policy, exceptions"]
  end
  workflow -->|"pinned by SHA"| reusable["aisec-kit<br/>reusable workflow"]
  config --> reusable
  reusable --> hosted["GitHub-hosted runner<br/>pr gates, every pull request"]
  reusable -.->|"run_evaluation: true"| own["Your ephemeral runner<br/>models stay on your machine"]
  hosted --> required["Required check<br/>a red gate blocks the merge"]
```

```yaml
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  aisec:
    uses: agc11DevSecOps/aisec-kit/.github/workflows/aisec-kit.yml@10960b3e9f68aa98848b59ba5b8cc7fa981a278e  # v1.0.0
    with:
      kit_repository: "agc11DevSecOps/aisec-kit"
      kit_ref: 10960b3e9f68aa98848b59ba5b8cc7fa981a278e  # the same SHA as in uses:
```

QUICKSTART section 5 covers the weekly schedule, the evaluation runner and the variables. A working consumer: [agc11DevSecOps/aisec-consumer-demo](https://github.com/agc11DevSecOps/aisec-consumer-demo).

## MCP and agent security

An agent with MCP tools is checked twice: its configuration before it merges, and every tool result while it runs.

```mermaid
flowchart TB
  subgraph before["Before the merge: pull request gates"]
    direction LR
    g12["G12 mcp_guard<br/>pinned packages, no plain HTTP,<br/>no inline secrets, reviewed servers"]
    g7["G7 reviewed artifacts<br/>prompts, skills and tool descriptors hash-pinned"]
    g10["G10 Rule of Two<br/>never untrusted input, sensitive data<br/>and outside actions together"]
    g15["G15 gateway_guard<br/>agents reach MCP only through<br/>agentgateway with aisec-guard"]
  end
  subgraph runtime["While it runs"]
    agent["Agent"] -->|"tools/call"| gateway["agentgateway"]
    gateway --> server["MCP server"]
    server -->|"tool result"| gateway
    gateway -->|"screen the result"| guard["aisec-guard<br/>denied tools blocked, results cleaned,<br/>any error denies"]
  end
  subgraph ondemand["On demand"]
    g9["G9 AgentDojo<br/>injections planted in tool results"]
  end
  before --> runtime
  ondemand -.->|"measures"| runtime
```

## Design rules

1. **Producing evidence and judging it are separate.** Scanners and evaluations write files; `core/gate_engine.py` decides from those files with no network and no subprocess.
2. **Missing or malformed evidence fails.** A tool that is not installed, crashes or times out blocks its gate.
3. **A model informs, never decides.** Model-derived adapters cannot be put in `enforce` mode.
4. **Everything external is pinned and untrusted.** Tools, actions, models, MCP servers and prompts are fixed by version or hash.
5. **Exceptions expire** and need an approver other than the owner.
6. **Open source and local first.** Default producers are open-source tools; model-backed gates default to a local model.

## Layout

| Path | Role |
| --- | --- |
| `aisec.py` | Orchestrator: `plan`, `run`, `evaluate` and `doctor` (Python and every tool a stage needs) for the stages `pr`, `supply_chain`, `evaluation`, `release`. Steps are fixed argument lists; secrets are scrubbed from their environment. |
| `core/gate_engine.py` | Policy evaluator. Adapters: SARIF (zizmor, Opengrep, Semgrep, Gitleaks, Checkov, Grype, CodeQL), Bandit, pip-audit, OSV-Scanner, detect-secrets, ModelScan, model admission, canary oracle, agent evaluation, Rule of Two, artifact manifest, findings, paired evaluation, LLM triage (advisory). |
| `core/model_provenance.py` | CycloneDX 1.6 ML-BOM, origin, integrity, format and signature-record checks; deny-by-default admission. |
| `producers/agent_ci_guard.py` | Finds coding agents in CI that combine untrusted text with secrets or write tokens. |
| `producers/mcp_guard.py` | Static review of MCP client configs: unpinned packages, plain HTTP, inline secrets, unreviewed or changed servers. |
| `producers/hash_manifest.py` | Hash-pins prompts, skills, tool descriptors and policies. |
| `producers/review_freshness.py` | Decides when an AI threat model or AI pentest is due: inputs changed or record expired. |
| `guards/encoding_guard.py` | Runtime guard, deterministic: decodes Base64, hex, percent, ROT13, spelled, zero-width and Unicode-tag text and blocks hidden instructions. |
| `guards/intent_guard.py` | Runtime guard, model-assisted: lists the tasks a text asks for; fixed rules decide. Fails closed on any unexpected reply. |
| `guards/screen.py` | Layered screening: encoding guard, classifier over every decoded view in sliding windows, then intent guard. |
| `guards/measure_guards.py` | Confusion matrix for a guard on a labelled set. |
| `evals/guardrail_regression.py` | Canary-oracle regression run against Ollama, any OpenAI-compatible endpoint or an app endpoint. |
| `evals/paired_eval.py` | Does a model do worse on the same findings when the work is framed as security? |
| `config/aisec.config.json` | Default steps. Copy to `<repo>/.aisec/aisec.config.json` to customise. |
| `policy/ai-security-gates.v2.json` | Default gates. Copy to `<repo>/.aisec/policy.json` to add exclusions or thresholds. |
| `tools/bootstrap.py` | One-time setup: Python 3.12 environment from the hash-locked requirements, pinned binaries, pre-commit hook, doctor. |
| `.github/workflows/aisec-kit.yml` | The reusable GitHub Actions workflow a client calls with `uses:`. Other CI systems run `aisec.py` directly. |
| `examples/dot-aisec/` | Starter `.aisec/` directory for a repository under test. |

## Gates

| Gate | Stage | Evidence producer (default) | Profile | Mode |
| --- | --- | --- | --- | --- |
| G0 pipeline | pr | zizmor | all | enforce |
| G1 secrets | pr | detect-secrets + audited baseline; a pull request's changed files, the whole repository on main and weekly | all | enforce |
| G2 SAST | pr | Opengrep (SARIF) with the kit's AI rules and GitLab's MIT rules, Bandit | all | enforce |
| G3 dependencies | pr | OSV-Scanner on the lockfiles (enforce); pip-audit on a requirements file (advisory) | all | enforce |
| G7 reviewed artifacts | pr | hash_manifest | llm-app, mcp-agent, coding-agent | enforce |
| G10 Rule of Two | pr | `.aisec/agents.manifest.json` | llm-app, mcp-agent, coding-agent | enforce |
| G11 agents in CI | pr | agent_ci_guard | all | enforce |
| G12 MCP config | pr | mcp_guard | all | enforce |
| G15 MCP gateway | pr | gateway_guard: agents reach MCP only through agentgateway with aisec-guard, fail-closed | mcp-agent | enforce |
| G13 LLM reliability | pr | paired_eval | coding-agent | advisory |
| G6 model scan | supply_chain | ModelScan | own-models | enforce |
| G6 model admission | supply_chain | model_provenance | own-models | enforce |
| G8 guardrail regression | evaluation | guardrail_regression | llm-app, mcp-agent | enforce |
| G9 agent security evaluation | evaluation | contract for SCAM / AgentDojo runners | mcp-agent, coding-agent | enforce |
| G14 deep reviews | release | review_freshness (opt-in via `.aisec/deep-reviews.json`) | all | enforce |

Gates without a profile always run. Profile gates run only when the profile is declared (`--profiles` or `profiles` in the config), and then their evidence is mandatory.

## Quick start

Python 3.12 on Linux (x86_64, arm64, WSL2) or macOS. Full guide and troubleshooting: docs/QUICKSTART.md.

```bash
python3.12 tools/bootstrap.py --repo /path/to/repo   # tools, hook, then aisec.py doctor
source ~/.venvs/aisec-tools/bin/activate

python aisec.py plan --stage pr --root /path/to/repo
python aisec.py run  --stage pr --root /path/to/repo --var requirements=requirements.txt

# Model-backed gates with a local model (Ollama running on this machine)
python aisec.py run --stage evaluation --root /path/to/repo --profiles llm-app \
  --var eval_target=ollama:<model>

# Or against your own app endpoint: POST {"message": ...} -> {"response": ..., "blocked": bool}
python aisec.py run --stage evaluation --root /path/to/repo --profiles llm-app \
  --var eval_target=http:http://127.0.0.1:8000/chat
```

Exit codes: `0` all blocking gates passed, `1` a blocking gate failed, `2` invalid configuration. Reports are written to `<repo>/reports/aisec/report-<stage>.json` with the policy hash, config hash, tool versions and a SHA-256 per evidence file.

## Onboarding a repository

1. Copy `examples/dot-aisec/` to `<repo>/.aisec/` and declare its agents in `agents.manifest.json`.
2. Run the `pr` stage once. Triage findings: fix, exclude intentionally vulnerable fixtures by path in `.aisec/policy.json`, audit secret false positives with `detect-secrets audit .secrets.baseline` (on a repository with history, start in ratchet mode: docs/QUICKSTART.md), or record an expiring exception.
3. Copy the server hashes printed in `reports/aisec/mcp-guard.json` into `mcp.allowlist.json` after reviewing each server.
4. List prompts, skills and tool descriptors in `reviewed_artifacts.json` and pin them.
5. Add the adapter for your CI and pin the kit by commit SHA.

## Tests

```bash
python -m unittest discover -b -s tests    # needs PyYAML only (in the tool environment)
```

## Verified and not verified

Verified: the engine, producers and guards with the kit's unit tests (run in CI on every push); the first run from nothing on Linux x86_64 and arm64 and on macOS Apple silicon and Intel (CI, every push to main); real output from zizmor, Opengrep, Bandit, detect-secrets, pip-audit and OSV-Scanner; the reusable workflow on GitHub-hosted runners, called from separate consumer repositories against the public kit; the evaluation stage on an ephemeral self-hosted runner (G8 against a local model and against a guarded chat app, 21 attacks three times each; G9 with AgentDojo, an API model on synthetic data and a local reviewer); the evaluation stage against a small model on CPU, the path of a client without a GPU (CI); G6 with the real model-signing and ModelScan on a synthetic model (CI); the pull-request gates on nine public LLM, agent and MCP repositories, which led to the G1 and Bandit changes in CHANGELOG.md; the G15 gateway checks against real agentgateway configurations, including mutations that must block; the encoding guard on its labelled set.

Not yet verified: G15 with an editor such as Cursor pointed at agentgateway, the intent guard with a production model, ModelScan and model-signing on third-party models, GitLab and Jenkins on real runners (through the CLI; no templates yet), and false-positive rates measured systematically beyond those nine repositories. G9 uses AgentDojo with synthetic data; SCAM runners are not included, the gate defines their evidence contract.

## Limits

A passing gate means the stated evidence met this policy for this revision. It does not mean the system is secure. `agent_ci_guard` and `mcp_guard` are pattern-based reviews of configuration: they find known dangerous combinations, not every unsafe design. The regression corpus is small and synthetic; it catches regressions, it is not a red-team campaign.

## Optional deep reviews (mature deployments)

AI threat modelling and agentic pentesting (for example Strix) are expensive and model-driven, so they never run per pipeline execution and never gate by themselves. Enable them by adding `.aisec/deep-reviews.json` (see `examples/dot-aisec/`). `review_freshness` hashes the files each review depends on and reports it as due only when those files changed, the record expired, or it was never done. A person runs the review, reads the output and commits a record (`inputs_sha256`, `reviewed_by`, `reviewed_on`, `open_high_findings`). G14 then blocks a release when a record is missing, stale or has open high findings.

## Secrets gate modes

Strict (default): only baseline entries audited with `detect-secrets audit` are skipped. Ratchet (`"accept_unaudited_baseline": true` in the gate rule): existing baseline entries are known debt and only new candidates fail. Use ratchet to adopt the gate on an existing repository, then audit the baseline and return to strict. G1 scans a pull request's changed files, and the whole repository on main and on a weekly schedule (docs/QUICKSTART.md, "Secrets: the first full picture, then every change").

## License and authorship

Copyright 2026 Alberto Galán. Neocupsec is the trade name under which Alberto Galán works.
Licensed under the Apache License, Version 2.0: you may use, modify and distribute the kit, including commercially, keeping the copyright and NOTICE. Every own source file carries an SPDX header; `tools/spdx_headers.py --check` and the tests keep it that way. Contributions are accepted under the same license with a DCO sign-off (CONTRIBUTING.md).
