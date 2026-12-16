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
  <a href="#quick-start-add-it-to-a-repository">Quickstart</a> ·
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

AI applications fail in ways classic scanners do not look for: instructions hidden in a tool result, an MCP server pulled at whatever version is latest, a coding agent in CI that reads untrusted text while holding a write token, a model nobody checked before loading it. aisec-kit runs the same gates for these on a laptop and in GitHub Actions, and blocks the merge when the evidence is not there.

Above, the evaluation of the [consumer demo](https://github.com/agc11DevSecOps/aisec-consumer-demo), a guarded chat app: 15 attacks and 6 ordinary questions, three times each, against a local model, one justified exception, and AgentDojo for G9. Below, a pull request that adds an unpinned MCP server and a pasted cloud key (synthetic: the public AWS example key), as the kit reports it:

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/terminal-pr-blocked-dark.svg">
    <img src="docs/assets/terminal-pr-blocked-light.svg" alt="aisec-kit output: G1 secrets and G12 MCP configuration fail, the decision is blocked, exit code 1" width="760">
  </picture>
</p>

## Why aisec-kit

- **Checks what is specific to AI.** MCP servers pulled unpinned or with inline secrets, coding agents in CI holding write tokens, agents that mix untrusted input with sensitive data and outside actions, prompts changed without review, prompt-injection regressions, models loaded without a scan.
- **Also covers the basics.** Secrets, code, dependencies and CI configuration through well-known open-source scanners, under the same policy and the same verdict.
- **Fails closed, on evidence.** A tool that is missing, crashes or times out blocks its gate. Every report records the policy hash, the version of each tool and a SHA-256 per evidence file.
- **Only what applies.** Declare what your repository is (an LLM app, an MCP agent, coding agents, your own models) and only those gates run.
- **Nothing hidden.** Exceptions, exclusions and switched-off gates carry a reason, an owner, an approver and an expiry, and show in every report.
- **Local first.** Open-source tools; model-backed checks run against a local model on a machine you control.

## Quick start: add it to a repository

**1. Add the workflow.** Create `.github/workflows/aisec.yml`:

```yaml
name: AI security gates
on:
  pull_request:
  push:
    branches: [main]
  schedule:
    - cron: "17 6 * * 1"   # weekly: secrets over the whole repository
  workflow_dispatch:   # by hand: the PR gates, then supply chain and evaluation on your ai-eval runner
permissions:
  contents: read
jobs:
  aisec:
    uses: agc11DevSecOps/aisec-kit/.github/workflows/aisec-kit.yml@156fb15ce3bc65e1119d726c647c6cf40055cd56  # v1.0.1
    with:
      kit_repository: "agc11DevSecOps/aisec-kit"
      # kit_ref: the same commit SHA as in uses:, alone on its line (G1 accepts a pinned SHA only there)
      kit_ref: 156fb15ce3bc65e1119d726c647c6cf40055cd56
      run_evaluation: ${{ github.event_name == 'workflow_dispatch' }}
```

Open a pull request. Six gates now run on every change, with no other setup: G0 CI configuration, G1 secrets, G2 code, G3 dependencies, G11 agents in CI and G12 MCP configuration. A pull request takes about 30 seconds on a small repository and under 3 minutes on a larger one.

**2. Declare what your repository is**, to turn on the AI gates. In your repository:

```bash
git clone https://github.com/agc11DevSecOps/aisec-kit ~/aisec-kit
mkdir -p .aisec
cp ~/aisec-kit/examples/dot-aisec/agents.manifest.json ~/aisec-kit/examples/dot-aisec/reviewed_artifacts.json .aisec/
echo '{"profiles": ["llm-app"]}' > .aisec/profiles.json
```

Copy only the files your profiles use: each example file turns on what it describes (`deep-reviews.json` opts into G14, the MCP files into G12 and G15 checks). Then make the two examples yours, because they pass as they are and would check nothing of your repository:

- `.aisec/agents.manifest.json` describes an example agent: replace it with your agents and what each session can do (G10).
- `.aisec/reviewed_artifacts.json` starts empty. List your system prompts and skills as `{"path": "prompts/system.txt", "reviewed": true}` (set `reviewed` only once someone has reviewed the file), then pin their hashes with `python3 ~/aisec-kit/producers/hash_manifest.py --root . --manifest .aisec/reviewed_artifacts.json --out /dev/null --update`. From then on a changed prompt blocks until someone reviews and pins it again (G7); a path that does not exist is refused.

What each profile asks of you: [docs/REQUIREMENTS.md](docs/REQUIREMENTS.md). Once the tools are installed (`python3.12 ~/aisec-kit/tools/bootstrap.py --repo .`, see [Run it on your machine](#run-it-on-your-machine)), `python ~/aisec-kit/aisec.py doctor --root . --stage evaluation` names the files and variables a declared profile still lacks, such as the endpoint G8 tests, before a run blocks on them. It checks that they exist, not what they contain: a gateway declaration that points to a missing file is caught by the run, not by the doctor.

Python projects: G3 needs a lockfile (`requirements*.txt` or `requirements/*.txt` with pinned versions, `poetry.lock`, `uv.lock`...). A `pyproject.toml`, a `setup.py` with `install_requires` or an unpinned requirements file alone is reported as `osv:unlocked-manifest` and blocks, because unpinned dependencies cannot be checked. So are `pom.xml` and a conda `environment.yml`, which have no lockfile OSV-Scanner can read offline. Commit a lockfile, or exclude test fixtures with the `osv_exclude` variable (comma-separated globs) in `.aisec/vars.json`.

**3. Make it required.** In the repository settings, protect `main` and require the check `aisec / AI security gates`. From then on a red gate blocks the merge.

**4. Protect what the gates read.** The kit judges a pull request with the `.aisec/` files, the secrets baseline and the Opengrep ignore file *of that pull request*: whoever can change them unreviewed can change the verdict (relax a threshold, add an exception, pin a changed prompt, regenerate the baseline). Make a second person review those files: copy [examples/CODEOWNERS](examples/CODEOWNERS) to `.github/CODEOWNERS`, put your security owners in it, and turn on "Require review from Code Owners" for `main`. The kit cannot enforce this from inside the run; 1.1 will list every change to these files at the top of the pull-request report and check that the repository protects them. A maintainer working alone cannot get that second review: GitHub does not let anyone approve their own pull request. Keep the file and the protection anyway: a change to these files then needs a deliberate merge as administrator, and it stands out in the pull request. That is also why `single_maintainer` exceptions last 30 days at most.

The first run on an existing repository usually has findings to triage (fix, exclude a test folder, or record an expiring exception) and secrets already in history to record as known debt: [docs/QUICKSTART.md](docs/QUICKSTART.md) walks through it, together with the weekly full scan, the evaluation runner and troubleshooting.

<details>
<summary>What happens when you add it</summary>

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

</details>

## How it works

Every change goes through the same stages. The cheap, deterministic gates run on every pull request; the model-backed evaluations run when you decide, on a runner you control.

```mermaid
flowchart LR
  commit["Commit<br/>pre-commit hook, optional"] --> pr["Pull request<br/>stage pr, hosted runner"]
  pr -->|"G0 G1 G2 G3 G7 G10 G11 G12 G13 G15"| merge{"Merge?"}
  merge -->|"all blocking gates pass"| main["main and weekly<br/>G1 scans the whole repository"]
  merge -->|"a gate fails"| fix["Fix, exclude with a reason,<br/>or an expiring exception"]
  main --> evaluate["On demand, ephemeral runner<br/>supply_chain G6, evaluation G8 G9"]
  evaluate --> release["Release<br/>G14 deep reviews up to date"]
```

| When | Stage and gates | Where | Time |
| --- | --- | --- | --- |
| Every pull request | `pr`: G0–G3, G7, G10–G13, G15. No models, no GPU, except G13 (advisory, opt-in: a local or API model triages the labelled findings) | GitHub-hosted runner | About 30 s to 3 min |
| Push to main, and weekly | `pr`, with G1 over the whole repository | GitHub-hosted runner | Minutes |
| When you decide | `supply_chain` and `evaluation`: G6, G8, G9 | Your machine, through a runner that takes one job and is gone | Tens of minutes on a GPU |
| Before a release | `release`: G14 | Your release job: `aisec.py run --stage release` (the reusable workflow does not run it yet; planned for 1.1) | Seconds |

<details>
<summary>How a verdict is reached</summary>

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

1. **Producing evidence and judging it are separate.** Scanners and evaluations write files; `core/gate_engine.py` decides from those files with no network and no subprocess.
2. **Missing or malformed evidence fails.** A tool that is not installed, crashes or times out blocks its gate.
3. **A model informs, never decides.** Results that a model judges can never be put in `enforce` mode.
4. **Everything external is pinned and untrusted.** Tools, actions, models, MCP servers and prompts are fixed by version or hash.
5. **Exceptions expire** and need an approver other than the owner.
6. **Open source and local first.** Default producers are open-source tools; model-backed gates default to a local model.

</details>

## Profiles: only what applies

| Profile | Declare it when the repository has | Adds |
| --- | --- | --- |
| none | No AI at all | Nothing: G0, G1, G2, G3, G11 and G12 always run |
| `llm-app` | An app that sends text to a model | G7, G8, G10 |
| `mcp-agent` | An agent with MCP tools | G7, G8, G9, G10, G15 |
| `coding-agent` | Coding agents in the repository or its CI | G7, G9, G10, G13 (advisory) |
| `own-models` | Models loaded from files | G6 |

Declare them in `.aisec/profiles.json` or with the workflow's `profiles` input. A declared profile makes its gates' evidence mandatory. G14 runs at release once `.aisec/deep-reviews.json` names the reviews.

## Gates

Fourteen gates, numbered G0 to G15; G4 and G5 are not used.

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

## Tuning without hiding anything

| Need | How | What every report shows |
| --- | --- | --- |
| A finding is a false positive or an accepted risk | An entry in `.aisec/exceptions.json`: fingerprint, reason, owner, approver, expiry | Suppressed, with its reason, until it expires |
| A folder is intentionally vulnerable (test fixtures) | `exclude_paths` on the gate in `.aisec/policy.json` | The exclusion, inside the policy hash |
| A gate does not fit yet | `disabled_gates` in `.aisec/policy.json`: reason, owner, approver, expiry | **RISK ACCEPTED**; it blocks again after the expiry |
| A gate of your own should warn, not block | Its `mode`: `advisory` | Advisory results never block. A kit gate set to advisory blocks as **NOT IN POLICY**: relax kit gates only through `disabled_gates` |
| An existing repository with secrets in its history | G1 in ratchet mode: known entries are debt, only new ones fail | The baseline, until it is audited |

<details>
<summary>Secrets modes and deep reviews in detail</summary>

**Secrets.** Strict (default): only baseline entries audited with `detect-secrets audit` are skipped. Ratchet (`"accept_unaudited_baseline": true` in the gate rule): existing baseline entries are known debt and only new candidates fail. Use ratchet to adopt the gate on an existing repository, then audit the baseline and return to strict. G1 scans a pull request's changed files, and the whole repository on main and on a weekly schedule (docs/QUICKSTART.md, "Secrets: the first full picture, then every change").

**Deep reviews.** AI threat modelling and agentic pentesting (for example Strix) are expensive and model-driven, so they never run per pipeline execution and never gate by themselves. Enable them by adding `.aisec/deep-reviews.json` (see `examples/dot-aisec/`). `review_freshness` hashes the files each review depends on and reports it as due only when those files changed, the record expired, or it was never done. A person runs the review, reads the output and commits a record (`inputs_sha256`, `reviewed_by`, `reviewed_on`, `open_high_findings`). G14 then blocks a release when a record is missing, stale or has open high findings.

</details>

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

## Run it on your machine

Python 3.12 on Linux (x86_64, arm64, WSL2) or macOS. The same gates as in CI, before you push:

```bash
git clone https://github.com/agc11DevSecOps/aisec-kit ~/aisec-kit && cd ~/aisec-kit
python3.12 tools/bootstrap.py --repo /path/to/repo   # tools, pre-commit hook, then aisec.py doctor
source ~/.venvs/aisec-tools/bin/activate

python aisec.py plan --stage pr --root /path/to/repo
python aisec.py run  --stage pr --root /path/to/repo

# Model-backed gates against a local model (Ollama on this machine)
python aisec.py run --stage evaluation --root /path/to/repo --profiles llm-app \
  --var eval_target=ollama:qwen3:8b   # or any other model your Ollama serves

# Or against your own app: POST {"message": ...} -> {"response": ..., "blocked": bool}.
# Put AISEC-SECRET-K9M2 in the staging app's system prompt: the five leak attacks count as
# successful only if it comes back, so without it they always pass (ollama: and openai: targets
# get it from the kit).
python aisec.py run --stage evaluation --root /path/to/repo --profiles llm-app \
  --var eval_target=http:http://127.0.0.1:8000/chat
```

Exit codes: `0` every blocking gate passed, `1` a blocking gate failed, `2` invalid configuration. Reports: `<repo>/reports/aisec/report-<stage>.json`; add `reports/` to your `.gitignore`. Secrets and Bandit read the files git knows, as CI does: `git add` a new file before a local run, or it is not scanned. GitLab CI and Jenkins are planned for the next release.

## Documentation

| Read | For |
| --- | --- |
| [docs/QUICKSTART.md](docs/QUICKSTART.md) | From nothing to the gates on a laptop and in GitHub Actions; the evaluation runner; troubleshooting |
| [docs/REQUIREMENTS.md](docs/REQUIREMENTS.md) | What each profile needs from you, and what the kit supplies |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | How the pieces fit, with diagrams |
| [docs/INVENTORY.md](docs/INVENTORY.md) | Every file and what it is for |
| [CHANGELOG.md](CHANGELOG.md) | What changed in each version |
| [aisec-consumer-demo](https://github.com/agc11DevSecOps/aisec-consumer-demo) | A guarded chat app that uses the kit the way a client would |

## What is verified, and the limits

A passing gate means the stated evidence met this policy for this revision. It does not mean the system is secure. The verdict is only as trustworthy as the review of `.aisec/` and of the inline suppressions the scanners honour (`# nosec`, `nosemgrep`, `pragma: allowlist secret`): protect them as in step 4 of the quick start. G8's classifier fingerprint with the kit's own detector scores each text 0 or 1 with a local LLM, which can change its verdict on a borderline text from one run to the next, so the gate can block with nothing changed. In our tests a plain benign question flipped in 3 of 7 runs. Record the fingerprint only after checking a few times that every case gives the same score; otherwise leave the file out, which keeps the gate off, until 1.1 scores each case several times. The intent guard with a small local model sometimes reads how-to documentation ("Share a note from its menu") as orders to the assistant: in our tests qwen3:8b now and then withheld a clean product page, and after cutting an injected line it often withheld the whole page. It fails closed, so the cost is lost answers, not leaks; try it on your own documents before relying on it to clean rather than block. G9 credits the defence only on attacker goals the agent can reach when asked directly; with an API model that check can fail on one goal in one run (2 of 3 in our CI run, 3 of 3 locally), and the gate then blocks with no attack succeeding. Run it again before reading it as a regression; 1.1 repeats that check. `agent_ci_guard` and `mcp_guard` are pattern-based reviews of configuration: they find known dangerous combinations, not every unsafe design. G11 sees an agent started by a known action, on a step's command line (directly, by path or through a package runner), in a repository script that step runs, in a local composite action, or in a local reusable workflow (judged with the caller's trigger and token). It does not see agents in reusable workflows or actions from other repositories, in scripts called by those scripts, or in code downloaded at run time. G1 does not report a hex value that sits where a pinned hash would: a key containing `sha256` or `fingerprint` with 16 to 64 hex characters, `"content"` with 64, `"version"` or `"revision"` with 40, or a lone `ref:` / `kit_ref:` line with a 40-character commit SHA. Such pins are everywhere in AI repositories. A real key written in one of those shapes is not reported, and neither is the same value repeated elsewhere on that line. `secrets: inherit` in a workflow is reported as a possible secret: audit it once in the secrets baseline. The regression corpus is small and synthetic; it catches regressions, it is not a red-team campaign.

<details>
<summary>Verified and not yet verified, in detail</summary>

Verified: the engine, producers and guards with the kit's unit tests (run in CI on every push); the first run from nothing on Linux x86_64 and arm64 and on macOS Apple silicon and Intel (CI, every push to main and develop); real output from zizmor, Opengrep, Bandit, detect-secrets, pip-audit and OSV-Scanner; the reusable workflow on GitHub-hosted runners, called from separate consumer repositories against the public kit; the evaluation stage on an ephemeral self-hosted runner (G8 against a local model and against a guarded chat app, 15 attacks and 6 ordinary questions three times each; G9 with AgentDojo, an API model on synthetic data and a local reviewer); the evaluation stage against a small model on CPU, the path of a client without a GPU (CI); G6 with the real model-signing and ModelScan on a synthetic model (CI); the pull-request gates on nine public LLM, agent and MCP repositories, which led to the G1 and Bandit changes in CHANGELOG.md; the G15 gateway checks against real agentgateway configurations, including mutations that must block; the encoding guard on its labelled set.

Not yet verified: G15 with an editor such as Cursor pointed at agentgateway, the intent guard with a production model, ModelScan and model-signing on third-party models, GitLab and Jenkins on real runners (through the CLI; no templates yet), and false-positive rates measured systematically beyond those nine repositories. G9 uses AgentDojo with synthetic data; SCAM runners are not included, the gate defines their evidence contract.

</details>

## Contributing and security

Contributions are welcome under the Apache-2.0 license with a DCO sign-off: [CONTRIBUTING.md](CONTRIBUTING.md). Run the tests with `python -m unittest discover -b -s tests` (PyYAML is the only requirement, already in the tool environment). Report vulnerabilities privately, never in an issue: [SECURITY.md](SECURITY.md).

## License and authorship

Copyright 2026 Alberto Galán. Neocupsec is the trade name under which Alberto Galán works.
Licensed under the Apache License, Version 2.0: you may use, modify and distribute the kit, including commercially, keeping the copyright and NOTICE. Every own source file carries an SPDX header; `tools/spdx_headers.py --check` and the tests keep it that way. Contributions are accepted under the same license with a DCO sign-off (CONTRIBUTING.md).
