# aisec-kit architecture

aisec-kit by Alberto Galán · Neocupsec. This document says what runs where, what talks to what,
over which protocol and port, with which credential, and which data crosses each boundary.
Everything here is checked against the kit's configuration (`config/aisec.config.json`,
`config/binary-tools.json`, `services/aisec_guard/`) and its CI; when they change, this changes.

Sections 1 to 12 describe the product, which does not depend on any particular machine.
Section 13 describes the reference deployment the kit is developed and evaluated on.

## 1. In one minute

The kit has three layers. Only the first is required.

| Layer | What it is | Where it runs | Required |
| --- | --- | --- | --- |
| **Gates** | `aisec.py` runs scanners that write evidence files; `core/gate_engine.py` decides from those files against one policy | The team's CI (authoritative) and, optionally, each developer's machine through the pre-commit hook | Yes |
| **Evaluations** | Model-backed tests (G8 guardrail regression, G9 agent security) and model admission (G6) | Any machine that can reach a model endpoint, registered as an ephemeral CI runner | Only for the `llm-app`, `mcp-agent` and `own-models` profiles |
| **Runtime defence** | agentgateway in front of the agents' MCP servers, with aisec-guard screening every tool result | Next to the client's agents, in their environment | Only for the `mcp-agent` profile (G15 checks it is in place) |

| Stage | Runs on | Gates |
| --- | --- | --- |
| `pr` | Hosted runner, every pull request; the pre-commit hook | G0 CI configuration · G1 secrets · G2 SAST (Opengrep, Bandit) · G3 dependencies · G7 reviewed prompts and skills · G10 Rule of Two · G11 agents in CI · G12 MCP configuration · G15 MCP gateway · G13 LLM reliability (advisory) |
| `supply_chain` | Ephemeral runner | G6 model scan and admission (scan, signature, provenance) |
| `evaluation` | Ephemeral runner, never on pull requests; the reusable workflow runs `supply_chain` first | G8 guardrail regression and classifier fingerprint · G9 agent security (AgentDojo, agent local by default) |
| `release` | The client's release job (`aisec.py run --stage release`); the reusable workflow does not run it yet (1.1) | G14 deep reviews up to date |

The CI is the authority: it runs on GitHub-hosted Linux whatever the developers use, and a
required check stops a merge whatever happened on a laptop. The hook only moves the same
answer earlier.

## 2. Principles that shape the architecture

| Principle | What it means in the design |
| --- | --- |
| Evidence and judgement are separate | Producers (scanners, evaluations) only write files. `core/gate_engine.py` decides from those files, with no network and no subprocess. |
| Fail closed | A missing, malformed or tool-errored piece of evidence blocks its gate. aisec-guard denies on any error; agentgateway is configured `failClosed`. |
| A model informs, never decides | Model-derived results cannot be put in `enforce` mode. |
| Everything external is pinned | Python packages by hash, binaries by SHA-256 per platform, GitHub actions and the kit itself by commit SHA, rules by commit and per-file hash. |
| Local by default | Client code and tool results are only seen by local tools and models the client runs. The one remote model in the kit's own CI (G9's agent) only ever sees synthetic benchmark data. |
| Least privilege | Workflows are `contents: read`; the evaluation job never runs on pull requests; the evaluation runner is ephemeral and unprivileged. |
| Easy to add, easy to remove | No change to the client's code: a workflow line, a `.aisec/` folder and an optional hook. |

## 3. Deployment view

```mermaid
flowchart LR
  subgraph DEV["Developer machine (Linux, macOS or WSL2; any editor or coding agent)"]
    hook["pre-commit hook<br/>doctor, PR gates"]
  end
  subgraph CI["CI (GitHub Actions)"]
    repo["Repositories<br/>kit, client"]
    hosted["Hosted runner<br/>one VM per job"]
    secrets["CI secrets"]
    artifacts["Evidence artifacts"]
  end
  subgraph EVAL["Evaluation host (any machine; GPU optional)"]
    runner["Ephemeral runner<br/>one job, then deregistered"]
    endpoint["Model endpoint<br/>Ollama, OpenAI-compatible API or the app itself"]
    runner --> endpoint
  end
  subgraph EXT["External services (HTTPS 443)"]
    pypi["PyPI"]
    rel["GitHub Releases<br/>OSV-Scanner, Opengrep, agentgateway"]
    osv["OSV API"]
    api["Remote model API<br/>optional, synthetic data only"]
  end
  subgraph PROD["Client runtime"]
    agent["Agent"]
    gw["agentgateway<br/>:3000"]
    guard["aisec-guard<br/>127.0.0.1:9001"]
    mcp["MCP servers"]
    local["Reviewer model"]
    agent --> gw --> mcp
    gw --> guard --> local
  end
  hook -- "git over SSH 22 or HTTPS 443" --> repo
  repo --> hosted
  hosted --> pypi & rel & osv
  hosted --> artifacts
  runner -- "outbound HTTPS long-poll" --> CI
  runner -. "G9 only, synthetic data" .-> api
  secrets -. "API key, G9 step only" .-> runner
```

Nothing listens for inbound connections on a developer machine or on the evaluation host:
the runner polls the CI over outbound HTTPS, and every local service binds to loopback.

## 4. Where it runs

The engine is Python 3.12 with PyYAML. The scanners are pinned per platform. The
`first-run` job of the kit's CI proves each row marked *CI* on every push to `main`: it
bootstraps from nothing, runs the doctor and the tests, then the PR gates on a fresh
client repository, where clean code must pass and a planted synthetic key must block.

| Platform | Gates on a developer machine | Proof |
| --- | --- | --- |
| Linux x86_64 (including WSL2 on Windows) | Supported | CI (`ubuntu-24.04`) and the reference deployment |
| Linux arm64 (Graviton, Ampere) | Supported | CI (`ubuntu-24.04-arm`) |
| macOS on Apple silicon | Supported | CI (`macos-15`) |
| macOS on Intel | Supported; G15's agentgateway has no Intel macOS build, which only matters for running the gateway on that Mac | CI (`macos-15-intel`) |
| Windows without WSL2 | Not supported locally; use WSL2 or rely on the CI | None |

| CI system | State |
| --- | --- |
| GitHub Actions | Reusable workflow, pinned by commit SHA; proven from separate consumer repositories against the public kit |
| GitLab CI | Planned for 1.1: a template, once proven on a real runner |
| Jenkins | Planned for 1.1, once proven on a real runner |

## 5. Editors and coding agents

The kit does not plug into an editor. It works at the level of git, CI and configuration
files, so it behaves the same under VS Code, JetBrains, Cursor, Windsurf, Claude Code,
Codex, Aider or any other.

| Concern | How the kit covers it |
| --- | --- |
| A coding agent commits code | The pre-commit hook runs for any commit, by a person or by an agent |
| An agent skips the hook (`--no-verify`) | The CI runs the same gates; make it a required check |
| The repository's MCP client configuration | G12 reviews `.mcp.json`, `mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.gemini/settings.json`, `.qwen/settings.json`, `claude_desktop_config.json`, `mcp_config.json`, `mcp_settings.json` and `cline_mcp_settings.json`: unpinned packages (also behind `cmd /c`, `bash -c` or `env`), plain HTTP (`url`, `serverUrl`, `httpUrl`), secrets in env, headers or arguments, servers not on the allowlist |
| Coding agents running inside CI | G11 recognises agent actions and CLIs (Claude Code, Codex, Gemini CLI, Copilot, OpenHands, Aider, opencode, cursor-agent, goose, amp) and blocks untrusted input combined with secrets or write tokens |
| The agents' path to tools at runtime | G15: an editor that accepts an MCP server by URL can point at agentgateway's `:3000` instead of reaching the servers directly |

Editors keep MCP settings that apply to one user (in the home directory, outside any
repository). The kit reviews what is committed; a team that wants those settings checked
commits them to the repository, where G12 and G15 see them.

## 6. Adding and removing the kit

| To add | To remove |
| --- | --- |
| One `uses:` job in a workflow, pinned by commit SHA | Delete that job |
| A `.aisec/` folder with the repository's declarations | Delete the folder |
| Optionally, `python3.12 tools/bootstrap.py --repo .` on each machine | Delete `.git/hooks/pre-commit` |
| For G15 only: agentgateway and aisec-guard in the agents' path | Point the agents back at their servers |

No client code changes. The kit's version is a commit SHA in one place, so an upgrade is
one line and a rollback is the previous line.

## 7. Model endpoints and hardware

The evaluation stage needs a model endpoint, not a GPU. `eval_target` takes
`ollama:<model>`, any OpenAI-compatible endpoint, or the client's own application
endpoint (`POST {"message": ...}` answering `{"response": ..., "blocked": bool}`).

| Where the model runs | Fits |
| --- | --- |
| The client's GPU server or workstation | Real models at full speed; data stays on site |
| A cloud GPU machine registered as the ephemeral runner | Same, without owning hardware |
| CPU only | The Prompt Guard classifier and small reviewer models work, more slowly; large models are impractical |
| A remote API | Only with synthetic data, or with the data owner's written permission and a zero-retention agreement |

How hot or fast the hardware may run is the operator's choice, not part of the kit.

## 8. Components

| Component | Runs on | Listens | Role |
| --- | --- | --- | --- |
| `aisec.py` + `core/gate_engine.py` | Any supported machine: developer machine, hosted runner, evaluation host | Nothing | Runs the producers of a stage, evaluates every gate against the policy, writes the report; `doctor` checks Python and every tool a stage needs |
| Producers (`producers/`, zizmor, detect-secrets, Opengrep, Bandit, OSV-Scanner, pip-audit) | Same machine as `aisec.py` | Nothing | Write evidence files under `reports/aisec/` |
| `tools/bootstrap.py` | Developer machine | Nothing | Python 3.12 environment from the hash-locked requirements, pinned binaries, pre-commit hook |
| pre-commit hook (`tools/pre_commit.py`) | Developer machine | Nothing | Doctor and PR gates before every commit; in the kit's own repository, its tests too |
| Reusable workflow (`.github/workflows/aisec-kit.yml`) | GitHub-hosted runner | Nothing | The kit for any repository, pinned by commit SHA |
| Ephemeral runner (`tools/eval_runner.sh`) | Evaluation host, unprivileged user | Nothing (outbound only) | Supply-chain and evaluation stages; one job, then deregistered |
| Ollama (or another model server) | Evaluation host, client runtime | `127.0.0.1:11434` | Local models: aisec-guard's reviewer, G9's intent guard |
| agentgateway | Client runtime | `:3000` MCP; admin `127.0.0.1:15000`, stats `127.0.0.1:15020`, readiness `127.0.0.1:15021` | The only MCP path for agents; guardrail processors |
| aisec-guard (`services/aisec_guard/`) | Client runtime, next to agentgateway | `127.0.0.1:9001` gRPC (ExtMcp, h2c) | Screens every `tools/call` result; denies on any error |

## 9. Network flows

| # | From | To | Protocol / port | Credential | Data | Stage |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | Developer machine | github.com | git over SSH 22, or HTTPS 443 | The developer's key or token | Commits | Development |
| 2 | Hosted runner | github.com | HTTPS 443 | `GITHUB_TOKEN`, `contents: read` | Checkout of the repository under test | `pr` |
| 3 | Hosted runner | github.com (kit repository) | HTTPS 443 | `GITHUB_TOKEN`, or `kit_token` if the kit is private | Checkout of the kit at a commit SHA | `pr` |
| 4 | Any runner, `bootstrap.py` | pypi.org, files.pythonhosted.org | HTTPS 443 | None | Hash-locked packages (`--require-hashes`) | All |
| 5 | Any runner, `bootstrap.py` | GitHub Releases | HTTPS 443 | None | OSV-Scanner, Opengrep, agentgateway, verified by SHA-256 | All |
| 6 | Any runner | api.osv.dev | HTTPS 443 | None | Package names and versions from lock files; no code | `pr` (G3) |
| 7 | Any runner | PyPI advisory data | HTTPS 443 | None | Package names and versions; no code | `pr` (G3, advisory) |
| 8 | Ephemeral runner | github.com | HTTPS 443, outbound long-poll | Short-lived registration token (environment only) | Job assignment, logs, artifacts | `supply_chain`, `evaluation` |
| 9 | Ephemeral runner | Remote model API (optional) | HTTPS 443 | API key, only in the G9 step's environment | **Synthetic** AgentDojo prompts and tool outputs | `evaluation` (G9, opt-in) |
| 10 | Ephemeral runner | Model endpoint | HTTP, `127.0.0.1:11434` for a local Ollama | None (loopback) | Tool outputs to review, regression prompts | `evaluation` |
| 11 | Agent | agentgateway | HTTP (MCP streamable HTTP), 3000 | Gateway session (`SESSION_KEY` from the environment) | Tool calls | Runtime |
| 12 | agentgateway | MCP servers | stdio or HTTP | Per server | Tool calls and results | Runtime |
| 13 | agentgateway | aisec-guard | gRPC h2c, `127.0.0.1:9001` | None (loopback) | Every `tools/call` result before the agent sees it | Runtime |
| 14 | aisec-guard | Reviewer model | HTTP, `127.0.0.1:11434` | None (loopback) | Text of tool results | Runtime |
| 15 | Any runner (G13, opt-in) | Triage model | HTTP `127.0.0.1:11434` by default; HTTPS 443 for a remote API | None locally; `AISEC_API_KEY` for a remote API | Labelled SAST findings with their code: synthetic, or with the code owner's written permission for a remote API | `pr` (G13, advisory) |

Opengrep runs with the rules folder in the repository (`rules/sast/`): no rule registry is
contacted. zizmor runs `--offline`. detect-secrets and Bandit work offline.

## 10. Flows

### Pull request

```mermaid
sequenceDiagram
  autonumber
  participant Dev as Developer or agent
  participant GH as GitHub
  participant VM as Hosted runner
  participant Ext as PyPI, Releases, OSV
  Dev->>Dev: pre-commit hook (optional): doctor, PR gates
  Dev->>GH: push / open pull request
  GH->>VM: start a fresh VM (contents: read)
  VM->>VM: refuse a kit_ref that is not a 40-character SHA
  VM->>GH: check out the repository, then the kit at that SHA
  VM->>VM: move the kit out of the repository under test
  VM->>Ext: hash-locked packages, SHA-256-pinned binaries
  VM->>VM: producers write evidence (G0 G1 G2 G3 G7 G10 G11 G12 G15)
  VM->>VM: gate engine: policy + evidence + exceptions = decision
  VM->>GH: job summary, evidence artifact, pass or block
```

### Evaluation (ephemeral runner, never on pull requests)

```mermaid
sequenceDiagram
  autonumber
  participant Op as Operator
  participant GH as GitHub
  participant R as Ephemeral runner
  participant M as Model endpoint
  participant A as Remote model API (optional)
  Op->>R: tools/eval_runner.sh (registers for one job)
  Op->>GH: workflow_dispatch run_evaluation=true
  GH->>R: job assigned over the runner's outbound connection
  R->>R: environments from hash-locked files
  R->>R: G6 admit the model (scan, signature, provenance), supply_chain stage
  R->>M: G8 guardrail regression and RAG poisoning
  R->>A: G9 agent turns, synthetic AgentDojo data only
  R->>M: G9 tool results screened by the reviewer
  R->>GH: decision and evidence
  R->>R: deregister and delete the work folder
```

### Runtime path that G15 enforces

```mermaid
flowchart LR
  agent["Agent"] -->|"tools/call (HTTP :3000)"| gw["agentgateway"]
  gw -->|"stdio / HTTP"| mcp["MCP server"]
  mcp -->|"result"| gw
  gw -->|"CheckResponse (gRPC 127.0.0.1:9001)"| guard["aisec-guard"]
  guard -->|"review (127.0.0.1:11434)"| model["Reviewer model"]
  guard -->|"pass, cleaned, or PERMISSION_DENIED"| gw
  gw -->|"screened result"| agent
```

G15 reads `.aisec/mcp-gateway.json`, the agentgateway and aisec-guard configurations and the
agents' MCP client configurations, and blocks when: an MCP target has no remote guardrail
processor that screens `tools/call` responses with `failClosed`; the processor does not point
where aisec-guard listens; the session key is written in the config; admin endpoints leave
loopback; an agent reaches an MCP server directly; or the reviewer model is remote without a
declared approval. It reads files only; it does not prove that production runs those files.

## 11. Trust boundaries, credentials and failure behaviour

| Boundary | Crosses | Never crosses |
| --- | --- | --- |
| Repository under test → hosted runner | Source code, for the job's duration | Nothing persists: one VM per job |
| Runner → external services | Package names and versions, downloads | Source code, findings, secrets |
| Runner → remote model API (G9) | Synthetic benchmark data | Client code, client data, tool results of real systems |
| Agent's tools → agent | Results screened by aisec-guard | Unscreened results (failClosed) |
| aisec-guard → reviewer model | Tool results, to a **local** model | A remote model, unless declared and approved (G15) |
| Kit repository → client repository | The kit at a commit SHA | Anything else: the kit is moved out of the client's tree before any gate runs |

| Credential | Where it lives | Who can use it | Scope |
| --- | --- | --- | --- |
| `GITHUB_TOKEN` | Issued per job by GitHub | That job | `contents: read`; `persist-credentials: false` on every checkout |
| `kit_token` (optional) | CI secret of the client repository | Kit checkout steps | Fine-grained, Contents: read, kit repository only |
| Remote model API key (optional) | CI secret; on the evaluation host in a `0600` file | Only the G9 step's environment | Inference API, zero retention |
| Runner registration token | Fetched by `eval_runner.sh` with `gh` | `config.sh`, through the environment | One hour, one registration |
| agentgateway `SESSION_KEY` | Environment of the gateway process | agentgateway | Never in a config file (G15 blocks it) |
| Model-signing private key | The operator's machine only | The operator | Never in a repository |

| Failure | Effect |
| --- | --- |
| Wrong Python or a missing tool on a developer machine | `aisec.py doctor` names it with its fix; the hook refuses the commit before any gate runs |
| A producer is missing, crashes or times out | Its gate is `MISSING` or `tool_error`: blocks |
| An enforced gate already blocks in `supply_chain` or `evaluation` | The run stops there (fail fast): later steps are reported `not_run`, and the evaluation does not start if the supply chain blocked. The `pr` stage runs every step, so a developer sees every problem at once |
| A step overruns its limit | The step and every process it started are killed (its own process group); the gate fails closed |
| A network step is slow or unreachable (pip-audit, OSV) | 180 s limit and one retry, so a pull request waits at most six minutes; the report names the service |
| Evidence is malformed (for example an unknown SARIF severity) | `MALFORMED`: blocks |
| A repository policy lacks a gate added by a later kit version | `NOT IN POLICY`: blocks until copied or disabled with a reason |
| An exception expires | The finding blocks again |
| aisec-guard is down or errors | agentgateway denies the tool result (`failClosed`); aisec-guard answers `PERMISSION_DENIED` on any internal error |
| A vendored rule cannot be parsed | Left out at import time and recorded in `SOURCE.json`; one bad rule never fails a scan in CI |
| The evaluation host is offline | Evaluation jobs wait; pull request gates are unaffected (hosted runners) |

## 12. What is proven and what is not

Proven on every push: the unit tests; aisec-guard's own tests in its own locked environment (the ExtMcp contract over real gRPC, fail-closed paths, result cleaning); G15 end to end with the pinned agentgateway binary (a poisoned result reaches the agent cleaned, and with aisec-guard stopped the gateway denies it); the first run on the four platforms of section 4;
the kit's gates on itself through the reusable workflow. Proven once and recorded: the
reusable workflow from a separate consumer repository; the evaluation stage on an ephemeral
runner; the G15 checks against real agentgateway configurations.

Not yet proven: GitLab CI on a real runner; G15 with an editor such as Cursor
pointed at agentgateway (the gateway path itself is proven end to end); false-positive and detection rates on a corpus of third-party
repositories; the evaluations against production models.

## 13. Reference deployment

The kit is developed and evaluated on one workstation. None of this is required by the
product; it is one concrete instance of section 3.

| Part | Choice |
| --- | --- |
| Developer machine | Windows laptop with WSL2 (Ubuntu), Python 3.12 next to the system's 3.10 |
| Evaluation host | The same laptop: ephemeral runner as the unprivileged user `ghrunner` |
| Model endpoint | Ollama on loopback with qwen3:8b as the reviewer, and Prompt Guard as the classifier |
| Hardware | A laptop GPU; the operator caps its clock during long evaluations to keep it below 85 °C, which only trades speed for temperature |
| Remote model API | OpenCode Console (zero retention), for G9 with synthetic AgentDojo data only |
| CI | GitHub Actions: the public `aisec-kit` and `aisec-consumer-demo`, and the author's private lab |
