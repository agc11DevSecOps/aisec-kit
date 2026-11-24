# aisec-kit architecture

aisec-kit by Alberto Galán · Neocupsec. This document says what runs where, what talks to what,
over which protocol and port, with which credential, and which data crosses each boundary.
Everything here is checked against the kit's configuration (`config/aisec.config.json`,
`config/binary-tools.json`, `services/aisec_guard/`) and its CI; when they change, this changes.

## 1. Principles that shape the architecture

| Principle | What it means in the design |
| --- | --- |
| Evidence and judgement are separate | Producers (scanners, evaluations) only write files. `core/gate_engine.py` decides from those files, with no network and no subprocess. |
| Fail closed | A missing, malformed or tool-errored piece of evidence blocks its gate. aisec-guard denies on any error; agentgateway is configured `failClosed`. |
| A model informs, never decides | Model-derived results cannot be put in `enforce` mode. |
| Everything external is pinned | Python packages by hash, binaries by SHA-256, GitHub actions and the kit itself by commit SHA, rules by commit and per-file hash. |
| Local by default | Client code and tool results are only seen by local tools and local models. The one remote model (G9's agent) only ever sees synthetic benchmark data. |
| Least privilege | Workflows are `contents: read`; the evaluation job never runs on pull requests; the self-hosted runner is ephemeral and unprivileged. |

## 2. Deployment view

```mermaid
flowchart LR
  subgraph DEV["Developer workstation (WSL2)"]
    hook["pre-commit hook<br/>kit tests + PR gates"]
    runner["Self-hosted runner<br/>user ghrunner, ephemeral"]
    ollama["Ollama<br/>127.0.0.1:11434"]
    gpu["GPU<br/>clock-limited"]
    runner --> ollama --> gpu
  end
  subgraph GH["GitHub"]
    repo["Repositories<br/>kit, client"]
    hosted["GitHub-hosted runner<br/>ubuntu-24.04, one VM per job"]
    secrets["Actions secrets"]
    artifacts["Evidence artifacts<br/>30 days"]
  end
  subgraph EXT["External services (HTTPS 443)"]
    pypi["PyPI"]
    rel["GitHub Releases<br/>OSV-Scanner, Opengrep, agentgateway"]
    osv["OSV API"]
    api["OpenCode Console API<br/>G9 agent, zero retention"]
  end
  subgraph PROD["Client runtime"]
    agent["Agent"]
    gw["agentgateway<br/>:3000"]
    guard["aisec-guard<br/>127.0.0.1:9001"]
    mcp["MCP servers"]
    local["Local reviewer model"]
    agent --> gw --> mcp
    gw --> guard --> local
  end
  hook -- "git over SSH 22" --> repo
  repo --> hosted
  hosted --> pypi & rel & osv
  hosted --> artifacts
  runner -- "outbound HTTPS long-poll" --> GH
  runner -- "G9 only, synthetic data" --> api
  secrets -. "OPENCODE_API_KEY, G9 step only" .-> runner
```

Nothing listens for inbound connections on the workstation: the runner polls GitHub over
outbound HTTPS, and every local service binds to loopback.

## 3. Components and where they run

| Component | Runs on | Listens | Role |
| --- | --- | --- | --- |
| `aisec.py` + `core/gate_engine.py` | Any: laptop, GitHub-hosted runner, self-hosted runner | Nothing | Runs the producers of a stage, evaluates every gate against the policy, writes the report |
| Producers (`producers/`, zizmor, detect-secrets, Opengrep, Bandit, OSV-Scanner, pip-audit) | Same machine as `aisec.py` | Nothing | Write evidence files under `reports/aisec/` |
| pre-commit hook (`tools/pre_commit.py`) | Developer workstation | Nothing | Kit tests and PR gates before every commit |
| Reusable workflow (`.github/workflows/aisec-kit.yml`) | GitHub-hosted runner | Nothing | The kit for any repository, pinned by commit SHA |
| Self-hosted runner (`tools/eval_runner.sh`) | Developer workstation or a lab machine, user `ghrunner` | Nothing (outbound only) | Supply-chain and evaluation stages that need a GPU; one job, then deregistered |
| Ollama | Self-hosted runner host | `127.0.0.1:11434` | Local models: aisec-guard's reviewer, G9's intent guard |
| agentgateway | Client runtime | `:3000` MCP; admin `127.0.0.1:15000`, stats `127.0.0.1:15020`, readiness `127.0.0.1:15021` | The only MCP path for agents; guardrail processors |
| aisec-guard (`services/aisec_guard/`) | Client runtime, next to agentgateway | `127.0.0.1:9001` gRPC (ExtMcp, h2c) | Screens every `tools/call` result; denies on any error |

## 4. Network flows

| # | From | To | Protocol / port | Credential | Data | Stage |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | Workstation | github.com | git over SSH, 22 | SSH key | Commits | Development |
| 2 | GitHub-hosted runner | github.com | HTTPS 443 | `GITHUB_TOKEN`, `contents: read` | Checkout of the repository under test | `pr` |
| 3 | GitHub-hosted runner | github.com (kit repository) | HTTPS 443 | `GITHUB_TOKEN`, or `kit_token` if the kit is private | Checkout of the kit at a commit SHA | `pr` |
| 4 | Any runner | pypi.org, files.pythonhosted.org | HTTPS 443 | None | Hash-locked packages (`--require-hashes`) | All |
| 5 | Any runner | GitHub Releases | HTTPS 443 | None | OSV-Scanner, Opengrep, agentgateway, verified by SHA-256 | All |
| 6 | Any runner | api.osv.dev | HTTPS 443 | None | Package names and versions from lock files; no code | `pr` (G3) |
| 7 | Any runner | PyPI advisory data | HTTPS 443 | None | Package names and versions; no code | `pr` (G3, advisory) |
| 8 | Self-hosted runner | github.com | HTTPS 443, outbound long-poll | Short-lived registration token (environment only) | Job assignment, logs, artifacts | `supply_chain`, `evaluation` |
| 9 | Self-hosted runner | OpenCode Console API | HTTPS 443 | `OPENCODE_API_KEY`, only in the G9 step's environment | **Synthetic** AgentDojo prompts and tool outputs | `evaluation` (G9, opt-in) |
| 10 | Self-hosted runner | Ollama | HTTP, `127.0.0.1:11434` | None (loopback) | Tool outputs to review | `evaluation` |
| 11 | Agent | agentgateway | HTTP (MCP streamable HTTP), 3000 | Gateway session (`SESSION_KEY` from the environment) | Tool calls | Runtime |
| 12 | agentgateway | MCP servers | stdio or HTTP | Per server | Tool calls and results | Runtime |
| 13 | agentgateway | aisec-guard | gRPC h2c, `127.0.0.1:9001` | None (loopback) | Every `tools/call` result before the agent sees it | Runtime |
| 14 | aisec-guard | Local reviewer model | HTTP, `127.0.0.1:11434` | None (loopback) | Text of tool results | Runtime |

Opengrep runs with the rules folder in the repository (`rules/sast/`): no rule registry is
contacted. zizmor runs `--offline`. detect-secrets and Bandit work offline.

## 5. Pull request flow

```mermaid
sequenceDiagram
  autonumber
  participant Dev as Developer
  participant GH as GitHub
  participant VM as GitHub-hosted runner
  participant Ext as PyPI, Releases, OSV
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

## 6. Evaluation flow (self-hosted, never on pull requests)

```mermaid
sequenceDiagram
  autonumber
  participant Op as Operator
  participant GH as GitHub
  participant R as Ephemeral runner (ghrunner)
  participant O as Ollama (loopback)
  participant A as OpenCode API
  Op->>R: tools/eval_runner.sh (registers for one job)
  Op->>GH: workflow_dispatch run_evaluation=true
  GH->>R: job assigned over the runner's outbound connection
  R->>R: environments from hash-locked files
  R->>R: G6 admit the model (scan, signature, provenance)
  R->>O: G8 guardrail regression and RAG poisoning
  R->>A: G9 agent turns, synthetic AgentDojo data only
  R->>O: G9 tool results screened by the local reviewer
  R->>GH: decision and evidence
  R->>R: deregister and delete the work folder
```

## 7. Runtime path that G15 enforces

```mermaid
flowchart LR
  agent["Agent"] -->|"tools/call (HTTP :3000)"| gw["agentgateway"]
  gw -->|"stdio / HTTP"| mcp["MCP server"]
  mcp -->|"result"| gw
  gw -->|"CheckResponse (gRPC 127.0.0.1:9001)"| guard["aisec-guard"]
  guard -->|"review (127.0.0.1:11434)"| model["Local model"]
  guard -->|"pass, cleaned, or PERMISSION_DENIED"| gw
  gw -->|"screened result"| agent
```

G15 reads `.aisec/mcp-gateway.json`, the agentgateway and aisec-guard configurations and the
agents' MCP client configurations, and blocks when: an MCP target has no remote guardrail
processor that screens `tools/call` responses with `failClosed`; the processor does not point
where aisec-guard listens; the session key is written in the config; admin endpoints leave
loopback; an agent reaches an MCP server directly; or the reviewer model is remote without a
declared approval. It reads files only; it does not prove that production runs those files.

## 8. Trust boundaries and data that never crosses them

| Boundary | Crosses | Never crosses |
| --- | --- | --- |
| Repository under test → GitHub-hosted runner | Source code, for the job's duration | Nothing persists: one VM per job |
| Runner → external services | Package names and versions, downloads | Source code, findings, secrets |
| Runner → OpenCode API (G9) | Synthetic benchmark data | Client code, client data, tool results of real systems |
| Agent's tools → agent | Results screened by aisec-guard | Unscreened results (failClosed) |
| aisec-guard → reviewer model | Tool results, to a **local** model | A remote model, unless declared and approved (G15) |
| Kit repository → client repository | The kit at a commit SHA | Anything else: the kit is moved out of the client's tree before any gate runs |

## 9. Credentials

| Credential | Where it lives | Who can use it | Scope |
| --- | --- | --- | --- |
| `GITHUB_TOKEN` | Issued per job by GitHub | That job | `contents: read`; `persist-credentials: false` on every checkout |
| `kit_token` (optional) | Actions secret of the client repository | Kit checkout steps | Fine-grained, Contents: read, kit repository only |
| `OPENCODE_API_KEY` | Actions secret; on the workstation in a `0600` file | Only the G9 step's environment | Inference API, zero retention |
| Runner registration token | Fetched by `eval_runner.sh` with `gh` | `config.sh`, through the environment | One hour, one registration |
| agentgateway `SESSION_KEY` | Environment of the gateway process | agentgateway | Never in a config file (G15 blocks it) |
| Model-signing private key | Workstation only | The operator | Never in a repository |

## 10. Failure behaviour

| Failure | Effect |
| --- | --- |
| A producer is missing, crashes or times out | Its gate is `MISSING` or `tool_error`: blocks |
| Evidence is malformed (for example an unknown SARIF severity) | `MALFORMED`: blocks |
| A repository policy lacks a gate added by a later kit version | `NOT IN POLICY`: blocks until copied or disabled with a reason |
| An exception expires | The finding blocks again |
| aisec-guard is down or errors | agentgateway denies the tool result (`failClosed`); aisec-guard answers `PERMISSION_DENIED` on any internal error |
| A vendored rule cannot be parsed | Left out at import time and recorded in `SOURCE.json`; one bad rule never fails a scan in CI |
| The workstation runner is offline | Evaluation jobs wait; pull request gates are unaffected (GitHub-hosted) |
