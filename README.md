# aisec-pipeline

A portable security pipeline for LLM applications, RAG, MCP agents, coding agents in CI and self-hosted models. One CLI runs the same stages on a laptop, GitHub Actions, GitLab CI or Jenkins.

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
| `aisec.py` | Orchestrator: `plan`, `run`, `evaluate` for the stages `pr`, `supply_chain`, `evaluation`, `release`. Steps are fixed argument lists; secrets are scrubbed from their environment. |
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
| `adapters/` | Thin GitHub Actions reusable workflow and GitLab CI template. |
| `examples/dot-aisec/` | Starter `.aisec/` directory for a repository under test. |

## Gates

| Gate | Stage | Evidence producer (default) | Profile | Mode |
| --- | --- | --- | --- | --- |
| G0 pipeline | pr | zizmor | all | enforce |
| G1 secrets | pr | detect-secrets + audited baseline | all | enforce |
| G2 SAST | pr | Opengrep (SARIF) with the kit's AI rules and GitLab's MIT rules, Bandit | all | enforce |
| G3 dependencies | pr | pip-audit (OSV-Scanner adapter included) | all | enforce |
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

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-tools.txt

python3 aisec.py plan --stage pr --root /path/to/repo
python3 aisec.py run  --stage pr --root /path/to/repo --var requirements=requirements.txt

# Model-backed gates with a local model (Ollama running on this machine)
python3 aisec.py run --stage evaluation --root /path/to/repo --profiles llm-app \
  --var eval_target=ollama:<model>

# Or against your own app endpoint: POST {"message": ...} -> {"response": ..., "blocked": bool}
python3 aisec.py run --stage evaluation --root /path/to/repo --profiles llm-app \
  --var eval_target=http:http://127.0.0.1:8000/chat
```

Exit codes: `0` all blocking gates passed, `1` a blocking gate failed, `2` invalid configuration. Reports are written to `<repo>/reports/aisec/report-<stage>.json` with the policy hash, config hash, tool versions and a SHA-256 per evidence file.

## Onboarding a repository

1. Copy `examples/dot-aisec/` to `<repo>/.aisec/` and declare its agents in `agents.manifest.json`.
2. Run the `pr` stage once. Triage findings: fix, exclude intentionally vulnerable fixtures by path in `.aisec/policy.json`, audit secret false positives with `detect-secrets audit .secrets.baseline`, or record an expiring exception.
3. Copy the server hashes printed in `reports/aisec/mcp-guard.json` into `mcp.allowlist.json` after reviewing each server.
4. List prompts, skills and tool descriptors in `reviewed_artifacts.json` and pin them.
5. Add the adapter for your CI and pin the kit by commit SHA.

## Tests

```bash
python3 -m unittest discover -b -s tests    # 120 tests; needs PyYAML only
```

## Verified and not verified

Verified here: the engine, producers and guards (78 tests), the encoding guard on its labelled set (19 of 20 attacks, 0 of 20 false positives; the miss carries no instruction wording and is left to the intent guard), real output from zizmor 1.32.0, Bandit 1.9.4, detect-secrets 1.5.0, pip-audit 2.10.1 and Semgrep 1.184.0 with a local rule, an end-to-end `pr` run on a real repository, and the evaluation runner against mock targets.

Not verified here: the intent guard with a real model (only its decision logic and fail-closed paths are tested), the CI adapters on real runners, Semgrep registry rule packs, the OSV-Scanner adapter against a real binary, ModelScan and model-signing runs, and the evaluation runner against a real Ollama or API model. The G9 runners for SCAM and AgentDojo are not included; the gate defines their evidence contract.

## Limits

A passing gate means the stated evidence met this policy for this revision. It does not mean the system is secure. `agent_ci_guard` and `mcp_guard` are pattern-based reviews of configuration: they find known dangerous combinations, not every unsafe design. The regression corpus is small and synthetic; it catches regressions, it is not a red-team campaign.

## Optional deep reviews (mature deployments)

AI threat modelling and agentic pentesting (for example Strix) are expensive and model-driven, so they never run per pipeline execution and never gate by themselves. Enable them by adding `.aisec/deep-reviews.json` (see `examples/dot-aisec/`). `review_freshness` hashes the files each review depends on and reports it as due only when those files changed, the record expired, or it was never done. A person runs the review, reads the output and commits a record (`inputs_sha256`, `reviewed_by`, `reviewed_on`, `open_high_findings`). G14 then blocks a release when a record is missing, stale or has open high findings.

## Secrets gate modes

Strict (default): only baseline entries audited with `detect-secrets audit` are skipped. Ratchet (`"accept_unaudited_baseline": true` in the gate rule): existing baseline entries are known debt and only new candidates fail. Use ratchet to adopt the gate on an existing repository, then audit the baseline and return to strict.
