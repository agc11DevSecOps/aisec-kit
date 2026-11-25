# Changelog

## 1.0.0 (unreleased)

First release as a product. Security gates for AI applications, agents and models, run from a
single policy with file evidence, fail-closed, local by default:

- **Every pull request:** G0 CI configuration (zizmor), G1 secrets (detect-secrets), G2 SAST
  (Opengrep with the kit's AI rules and GitLab's MIT rules, Bandit), G3 dependencies (OSV-Scanner,
  pip-audit), G7 reviewed prompts and skills, G10 Rule of Two, G11 agents in CI, G12 MCP
  configuration, G15 MCP gateway with aisec-guard.
- **Supply chain and evaluation, on a self-hosted runner:** G6 model admission, G8 guardrail
  regression and RAG poisoning, G9 agent security (AgentDojo); G13 and G14 advisory or opt-in.
- **Reusable GitHub workflow** pinned by commit SHA; ephemeral runner script; aisec-guard, an
  ExtMcp policy server for agentgateway.
- A repository's own policy cannot silently drop gates added by later kit versions.
- **First run:** `tools/bootstrap.py` builds the tool environment from the hash-locked requirements
  with Python 3.12, installs the pinned binaries and the pre-commit hook; `aisec.py doctor` names
  a wrong Python or a missing tool with its fix before any gate runs. docs/QUICKSTART.md covers
  setup, CI and troubleshooting.
- **Evaluation in the reusable workflow:** the self-hosted job runs `supply_chain` (G6) and
  `evaluation` (G8, G9) in environments built from their locks; G9 has a step of its own
  (AgentDojo, agent local by default); an optional `model_api_key` secret for a remote API.
- **G15 end to end in CI:** the pinned agentgateway, aisec-guard and a poisoned MCP server; with
  aisec-guard stopped, the gateway denies (failClosed).
- **G13 local by default:** Ollama or any OpenAI-compatible endpoint; remote APIs read the kit's
  `AISEC_API_KEY`. Its output is in English.
- **The doctor checks the tool environment against its lock** (producers/env_drift.py).
- **A disabled gate is an accepted risk:** `disabled_gates` entries need a reason, an owner, a
  different approver and an expiry; every report shows them as RISK ACCEPTED, and they block
  again once expired.
- **G8's fingerprint measures the kit's own detector** when a client has no classifier, so a
  client of the `llm-app` or `mcp-agent` profile is never blocked by evidence it cannot produce.
- **docs/REQUIREMENTS.md:** what each profile needs and what the kit supplies.
- **docs/INVENTORY.md:** every file, what it is for, what uses it and what tests it, kept true by a test.
