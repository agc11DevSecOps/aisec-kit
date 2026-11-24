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
