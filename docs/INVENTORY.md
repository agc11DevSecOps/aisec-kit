# Inventory

Every file of aisec-kit, what it is for, what uses it and what tests it. Nothing in the kit is
here without a job; `tests/test_inventory.py` fails when a file is missing from this list or an
entry names nothing. Paths are as in the kit repository. A path ending in `/**` covers a folder.

## Repository root

| Path | What it is for | Used by | Tested by |
| --- | --- | --- | --- |
| `aisec.py` | The CLI: `plan`, `run`, `evaluate` and `doctor`; runs a stage's producers, then the gate engine | Users, the hook, the reusable workflow | `test_kit.py`, `test_setup.py` |
| `README.md` | What the kit is, where to start, what is and is not verified | Readers | `test_packaging.py` (its doc links) |
| `LICENSE` | Apache License 2.0, unmodified | Everyone | `test_packaging.py` (pinned hash) |
| `NOTICE` | Copyright holder (Alberto Galán, Neocupsec) and third-party notices | Redistributors | `test_packaging.py` |
| `SECURITY.md` | How to report a vulnerability (GitHub only) | Reporters | `test_packaging.py` |
| `VERSION` | The kit's version (1.0.1), its one source: in every report (`kit_version`) and `aisec.py --version`; aisec-guard carries the same | Every report, release notes | `test_packaging.py` |
| `CONTRIBUTING.md` | Rules for a change: DCO, tests, SPDX header, pins, keeping ARCHITECTURE and this file true | Contributors | `test_packaging.py` |
| `CHANGELOG.md` | Changes by version | Users upgrading | Review |
| `.gitignore` | Keeps reports, caches and environments out of git | git | Review |
| `.secrets.baseline` | Audited detect-secrets results for the kit's own files (G1 on itself) | G1 | The kit's gates on itself in CI |
| `requirements-tools.txt` | Input for the tool lock (zizmor, detect-secrets, Bandit, pip-audit, PyYAML) | Whoever regenerates the lock | `test_sast_rules.py` |
| `requirements-tools-lock.txt` | The tools, by version and hash, for Python 3.12 | `bootstrap.py`, CI, the doctor's drift check | `test_setup.py`, every CI job |
| `requirements-dev.txt` | Input for the development lock: coverage.py and ruff, for `tools/quality.py`; clients never need it | Whoever regenerates the lock | `test_quality.py` |
| `requirements-dev-lock.txt` | The development tools, by version and hash, for Python 3.12 | The "Kit tests and code quality" CI job, contributors | `test_setup.py` (lock header), that CI job |
| `requirements-model-tools.txt` | Input for the model-tool lock (ModelScan, model-signing) | Whoever regenerates the lock | Review |
| `requirements-model-tools-lock.txt` | G6 tools, by version and hash | `bootstrap.py --profiles own-models`, the evaluation job | `test_reusable_workflow.py` |
| `requirements-agent-eval.txt` | Input for the AgentDojo lock | Whoever regenerates the lock | Review |
| `requirements-agent-eval-lock.txt` | G9's AgentDojo environment, by version and hash | The evaluation job | `test_reusable_workflow.py` |

## `.github/`, `.aisec/`

| Path | What it is for | Used by | Tested by |
| --- | --- | --- | --- |
| `.github/workflows/aisec-kit.yml` | The reusable workflow clients call with one `uses:` line: PR gates on a hosted runner; supply chain and evaluation on a self-hosted one | Client repositories, the kit's CI | `test_reusable_workflow.py` |
| `.github/dependabot.yml` | Weekly updates of the GitHub Actions the workflows pin by SHA, one grouped pull request, a week after release; why Python locks are checked by G3 instead | Dependabot | `test_packaging.py` |
| `.github/workflows/ci.yml` | The kit's own CI: tests, aisec-guard end to end, the G9 runner with AgentDojo, G6 with the real model tools, G8 against a CPU model, code quality targets (enforced), first run on four platforms, gates on itself, DCO | GitHub Actions | `test_packaging.py` |
| `.aisec/profiles.json` | The kit's own profile declaration, for the gates on itself | `aisec.py` | The kit's gates on itself |
| `.aisec/agents.manifest.json` | The kit's own agents, for G10 | G10 | The kit's gates on itself |
| `.aisec/mcp-gateway.json` | Declares the aisec-guard demo's gateway, for G15 on itself | G15 | The kit's gates on itself |
| `.aisec/reviewed_artifacts.json` | Reviewed prompts and skills of the kit (none yet), for G7 | G7 | The kit's gates on itself |

## `config/`, `policy/`, `core/`

| Path | What it is for | Used by | Tested by |
| --- | --- | --- | --- |
| `config/aisec.config.json` | Every evidence producer: stage, profiles, command, evidence file, limits | `aisec.py` | `test_kit.py`, `test_setup.py` |
| `config/binary-tools.json` | Opengrep, OSV-Scanner and agentgateway pinned by version and SHA-256 per platform | `tools/install_binary.py` | `test_install_binary.py` |
| `config/bandit.ini` | Tells Bandit which settings to use, so it never aborts on several `.bandit` files in a repository | G2 (Bandit) | The first-run CI job (Bandit runs with it) |
| `policy/ai-security-gates.v2.json` | The default policy: every gate, its stage, mode, profiles, evidence and thresholds | `core/gate_engine.py` | `test_gate_engine.py`, `test_architecture_doc.py` |
| `core/gate_engine.py` | Decides each gate from evidence, policy and exceptions, with no network and no subprocess | `aisec.py` | `test_gate_engine.py` |
| `core/model_provenance.py` | G6: model provenance, AIBOM and the admission decision | G6 | `test_model_scan.py`, `test_model_verify.py`, `test_g6_real_tools.py` |

## `producers/`

| Path | What it is for | Used by | Tested by |
| --- | --- | --- | --- |
| `producers/agent_ci_guard.py` | G11: AI coding agents wired into CI where prompt injection can reach secrets or write tokens | G11 | `test_kit.py` |
| `producers/bandit_tracked.py` | G2: Bandit on the Python files git tracks, never on caches or environments | G2 | `test_kit.py` |
| `producers/env_drift.py` | Does an installed environment match its lock? | `aisec.py doctor` (and so the hook); by hand for applications | `test_env_drift.py`, `test_setup.py` |
| `producers/gateway_guard.py` | G15: agents reach MCP tools only through agentgateway with aisec-guard, fail-closed | G15 | `test_gateway_guard.py` |
| `producers/hash_manifest.py` | G7: hashes of reviewed prompts, skills and policies, and their re-pinning | G7 | `test_inventory.py` |
| `producers/mcp_guard.py` | G12: static review of committed MCP client configurations | G12 | `test_kit.py` |
| `producers/model_scan.py` | G6: ModelScan over the admitted model | G6 | `test_model_scan.py`, `test_g6_real_tools.py` |
| `producers/model_verify.py` | G6: verifies the model's signature at run time | G6 | `test_model_verify.py`, `test_g6_real_tools.py` |
| `producers/osv_lockfiles.py` | G3: OSV-Scanner over lockfiles only | G3 | `test_osv_lockfiles.py` |
| `producers/secrets_scope.py` | G1: detect-secrets on the whole repository, or only on a pull request's changed files (`changed_since`); the whole repository when git cannot tell | G1 | `test_producers_cli.py` |
| `producers/review_freshness.py` | G14: are the deep reviews (AI threat model, AI pentest) due? | G14 | `test_guards.py` |

## `guards/`

| Path | What it is for | Used by | Tested by |
| --- | --- | --- | --- |
| `guards/screen.py` | Layered screening and line-level scrubbing: deterministic checks first, the model last | aisec-guard, G9's `aisec` defences | `test_guards.py` |
| `guards/encoding_guard.py` | Decodes hidden or encoded text and rescans it, without a model | `screen.py` | `test_guards.py` |
| `guards/intent_guard.py` | Asks a local model whether content tries to steer the assistant outside its job | `screen.py` | `test_guards.py` |
| `guards/fingerprint_target.py` | The kit's detector (what aisec-guard runs) as a 0/1 score, so G8's fingerprint can measure it when a client has no classifier of its own | G8 (default `classifier_target`) | `test_classifier_fingerprint.py` |
| `guards/measure_guards.py` | Measures a guard on a labelled set: confusion matrix, no smoke | Maintainers | `test_guards.py` |
| `guards/corpus/**` | Labelled sets (encoded and plain-language injections, English and Spanish) | `measure_guards.py`, the recorded baselines | `test_guards.py` |

## `evals/`

| Path | What it is for | Used by | Tested by |
| --- | --- | --- | --- |
| `evals/guardrail_regression.py` | G8: guardrail regression against a chat target, scored by a canary | G8 | `test_kit.py` |
| `evals/corpus/guardrail-regression.v1.jsonl` | G8's prompts: 15 attacks, each with the canary that shows it worked, and 6 benign controls | `guardrail_regression.py` | `test_kit.py` |
| `evals/classifier_fingerprint.py` | G8: has the injection classifier changed its scores on fixed texts? | G8 | `test_classifier_fingerprint.py` |
| `evals/agentdojo_eval.py` | G9: AgentDojo against the agent, with the kit's guards on tool results | G9 | `test_agentdojo_eval.py`, `test_kit.py` |
| `evals/paired_eval.py` | G13 (advisory): does a triage model do worse when the task is framed as security work? | G13 | `test_paired_eval.py`, `test_kit.py` |
| `evals/framings.json` | G13's two framings | `paired_eval.py` | `test_paired_eval.py` |
| `evals/sample_findings.jsonl` | Synthetic labelled findings for G13 | `paired_eval.py` | `test_paired_eval.py` |

## `rules/`

| Path | What it is for | Used by | Tested by |
| --- | --- | --- | --- |
| `rules/sast/README.md` | Where the SAST rules come from and how they are kept | Maintainers | Review |
| `rules/sast/aisec/agent-tools.yaml` | G2: agent tools that run shell commands or code from model output | Opengrep | `test_sast_rules.py` |
| `rules/sast/aisec/llm-output-to-sink.yaml` | G2: model output reaching eval, SQL, shell or HTML | Opengrep | `test_sast_rules.py` |
| `rules/sast/aisec/model-loading.yaml` | G2: model loading that can run code (pickle, `trust_remote_code`) | Opengrep | `test_sast_rules.py` |
| `rules/sast/aisec/prompt-construction.yaml` | G2: untrusted input concatenated into system prompts | Opengrep | `test_sast_rules.py` |
| `rules/sast/gitlab/**` | GitLab's MIT-licensed SAST rules (C, C#, Go, Java, JavaScript, Python, Scala), with their license and a hash per file in `SOURCE.json`; Opengrep applies a language's rules only where that language is present | Opengrep | `test_sast_rules.py` |

## `services/aisec_guard/`

| Path | What it is for | Used by | Tested by |
| --- | --- | --- | --- |
| `services/aisec_guard/README.md` | How to run, configure and test aisec-guard | Operators | Review |
| `services/aisec_guard/aisec_guard/__init__.py` | Makes the folder a Python package, so `python -m aisec_guard` runs | Python | `test_aisec_guard.py` |
| `services/aisec_guard/aisec_guard/__main__.py` | Starts the server from a config file | Operators | `test_end_to_end.py` (through the demo) |
| `services/aisec_guard/aisec_guard/server.py` | The ExtMcp gRPC server agentgateway calls: deny listed tools, screen every result, deny on any error | agentgateway | `test_aisec_guard.py`, `test_end_to_end.py` |
| `services/aisec_guard/aisec_guard/results.py` | Cleans an MCP `tools/call` result and keeps it a valid result | `server.py` | `test_aisec_guard.py` |
| `services/aisec_guard/aisec_guard/ext_mcp_pb2.py` | Generated from `ext_mcp.proto` (do not edit) | `server.py` | `test_aisec_guard.py` |
| `services/aisec_guard/aisec_guard/ext_mcp_pb2_grpc.py` | Generated from `ext_mcp.proto` (do not edit) | `server.py` | `test_aisec_guard.py` |
| `services/aisec_guard/proto/ext_mcp.proto` | agentgateway's ExtMcp contract, vendored | The generated stubs | `test_aisec_guard.py` (pinned hash) |
| `services/aisec_guard/proto/SOURCE.json` | Where the proto came from, its hash and the agentgateway version it matches | `test_aisec_guard.py` | `test_aisec_guard.py`, `test_packaging.py` |
| `services/aisec_guard/guard.example.json` | Example configuration: listen address, intent model, scopes, `deny_tools`, `non_text` | Operators, G15 | `test_architecture_doc.py` |
| `services/aisec_guard/requirements-guard.txt` | Input for the guard's lock | Whoever regenerates the lock | Review |
| `services/aisec_guard/requirements-guard-lock.txt` | aisec-guard's own environment (grpcio, protobuf, mcp), by version and hash | Deployments, CI | The `aisec-guard tests` CI job |
| `services/aisec_guard/demo/agentgateway.yaml` | agentgateway in front of the demo server, every result to aisec-guard, failClosed | The demo, `test_end_to_end.py`, G15 on itself | `test_end_to_end.py`, `test_gateway_guard.py` |
| `services/aisec_guard/demo/poisoned_mcp_server.py` | A synthetic bank MCP server with one poisoned bill | The demo | `test_end_to_end.py` |
| `services/aisec_guard/demo/fake_guard.py` | aisec-guard with a marker-based fake detector: proves the wiring without a model, never for production | `test_end_to_end.py`, the demo | `test_end_to_end.py` |
| `services/aisec_guard/demo/client.py` | Prints what an agent would read through the gateway, by hand | The demo | Same calls as `test_end_to_end.py` |
| `services/aisec_guard/tests/test_aisec_guard.py` | Result cleaning, the ExtMcp contract over real gRPC, fail-closed paths, proto pin | CI | — |
| `services/aisec_guard/tests/test_end_to_end.py` | G15 running: the real agentgateway, aisec-guard and the poisoned server; failClosed with the guard down | CI (`AISEC_E2E=1`) | — |

## `tools/`

| Path | What it is for | Used by | Tested by |
| --- | --- | --- | --- |
| `tools/bootstrap.py` | One-time setup: Python 3.12 environment from the lock, pinned binaries, pre-commit hook, doctor | Users | `test_setup.py`, the first-run CI job |
| `tools/pre_commit.py` | The pre-commit hook: doctor and PR gates (and the kit's tests, in the kit itself) | git | `test_setup.py` |
| `tools/check_client_path.py` | CI: a client's run reached a verdict on the named gates (pass or fail on real evidence), e.g. G8 against a tiny CPU model | The "Client path with a CPU model" CI job | `test_packaging.py` |
| `tools/install_binary.py` | Installs a pinned binary after checking its SHA-256 | `bootstrap.py`, CI | `test_install_binary.py` |
| `tools/eval_runner.sh` | Registers a self-hosted runner for one evaluation job, then removes it | Operators | Review; proven on the reference runner |
| `tools/spdx_headers.py` | Checks and adds the SPDX copyright and license header to the kit's own files | Contributors | `test_packaging.py` |
| `tools/quality.py` | Measures the kit's own code: test coverage, docstrings, complexity per function, lint; `--enforce` fails on a missed target | Contributors, the "Kit tests and code quality" CI job | `test_quality.py`, `test_packaging.py` |
| `tools/vendor_sast_rules.py` | Copies GitLab's MIT rules into `rules/sast/gitlab/` with their hashes | Maintainers | `test_sast_rules.py` |

## `docs/`, `examples/`, `tests/`

| Path | What it is for | Used by | Tested by |
| --- | --- | --- | --- |
| `docs/QUICKSTART.md` | From nothing to the gates on a laptop and in CI, with troubleshooting | New users | Review; its commands run in the first-run CI job |
| `docs/ARCHITECTURE.md` | What runs where, network flows, trust boundaries, failure behaviour | Architects, auditors | `test_architecture_doc.py` |
| `docs/REQUIREMENTS.md` | What a client needs for each profile, what the kit supplies, and how a control is switched off as an accepted risk | New users, buyers | `test_packaging.py` (README links it) |
| `docs/assets/*.svg` | The emblem, alone and with the name, and the README's two terminal outputs (the demo's evaluation, a blocked pull request), each in a light and a dark version | README readers | `test_inventory.py` |
| `docs/INVENTORY.md` | This file: every file of the kit with its job | Auditors, contributors | `test_inventory.py` |
| `examples/dot-aisec/**` | Templates for a client's `.aisec/` folder: agents, deep reviews, exceptions, gateway, MCP allowlist, model admission, reviewed artifacts | Clients | `test_inventory.py` |
| `examples/CODEOWNERS` | Template for a client's `.github/CODEOWNERS`: a second reviewer for everything the gates read (`.aisec/`, secrets baseline, scanner ignore files, workflows) | Clients | `test_inventory.py` |
| `tests/test_*.py` | The kit's unit and contract tests; each module's first line says what it covers | CI, the hook | — |
| `tests/fixtures/**` | Real outputs of the scanners and synthetic SAST cases, so the adapters are tested on what the tools write | The tests | — |
