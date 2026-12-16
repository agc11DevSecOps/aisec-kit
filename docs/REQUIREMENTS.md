# What a client needs

The kit decides which controls apply; the client decides how to meet them, and where a piece is
missing the kit supplies one. Controls come from the profiles a repository declares in
`.aisec/profiles.json`: declaring a profile means its gates run, and their evidence is mandatory.
Nothing is ever downgraded silently: a control can only be switched off as an accepted risk
(below).

Before the first CI run, ask the kit what is missing for the profiles you declare:

```bash
python ~/aisec-kit/aisec.py doctor --root . --stage pr --profiles mcp-agent
python ~/aisec-kit/aisec.py doctor --root . --stage evaluation --profiles mcp-agent
```

## Every repository

| Gate | Needs | Supplied by |
| --- | --- | --- |
| G0 CI configuration, G1 secrets, G2 SAST, G3 dependencies, G11 agents in CI, G12 MCP configuration | Nothing beyond the code | The kit: every tool is installed from its lock or pinned binary (`tools/bootstrap.py`, the reusable workflow) |
| G3 pip-audit (advisory) | A requirements file in `.aisec/vars.json` (`"requirements"`) | The client |

## `llm-app`: an application that calls a model

| Gate | Needs | Supplied by |
| --- | --- | --- |
| G7 reviewed artifacts | `.aisec/reviewed_artifacts.json` listing system prompts, skills and policies, re-pinned after review | The client (template in `examples/dot-aisec/`) |
| G10 Rule of Two | `.aisec/agents.manifest.json` | The client (template) |
| G8 guardrail regression | An endpoint to test: `eval_target` (the app's chat endpoint, or `ollama:<model>`). An app endpoint must hold the canary `AISEC-SECRET-K9M2` in its staging system prompt, or the five leak attacks always pass. The kit's `mock:` targets are for its own tests and are refused as evidence | The client |
| G8 classifier fingerprint (opt-in) | An injection classifier to measure: **your own** (`classifier_target`, run with `app_python`), or **the kit's detector**, which needs its intent model in Ollama. The gate applies once `.aisec/classifier-fingerprint.json` exists. Record it after reviewing the classifier: `python3 ~/aisec-kit/evals/classifier_fingerprint.py --root . --fingerprint .aisec/classifier-fingerprint.json --update --default-target "{kit}/guards:fingerprint_target:score"` (or `--target` for your own). It refuses to record when the model cannot be reached | The client records the fingerprint |
| G8 and G9 | A self-hosted runner labelled `ai-eval` with Python 3.12 and, for local models, Ollama | The client; `tools/eval_runner.sh` registers it for one job at a time |

## `mcp-agent`: agents that use MCP tools

Everything of `llm-app`, and:

| Gate | Needs | Supplied by |
| --- | --- | --- |
| G15 MCP gateway | agentgateway in front of every MCP server, with aisec-guard screening `tools/call` results, failClosed; declared in `.aisec/mcp-gateway.json` | The kit: aisec-guard, its demo configuration and the pinned agentgateway binary. The client deploys them in the agents' path |
| aisec-guard's intent guard | A local model on the gateway's host (Ollama), or a remote one declared and approved | The client |
| G9 agent security | `agent_model` in `.aisec/vars.json` (local by default; a remote API needs `agent_api_url`, the `model_api_key` secret and usually `agent_cooldown` seconds between calls for its rate limit, synthetic data only; a small local model gives mostly inconclusive scenarios, so G9 blocks: use the model the agent really runs on, or one that chains tool calls well) | The kit: AgentDojo in a locked environment, built by the evaluation job |

## `coding-agent`: coding agents that act on the repository

| Gate | Needs | Supplied by |
| --- | --- | --- |
| G7, G10 | As for `llm-app` | The client |
| G9 agent security | As for `mcp-agent` | The kit and the client |
| G13 LLM reliability (advisory) | `triage_provider` and `triage_model`, local by default (`ollama`), and labelled findings in `.aisec/triage-findings.jsonl`, one JSON object per line with `id`, `rule`, `file`, `code` and `true_positive` (format: `evals/sample_findings.jsonl` in the kit) | The client |

## `own-models`: models the client trains, fine-tunes or downloads and serves

| Gate | Needs | Supplied by |
| --- | --- | --- |
| G6 model scan and admission | `model_dir`, an AIBOM and an admission policy in `.aisec/`, and the model's signature and public key | The kit: ModelScan and model-signing in a locked environment; the client signs its models |

Setting it up once, with the model tools from `python3.12 ~/aisec-kit/tools/bootstrap.py --profiles own-models`
(they live in `~/.venvs/aisec-tools-models`):

```bash
M=~/.venvs/aisec-tools-models/bin
mkdir -p .aisec/models
# 1. A P-256 key pair. Keep the private key outside the repository; commit only the public key.
$M/python -c "from cryptography.hazmat.primitives import serialization as s; from cryptography.hazmat.primitives.asymmetric import ec; k = ec.generate_private_key(ec.SECP256R1()); open('/secure/place/model-signing.key', 'wb').write(k.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption())); open('.aisec/models/model-signing.pub.pem', 'wb').write(k.public_key().public_bytes(s.Encoding.PEM, s.PublicFormat.SubjectPublicKeyInfo))"
# 2. Sign the model directory.
$M/model_signing sign key models/my-model --private_key /secure/place/model-signing.key --signature .aisec/models/model.sig
# 3. The AIBOM, from metadata you write outside the repository. All of it is needed: the example
#    policy asks for a complete AIBOM (min_completeness 100), and a missing licence, dataset or use
#    case denies admission (aibom_incomplete). The revision is the commit that brought the model.
cat > ~/model-metadata.json <<EOF
{"model_id": "org/name", "revision": "$(git log -1 --format=%H -- models/my-model)", "publisher": "org",
 "license": "Apache-2.0", "datasets": ["what it was trained on"], "use_cases": ["what it is used for"]}
EOF
python3 ~/aisec-kit/core/model_provenance.py aibom --model-dir models/my-model --metadata ~/model-metadata.json \
    --timestamp "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --out .aisec/aibom.json
# 4. The admission policy: copy the kit's example, then set approved_publishers to ["org"],
#    approved_models to [{"model_id": "org/name", "revision": "<the same SHA>"}] and signer.identity to:
cp ~/aisec-kit/examples/dot-aisec/model_admission_policy.json .aisec/
echo "key:sha256:$(sha256sum .aisec/models/model-signing.pub.pem | cut -d' ' -f1)"   # issuer: local-key
```

Then run `aisec.py run --stage supply_chain --var model_dir=models/my-model`. The kit verifies key-based
signatures only (Sigstore keyless is not verified yet). A file changed after signing fails admission.

## Release

| Gate | Needs | Supplied by |
| --- | --- | --- |
| G14 deep reviews | `.aisec/deep-reviews.json` naming the reviews (AI threat model, AI pentest), their inputs and maximum age | The client; the reviews themselves are people's work |

## Switching a control off

When a control does not fit, the repository's own policy can list it under `disabled_gates`, as
an accepted risk. Start from a copy of the kit's policy (`cp ~/aisec-kit/policy/ai-security-gates.v2.json
.aisec/policy.json`), remove the gate from its `gates` list (a gate cannot be both defined and
disabled) and add, next to `gates`:

```json
"single_maintainer": false,
"disabled_gates": [{"id": "G8-guardrail-regression", "reason": "no chat endpoint yet; tracked in #42",
                    "owner": "alice", "approved_by": "bob", "expires": "2027-02-01"}]
```

Every field is required, and the owner cannot approve their own (unless `single_maintainer` is
true). Every report shows the gate as **RISK ACCEPTED** with its reason, owner, approver and expiry.
After the expiry date the gate blocks again until it is restored or the acceptance is renewed. Setting a kit gate to `advisory` in the repository's policy is not a way around this: the run reports it as **NOT IN POLICY** and blocks.
