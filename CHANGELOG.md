# Changelog

## 1.0.1 (2026-12-16)

- Found in the second end-to-end session (14 and 16 December):
  - A step that fail-fast does not run (`not_run`) removes whatever an earlier run left at its evidence path, as a skipped step already did. Its gate judged that old evidence as this run's: in the session, a guardrail regression that never ran showed PASS.
  - docs/REQUIREMENTS.md: the own-models walkthrough ended in `deny` when followed as written. Its metadata lacked licence, datasets and use cases, which the example policy requires (a complete AIBOM), and it did not say to put your publisher and model in the policy.
  - docs/QUICKSTART.md: an example release job for G14, which the README asked for and never showed.
  - The doctor's fix for a missing AgentDojo passes `agent_python` with `--var`, instead of writing a path on this machine into `.aisec/vars.json`.
  - Quick start: the evaluation runner install uses actions/runner 2.339.0 (SHA-256 from its release page).
  - G13: with no recall gap, `paired-eval.json` names no worse framing (it named the first framing).
  - A stage where no gate applies (wrong `--root`, or no profile declared) now says nothing was checked, instead of an empty table under "all blocking gates passed". The exit code stays 0.
  - G9's agent-eval lock no longer installs orjson 3.13.0 (PYSEC-2026-4406 and the other December 2026 orjson advisories, no upstream fix): langsmith 0.17.0 and langgraph-sdk 0.4.17 moved to the meteorjson fork, and deepdiff 9.3.0 no longer pulls cachebox. Only those packages changed.
  - README limits: G9's reachable-goal check can fail on one goal in one run with an API model, and the gate then blocks with no attack succeeding.
  - README limits: the intent guard with a small local model sometimes withholds clean how-to documentation, and after cutting an injected line often withholds the whole page (fails closed).
  - aisec-guard: agentgateway waits 10 seconds for the guard by default, shorter than the guard needs with a real model to clean a suspicious result (17 to 39 seconds with qwen3:8b), so such results were denied instead of cleaned. The README explains `requestTimeout` and the demo config sets it.
  - Quick start: the `secrets: model_api_key:` lines a remote model API needs in the calling workflow, and the repository secret behind them (the third CI evaluation of the demo stopped there).
  - README limits: the kit's classifier fingerprint can block with nothing changed (a benign question flipped in 3 of 7 runs, two of them in CI); record it only once every case scores the same over a few runs. Scoring each case several times is planned for 1.1.
- Found in the end-to-end session:
  - G3 reports N/A, not PASS, when the repository has no dependency manifest or lockfile at all: it had nothing to audit.
  - README step 4 says what a single maintainer can do, since GitHub does not let anyone approve their own pull request.
- Found in the end-to-end session, on a planted vulnerability:
  - G2: the kit's own AI rules (`rules/sast/aisec/`: LLM output to code execution or SQL, dangerous agent tools, unsafe model loading, user input in the system prompt) never blocked. Their results reached the gate as MEDIUM, under its HIGH threshold: the rules declared no `security-severity`, Opengrep puts the level on the rule rather than on each result, and the engine read only the result. The engine now falls back to the rule's `defaultConfiguration.level`, as SARIF 2.1.0 says, and every AI rule declares its `security-severity`.
- Found by a fifth, verification-only audit:
  - G11 judges a local reusable workflow with the caller's workflow-level permissions when neither job declares its own; it reported a read-only caller as holding a write token.
  - Reports name each step's evidence path, not `{evidence_dir}/…`.
  - README: the doctor checks that files and variables exist, not what they contain; the tools are installed before it runs; the exact pinned-hash shapes G1 does not report; `secrets: inherit` needs auditing once in the secrets baseline.
  - Internal phase names removed from tests and from a corpus note (the G8 corpus hash in the policy follows).
- Found by a fourth independent audit, from ordinary pull-request content:
  - G11 follows a job-level local reusable workflow (`uses: ./.github/workflows/x.yml`) and judges its agent steps with the caller's trigger and token: an `issue_comment` caller and a `workflow_call` callee passed every gate.
  - G11 reads the repository scripts a step runs (`./scripts/triage.sh`, `bash ci/x.sh`, `python tools/x.py`), including agents started from Python or JavaScript (`subprocess.run(["claude", "-p", …])`, `os.system(…)`, `execSync(…)`): an agent started from a script was not seen.
  - G12: every package `npx -p` installs must be exact; only the first was checked.
  - README "limits" says what G11 sees and does not see, and that G1 does not report a hex value in the shape of a pinned hash.
- Found by a third independent audit, from ordinary pull-request content:
  - G1: a hash appended to a line (`# "version": "<40 hex>"`) hid a real secret on the same line, because detect-secrets' `--exclude-lines` drops the whole line. Pinned hashes are now dropped one candidate at a time, only when the candidate's own value is the hash.
  - G0 and G11 read local composite actions: zizmor audits `action.yml` files as well as workflows, and G11 follows `uses: ./path` into the action's steps (three levels deep). A workflow calling `./.github/actions/x` that runs an agent on issue text passed both gates.
  - G11 also finds agents started with `npm exec`, `npm x`, `bun x` and `pnpm exec`, by a path (`./node_modules/.bin/claude`), or with a single-quoted prompt.
  - G12: an MCP server in a container referenced by tag (`:latest`) is HIGH and blocks, like an unpinned package; a tag can be pushed again after the review.
  - G3: an `osv_exclude` that leaves nothing to audit is refused by what it matches (`?*`, `[!.]*` too), not by how it is spelt.
- Fail-open paths closed (second independent audit, attacking the kit from a pull request):
  - A step that is skipped (a variable not set, no file it applies to) removes whatever sits at its evidence path. A report committed to the repository, or left by an earlier run, was judged as if this run had produced it.
  - `.aisec/vars.json` cannot set the built-in variables (`evidence_dir`, `kit`, `python`, `root`, `today`): pointing `evidence_dir` at committed fake reports let a pull request choose its verdict. An operator can still pass `--var`.
  - `--profiles " "` (or `","`) is a configuration error; it declared no profile and switched every profile gate off.
  - Self-approval compares names without case, spaces or a leading `@`: "alice" approving "Alice" was taken as a second person.
  - A self-approved `disabled_gates` entry needs `approved_on` and lasts at most 30 days, like a self-approved exception; it had no limit.
  - `--exceptions` naming a file that does not exist is a configuration error, not a run with no exceptions.
  - G3: `osv_exclude` patterns that leave nothing to audit (`*`) are refused.
- Detection gaps closed:
  - G11 finds agents started through a package runner (`npx @anthropic-ai/claude-code`, `pnpm dlx @google/gemini-cli`, `uvx --from aider-chat`), the way their own docs show them in CI.
  - G12 and G15 read Gemini CLI and Qwen Code (`.gemini/settings.json`, `.qwen/settings.json`) and Cline (`cline_mcp_settings.json`) configs; judge the launcher behind `cmd /c`, `bash -c` and `env`; take `serverUrl` and `httpUrl` as the endpoint; and flag credentials written into a server's arguments.
  - G3 reads requirements files in a `requirements/` folder and `setup.py`/`setup.cfg` with `install_requires`, and reports `pom.xml`, Gradle builds without `gradle.lockfile` and conda `environment.yml` as manifests it cannot audit offline, instead of passing them.
- The release-stage review freshness (G14) uses `--today` like every other date check.
- The doctor names `.aisec/mcp-gateway.json` when the mcp-agent profile needs it for G15.
- README and QUICKSTART: protect what the gates read. A pull request is judged with its own `.aisec/`, secrets baseline and scanner ignore files, so they need a second reviewer: `examples/CODEOWNERS` and "Require review from Code Owners". Inline suppressions (`# nosec`, `nosemgrep`, `pragma: allowlist secret`) are named as part of that review. A report of every change to these files in the pull request is planned for 1.1.
- Documentation, from the same audit: the quick start copies only the example files a profile uses (each turns on what it describes) and shows the G7 entry format; G3 needs a lockfile for Python projects, and how to exclude fixtures; the evaluation counts 15 attacks and 6 ordinary questions, not 21 attacks; an app endpoint needs the G8 canary in its staging system prompt; the classifier fingerprint is opt-in and how to record it; how to sign a model, build its AIBOM and pin the signer for G6 (the example admission policy now uses the key-based signer the kit verifies); the G13 findings format; the release stage runs in the client's release job for now; the workflow snippets can start the evaluation by hand; offline OSV in troubleshooting; complete aisec-guard demo steps.
- Fail-open paths closed (found by an independent end-to-end audit):
  - G8 refuses the kit's offline `mock:` targets as evidence (`oracle:mock-target`, CRITICAL).
  - The classifier fingerprint and `guards/measure_guards.py` stop when the model cannot be reached, instead of recording every text as flagged (score 1.0).
  - `--profiles` (and the workflow's `profiles` input) is checked like `profiles.json`: a misspelt profile is a configuration error, not every gate of that profile silently gone.
  - G7 fails on a reviewed artifact that does not exist, and `hash_manifest.py --update` refuses to pin one.
  - A self-approved exception with `approved_on` in the future is refused (it stretched the 30-day limit).
- Malformed `.aisec/profiles.json`, `vars.json` or exceptions, and a `--root` that does not exist, are configuration errors (exit 2), not tracebacks with exit 1.
- `bootstrap.py --profiles own-models` installs the model tools in their own environment (`<venv>-models`), as CI does: their lock pins a `rich` the tools lock does not, and one shared environment broke the doctor and the hook. The kit finds that environment by name.
- `aisec.py doctor` names, before a run blocks on them: the `.aisec/` files a declared profile's gates read (G7, G10), and AgentDojo for G9 in `agent_python`. Its fixes give absolute paths, so they work from any folder.
- Reports: suppressed findings carry their reason, owner, approver and expiry, and the summary lists them; advisory results that do not block say so; the kit producers' own notes (such as `secrets_scope` falling back to a full scan) appear in the run's output and report; the step's tool name is no longer an unsubstituted placeholder.
- The README and QUICKSTART workflow snippets no longer trip G1: the comment that sat after `kit_ref:` moved to its own line (G1 accepts a pinned SHA only alone on its line, so nothing can hide after it).
- `aisec.py --help` documents every command and option, including `evaluate` and what an explicit `--policy` skips; `plan` shows full commands. Internal phase names left in shipped files are gone.
- GitLab CI and Jenkins are no longer presented as supported: neither has been proven on a real runner. Both are planned for 1.1.
- Security: a repository's policy could set an enforcing kit gate to `advisory` and stop it blocking, with no reason or approver on record. Such a gate now blocks as NOT IN POLICY; relaxing a kit gate goes through `disabled_gates`, as an accepted risk with an owner, an approver and an expiry.
- Security: filelock 4.3.0 in the tool and agent-evaluation locks (#1). It closes 30 advisories about locks shared between processes or users on one machine; CI runners are single-use, so the kit's own exposure was low.
- README: emblem, badges, real output and diagrams; reorganised like the open-source tools around it: why, a three-step quick start (the workflow alone already runs six gates), how it works and what runs when, profiles, gates, tuning without hiding anything, running it locally, documentation, and what is verified.
- QUICKSTART: an evaluation job that waits for a runner, why, and how to continue or cancel it; Ollama on the evaluation host with `OLLAMA_NO_CLOUD=1`.
- The pre-commit hook ran the gates with `--policy`, which skips the check of the repository's policy against the kit's: a commit with a dropped or relaxed kit gate passed the hook and was then blocked in CI. The hook now runs the same command as CI.
- `aisec.py doctor` said "ready" for a stage whose declared profile needs a variable that is not set (`eval_target` for G8, `agent_model` for G9), and the run then blocked with MISSING. It now lists that variable as missing, with the fix.
- QUICKSTART and REQUIREMENTS: the hook does not run the kit's tests in a client repository; `profiles.json` and `vars.json` are files to create; the examples in `.aisec/` must be edited; `disabled_gates` goes into a copy of the kit's policy with the gate removed from `gates`; commands name the kit's path.
- Reports: Bandit's version was recorded as the Python version line it prints second; the line naming the tool now wins.
- QUICKSTART and ARCHITECTURE: the kit is public, so the CI example needs no token and uses the real repository and SHA; a private copy of the kit keeps its two extra steps as a note. Step 2 now says where to get the kit.
- README: the examples in `.aisec/` pass as they are, so the quick start says to replace the example agent and to pin your prompts, with the command.
- Branches: changes go to `develop` first, where a push gets the full CI run (the four operating systems, the CPU client path, G6); `main` receives `develop` when it is proven. Dependabot targets `develop`.
- CI: the CPU client-path job runs Ollama with its cloud features off, and its step and summary say that G8 blocking the tiny model is the expected result.

## 1.0.0 (2026-12-05)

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

### Hardening before the release

Run on nine public LLM, agent and MCP repositories (crewAI, pydantic-ai, fastmcp,
openai-agents-python, langgraph, the MCP Python SDK and reference servers, vanna, simonw/llm), and
reviewed line by line. What changed:

- **The report says which kit judged a run:** `"kit": "aisec-kit"` and `"kit_version"` in every
  report, the version in the summary heading, `aisec.py --version`. One source: the `VERSION` file.
  *If you parse reports:* the `kit` field said `aisec-pipeline` before.
- **G1 at three depths, as secret scanning is usually run:** a pull request scans only the files it
  changes (seconds, and it blocks); a push to main and a weekly schedule scan the whole repository
  with a longer limit (`full_scan_job_minutes`); the first full picture is taken once on your
  machine, with no limit. When git cannot tell what changed, G1 scans everything: it never passes
  silently. Before, a full scan of a large repository (640 MB of documentation) timed out and
  blocked every pull request.
- **G1 on an existing repository:** docs/QUICKSTART.md shows how to start in ratchet mode, so the
  candidates already there (16 to almost 9,000 per repository measured, almost all placeholders and
  checksums) do not block, and a new secret does.
- **G2 Bandit never crashes:** when Bandit cannot write a report for a file (Bandit 1.9 fails on an
  unpaired surrogate), the file is isolated and listed and the rest is judged. Files Bandit cannot
  parse (templates with `{{ }}`) are listed on the gate, not skipped silently; Opengrep and G1
  still read them. The evidence keeps locations, not copies of your code: 72 MB became 30 MB on
  the largest repository.
- **Bandit's threshold stays at HIGH**, now on data: 21 findings in nine repositories, all worth a
  look; MEDIUM would add over 200, mostly noise.
- **Dates in UTC:** exceptions, disabled gates and review freshness expire at the same moment on a
  laptop and on a CI runner.
- **A step's time limit can be a variable** (for example `secrets_timeout`); an invalid one is a
  configuration error before anything runs.
- **Tested with the real tools:** G6 signs a model with model-signing, changes a byte, tries
  another key and scans a pickle that would run a command, with ModelScan; a CI job runs the
  evaluation stage (G8) against a small model on CPU, the path of a client without a GPU.
- **The kit's own code:** no function above complexity 15, every public function documented,
  test coverage above 85%, ruff at zero. CI keeps all four (`tools/quality.py --enforce`).
