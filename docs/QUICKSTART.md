# Quick start

From nothing to the PR gates running on a laptop and in GitHub Actions. Every step
ends with a check, so a problem shows up where it happens, not three steps later as
an "evidence file not found".

## 1. What you need

| Requirement | Why | Check |
| --- | --- | --- |
| Linux x86_64 or arm64 (WSL2 on Windows), or macOS (Apple silicon or Intel) | The pinned binaries (Opengrep, OSV-Scanner) exist for these; the kit's CI proves each one on every push (docs/ARCHITECTURE.md, section 4) | `uname -sm` |
| **Python 3.12** | Every `requirements-*-lock.txt` is compiled for 3.12, as in CI | `python3.12 --version` |
| `python3.12-venv` | To create the tool environment | `python3.12 -m venv --help` |
| git, network access to PyPI and GitHub Releases | Installs are hash-pinned downloads | `git --version` |

Ubuntu 22.04 ships Python 3.10 as `python3`. That is not enough: the lock files pin
versions that need 3.11 or later, and pip on 3.10 reports them as "No matching
distribution". Install 3.12 next to it (`sudo apt install python3.12 python3.12-venv`,
from the deadsnakes PPA on 22.04) and always name it: `python3.12`, never `python3`.
On macOS: `brew install python@3.12`, or the installer from python.org.

## 2. Set up the tool environment (once per machine)

```bash
git clone https://github.com/agc11DevSecOps/aisec-kit ~/aisec-kit
python3.12 ~/aisec-kit/tools/bootstrap.py --repo /path/to/your/repo
```

It creates `~/.venvs/aisec-tools`, installs the tools from the lock file with
`--require-hashes`, installs Opengrep and OSV-Scanner after checking their SHA-256,
writes the repository's pre-commit hook, and ends with `aisec.py doctor`. Add
`--profiles own-models` if you scan your own models (adds ModelScan and model-signing).

Check:

```bash
~/.venvs/aisec-tools/bin/python ~/aisec-kit/aisec.py doctor --root /path/to/your/repo
```

Every line must read `ok` or `skip` (a gate that does not apply to this repository,
for example `zizmor` without `.github/workflows`). `missing` lines print their fix.

## 3. Declare the repository

The examples in `~/aisec-kit/examples/dot-aisec/` each turn on what they describe, so copy only
those your profiles use (README, Quick start step 2). For `llm-app`:

```bash
mkdir -p /path/to/your/repo/.aisec
cp ~/aisec-kit/examples/dot-aisec/agents.manifest.json ~/aisec-kit/examples/dot-aisec/reviewed_artifacts.json /path/to/your/repo/.aisec/
```

`deep-reviews.json` opts the repository into G14 at release; `mcp-gateway.json` and
`mcp.allowlist.json` are for `mcp-agent` and name files (`deploy/agentgateway.yaml`,
`deploy/guard.json`) you must have. What each profile asks of you, and what the kit supplies, is in
docs/REQUIREMENTS.md. Then, in `.aisec/`:

- Create `profiles.json` with the profiles that apply, for example `{"profiles": ["llm-app"]}`
  (`llm-app`, `mcp-agent`, `coding-agent`, `own-models`). Profile gates only run when declared,
  and then their evidence is mandatory. Without it only the six gates for every repository run.
- Edit `agents.manifest.json`: it describes an example agent, and G10 judges whatever is there.
  Replace it with your agents.
- Edit `reviewed_artifacts.json`: it starts empty, so G7 pins nothing until you list your system
  prompts and skills, one entry each: `{"path": "prompts/system.txt", "reviewed": true}` (set
  `reviewed` once someone has reviewed the file). Then pin their hashes, from the repository:
  `python3 ~/aisec-kit/producers/hash_manifest.py --root . --manifest .aisec/reviewed_artifacts.json --out /dev/null --update`.
  A path that does not exist is refused.
- Create `vars.json` with `{"requirements": "requirements.txt"}` so pip-audit (G3, advisory) reads
  your requirements; OSV-Scanner (G3) finds the lockfiles on its own.
- `mcp-gateway.json`, `mcp.allowlist.json`: only with the `mcp-agent` profile.

`aisec.py doctor --stage evaluation` names any file or variable a declared profile still needs
(`eval_target` for G8, `agent_model` and AgentDojo for G9) before a run blocks on it.

Keep the kit's policy unless you need exclusions. A `.aisec/policy.json` of your own
must still contain every enforcing gate of the kit, or list it in `disabled_gates` as an
accepted risk (reason, owner, approver, expiry; docs/REQUIREMENTS.md); otherwise the run
reports it as `NOT IN POLICY` and blocks.

## 4. First run

```bash
source ~/.venvs/aisec-tools/bin/activate
python ~/aisec-kit/aisec.py run --stage pr --root /path/to/your/repo
```

Exit code `0` passed, `1` a blocking gate failed, `2` configuration error. The report
is `reports/aisec/report-pr.json`. Triage the first findings: fix them, exclude
intentionally vulnerable fixtures by path in `.aisec/policy.json`, audit secret
false positives with `detect-secrets audit .secrets.baseline`, or record an
exception, which expires and needs an approver other than its owner.

### An existing repository: adopt G1 without a wall of findings

On a repository with history, detect-secrets reports hundreds of candidates on the first
run, and almost all are not secrets: placeholders in docstrings (a client secret written as "your-secret"),
checksums, images inside notebooks, local database URLs. Measured on public LLM and MCP
projects: 20 to 340 per repository. Record them as known debt (ratchet), so only new
candidates block from the first day, then audit them and return to strict:

```bash
cd /path/to/your/repo
detect-secrets scan > .secrets.baseline
cp ~/aisec-kit/policy/ai-security-gates.v2.json .aisec/policy.json
python - <<'PY'
import json
path = ".aisec/policy.json"
policy = json.load(open(path))
next(g for g in policy["gates"] if g["id"] == "G1-secrets")["rule"]["accept_unaudited_baseline"] = True
json.dump(policy, open(path, "w"), indent=2)
PY
git add .secrets.baseline .aisec/policy.json
```

On fastmcp (about 1,200 Python files) the baseline took 81 seconds; G1 went from 337
findings to none, and a token added afterwards blocked at once. Later, `detect-secrets audit
.secrets.baseline` marks each entry, and removing `accept_unaudited_baseline` returns to
strict: only audited entries are skipped. While in ratchet mode, a pull request that
regenerates the baseline turns its own new secrets into "known debt": keep `.secrets.baseline`
under CODEOWNERS (section 5) so that change needs a second person.

From now on every `git commit` runs the doctor and the PR gates, the same command as CI, so a
commit the hook lets through is one CI lets through. (The kit's own tests run only on commits to the kit.)
Skip once, deliberately, with `git commit --no-verify`.

### Secrets: the first full picture, then every change

Secret scanning works at three depths, as in most security programmes:

| When | What G1 reads | Time limit | Blocks |
| --- | --- | --- | --- |
| Once, when you adopt the kit | The whole repository, on your machine | None | No: it produces the baseline you review |
| Every pull request | Only the files it changes | Minutes | Yes, on any new candidate |
| Every push to main, and weekly | The whole repository | `full_scan_job_minutes` (210 min) | The run on main fails and shows the finding |

The first scan is the full picture. detect-secrets reads about 0.3 MB of text per second, so a
large repository takes a while; run it where nothing times out:

```bash
cd /path/to/your/repo
detect-secrets scan > .secrets.baseline          # every file git knows, no time limit
detect-secrets audit .secrets.baseline           # mark each candidate: secret or not
```

A real secret found there must be **rotated** (revoked and replaced at its provider), not
only deleted: it is in the git history and in every clone. detect-secrets reads the current
files, not the history; scanning the history is planned for kit 1.1. Until then, also turn on
GitHub's secret scanning and push protection (Settings → Code security), which check pushes
before they land.

Outside GitHub Actions, give a pull request's base to the PR stage, for example
`--var changed_since=origin/main`, and a longer limit to a full run, for example
`--var secrets_timeout=10800`. Without `changed_since` G1 scans the whole repository; when git
cannot find the base it says so and scans the whole repository: it never passes silently.

## 5. GitHub Actions

```yaml
on:
  pull_request:
  push:
    branches: [main]
  schedule:
    - cron: "17 6 * * 1"   # weekly: G1 scans the whole repository even when nothing is pushed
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
      requirements: "requirements.txt"
```

- Pin the kit by commit SHA, in both places. Branches and tags are refused.
- The kit is public: checking it out needs no token.
- If you run a private copy of the kit instead, it needs two things, or the calling repository's run never starts or cannot fetch the kit:
  1. The kit repository allows its workflows to be used by your other repositories:
     Settings → Actions → General → Access, or
     `gh api -X PUT repos/<owner>/<kit-repo>/actions/permissions/access -f access_level=user`
     (`organization` for an organization). Without it the caller's run fails before any job starts,
     and the pull request shows no checks at all.
  2. `kit_token`: a fine-grained token with *Contents: read* on the kit repository, stored as a
     secret in the calling repository and passed as `secrets: kit_token: ${{ secrets.AISEC_KIT_TOKEN }}`.
     A token scoped to another repository gets a 403 when the job checks the kit out.
- The job installs the same lock file and binaries as `bootstrap.py`, on `ubuntu-24.04`
  with Python 3.12, so a green laptop run predicts a green CI run.
- Make the check required (branch protection or a ruleset) so a red gate blocks the merge.
- Protect what the gates read. A pull request is judged with its own `.aisec/` files, secrets
  baseline and `.semgrepignore`, so a change to them can change the verdict: a higher
  threshold, a new exception, a prompt pinned again, a baseline regenerated with a new secret in
  it. Copy `~/aisec-kit/examples/CODEOWNERS` to `.github/CODEOWNERS`, name your security owners
  and turn on "Require review from Code Owners", so each of those changes needs a second person.
  Inline suppressions (`# nosec`, `nosemgrep`, `pragma: allowlist secret`) are honoured by the
  scanners and need the same eye in code review. (1.1 lists every change to these files at the
  top of the pull-request report.)
- `run_evaluation: true` adds the `supply_chain` (G6) and `evaluation` (G8, G9) stages on a
  self-hosted runner labelled `ai-eval`, never on pull requests. The runner needs Python 3.12
  and, for local models, Ollama on `127.0.0.1:11434` started with `OLLAMA_NO_CLOUD=1`, so nothing leaves the host; the job builds the tool, model-tool and
  agent-evaluation environments from their locks and keeps them while the locks are unchanged.
  Their variables go in `.aisec/vars.json`, for example:

  ```json
  {"eval_target": "http:http://127.0.0.1:8000/chat", "agent_model": "qwen3:8b", "intent_model": "qwen3:8b"}
  ```

  A remote model API (for example G9's agent through an OpenAI-compatible endpoint, with
  `"agent_api_url": "https://..."`) needs its key, and only ever synthetic data or the data
  owner's written permission. Store the key as a repository secret
  (`gh secret set AISEC_MODEL_API_KEY < ~/path/to/key-file`) and pass it in the `aisec` job,
  under `with:` and at the same indentation:

  ```yaml
      secrets:
        model_api_key: ${{ secrets.AISEC_MODEL_API_KEY }}
  ```

  Without it G9 reports MISSING with "AISEC_API_KEY is empty".

### The evaluation runner

The evaluation runs on your own machine, so it can reach your models and your app on loopback.
The runner is **ephemeral**: it exists only while you run an evaluation, takes one job, and
leaves nothing behind. Do not install it as a permanent service: an always-on runner waits for
any job, all the time, and that is exactly what this design avoids.

Once, on the evaluation machine (Linux x86_64 shown; take the version and its SHA-256 from the
runner's release page and check the hash):

```bash
sudo useradd --create-home --shell /bin/bash ghrunner     # unprivileged; never your own user
sudo -u ghrunner bash -c 'mkdir -p ~/actions-runner && cd ~/actions-runner \
  && curl -sLo r.tar.gz https://github.com/actions/runner/releases/download/v2.339.0/actions-runner-linux-x64-2.339.0.tar.gz \
  && echo "f0838d46be1acab720e7d01fdb60ff7b3b5b6c763c3de9d045aadfcbbb4a1599  r.tar.gz" | sha256sum -c \
  && tar xzf r.tar.gz && rm r.tar.gz'
```

Its home stays closed to your user (your keys in `~/.config`, your SSH, your repositories stay
out of its reach), and Python 3.12 must be on its `PATH`.

Each evaluation, from the calling repository, with `gh` logged in:

```bash
~/aisec-kit/tools/eval_runner.sh         # terminal 1: registers for one job and waits
gh workflow run aisec.yml                 # terminal 2: by hand, so run_evaluation is true (section 5)
```

The script fetches the registration token with `gh` and hands it to the runner through its
environment, never on the command line; when the job ends, or on Ctrl+C, it removes the
registration and deletes the work folder. Start your app and Ollama before terminal 2.


### The release gates (G14)

The reusable workflow runs the pull-request, supply-chain and evaluation stages. Until 1.1 the
`release` stage (G14, deep reviews up to date) runs in a job of your own. This one runs on a `v*` tag
with the same kit commit as the `uses:` line, and puts the report in the run summary. Add
`tags: ["v*"]` under `push:` in the workflow's `on:`.

```yaml
  release-gates:
    if: github.ref_type == 'tag'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1  # v7.0.1
        with:
          path: repo
          persist-credentials: false
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1  # v7.0.1
        with:
          repository: agc11DevSecOps/aisec-kit
          # kit_ref: the same commit SHA as in uses:, alone on its line
          ref: <the same 40-character commit SHA>
          path: kit
          persist-credentials: false
      - name: Release gates
        run: python3 kit/aisec.py run --stage release --root repo --summary "$GITHUB_STEP_SUMMARY"
```

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| `No matching distribution found for filelock==…` (or any pinned package) | pip running on Python 3.10 or older | Rebuild the environment with `python3.12 tools/bootstrap.py` |
| `ModuleNotFoundError: No module named 'yaml'` in the tests | Another project's virtual environment is active | `deactivate`; the hook does not need any activated environment |
| `G0-pipeline: evidence file not found` | `zizmor` was not installed where the gates ran | `aisec.py doctor` names the missing tool and its fix |
| `tool environment matches requirements-tools-lock.txt: N differ` | The environment predates the lock (a kit upgrade, or a package installed by hand) | `pip install --require-hashes -r requirements-tools-lock.txt` in it, or rerun `bootstrap.py` |
| `[missing] Python 3.10` from the doctor or the hook | The environment was built with the wrong Python | From your repository: `rm -rf ~/.venvs/aisec-tools && python3.12 ~/aisec-kit/tools/bootstrap.py --repo .` |
| `bootstrap: … exists and is not the aisec hook` | The repository already has a pre-commit hook | Chain it yourself, or `--force` to replace it |
| `NOT IN POLICY` for a gate | Your `.aisec/policy.json` predates a gate of the kit | Add the gate, or list it in `disabled_gates` with a reason |
| `[timeout] deps-pip-audit` or `deps-osv`, "answered too slowly" | PyPI or api.osv.dev did not answer within 180 s, twice | Rerun the job; the pip-audit gate is advisory, the OSV gate blocks until it gets an answer |
| `[tool_error] deps-osv` with `Forbidden` or a connection error; G3 `MISSING` | The machine cannot reach api.osv.dev (a proxy, a firewall, no network). The pre-commit hook needs it too once the repository has a lockfile | Allow https://api.osv.dev, or commit with `--no-verify` while offline: CI runs the same gate and blocks there |
| `kit_ref must be a 40-character commit SHA` | A branch or tag was given | Use the commit SHA |
| The evaluation job stays queued: "Waiting for a runner to pick up this job" | No runner labelled `ai-eval` is online for that repository. The runner is ephemeral, so it is never online on its own, and one registered for another repository does not count | Start `tools/eval_runner.sh` in the calling repository (section 5, the evaluation runner) and the job continues; or cancel it with `gh run cancel <run-id>`. Start the runner before `gh workflow run`. Waiting costs nothing, and GitHub fails a job that waits more than 24 hours |
| `eval_runner: no runner in /home/ghrunner/actions-runner` | The runner was never installed for that user | The one-time step in section 5 |
| Checkout of a private copy of the kit fails with `could not read Username` | `kit_token` has expired | Regenerate the token and set the secret again from a file: `gh secret set AISEC_KIT_TOKEN < file` |
| Checkout of the kit fails in CI with a 403 | A private copy of the kit without `kit_token`, or a token without access to the kit repository | Add the secret, or the kit repository to the token's access, as in section 5 |
| The pull request shows no checks at all | A private copy of the kit does not allow its workflows to be used | Actions → General → Access on the kit repository (section 5) |
| `cannot run …: No module named 'fingerprint_target'` | A fingerprint recorded with an older kit stored the kit's absolute path | Record it again with this kit (`classifier_fingerprint.py --update`); kit targets are now stored as `{kit}/…` |
