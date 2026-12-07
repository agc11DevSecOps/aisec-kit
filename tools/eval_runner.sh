#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
# Start the self-hosted evaluation runner for ONE job, then leave nothing behind.
#
#   <kit folder>/tools/eval_runner.sh     # as your user, inside the repository, with gh logged in
#
# 1. Drops any persistent registration of the runner.
# 2. Registers it as --ephemeral: GitHub gives it one job and deregisters it.
# 3. Runs it as the unprivileged runner user (ghrunner), as before.
# 4. On exit, even after Ctrl+C: deletes the work folder and, if no job came, the registration.
#
# Registration tokens come from `gh api` and reach config.sh through the environment
# (ACTIONS_RUNNER_INPUT_TOKEN): never printed, never in argv, valid for one hour.
# The hash-keyed environments in ~ghrunner/aisec-venvs are kept on purpose: the next job with the
# same lock files reuses them instead of reinstalling.
# shellcheck disable=SC2016  # the single-quoted commands expand inside the runner user's bash -c
set -euo pipefail

REPO="${AISEC_REPO:-$(gh repo view --json nameWithOwner --jq .nameWithOwner 2>/dev/null || true)}"
RUNNER_USER="${AISEC_RUNNER_USER:-ghrunner}"
RUNNER_DIR="${AISEC_RUNNER_DIR:-/home/$RUNNER_USER/actions-runner}"
NAME="${AISEC_RUNNER_NAME:-$(hostname -s)}"
LABELS="${AISEC_RUNNER_LABELS:-ai-eval}"

as_runner() { sudo -u "$RUNNER_USER" -H bash -c "$1" _ "${@:2}"; }
token() { gh api -X POST "repos/$REPO/actions/runners/$1" --jq .token; }
registered() { sudo -u "$RUNNER_USER" test -f "$RUNNER_DIR/.runner"; }

deregister() {
  token remove-token | as_runner 'cd "$1" && ACTIONS_RUNNER_INPUT_TOKEN="$(cat)" ./config.sh remove' "$RUNNER_DIR"
}

cleanup() {
  status=$?
  trap - EXIT INT TERM
  if registered; then
    echo "eval_runner: no job finished on this registration; removing it"
    deregister || echo "eval_runner: could not remove the registration; delete $NAME under Settings > Actions > Runners" >&2
  fi
  as_runner 'rm -rf "$1/_work"' "$RUNNER_DIR"
  echo "eval_runner: work folder deleted"
  exit "$status"
}

command -v gh >/dev/null || { echo "eval_runner: gh is not installed" >&2; exit 2; }
[ -n "$REPO" ] || { echo "eval_runner: run it inside the repository, or set AISEC_REPO=owner/repo" >&2; exit 2; }
gh auth status >/dev/null 2>&1 || { echo "eval_runner: gh is not logged in" >&2; exit 2; }
id "$RUNNER_USER" >/dev/null 2>&1 || { echo "eval_runner: no user $RUNNER_USER; create it once: docs/QUICKSTART.md, section 5, \"The evaluation runner\"" >&2; exit 2; }
sudo -u "$RUNNER_USER" test -x "$RUNNER_DIR/run.sh" || { echo "eval_runner: no runner in $RUNNER_DIR; install it once: docs/QUICKSTART.md, section 5, \"The evaluation runner\". Do not install it as a service" >&2; exit 2; }

if registered; then
  echo "eval_runner: removing the previous (persistent) registration"
  deregister
fi

trap cleanup EXIT INT TERM
token registration-token | as_runner \
  'cd "$1" && ACTIONS_RUNNER_INPUT_TOKEN="$(cat)" ./config.sh --unattended --ephemeral --replace --disableupdate \
     --url "https://github.com/$2" --name "$3" --labels "$4" --work _work' \
  "$RUNNER_DIR" "$REPO" "$NAME" "$LABELS"
echo "eval_runner: registered $NAME as ephemeral; waiting for one job (Ctrl+C to give up)"
as_runner 'cd "$1" && ./run.sh' "$RUNNER_DIR"
