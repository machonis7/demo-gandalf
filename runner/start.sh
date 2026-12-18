#!/usr/bin/env bash
# Registers the runner once (REPO_URL, RUNNER_TOKEN) and keeps its identity in /state across restarts.
set -euo pipefail
cd /home/runner
files=(.runner .credentials .credentials_rsaparams)

if [[ -f /state/.runner ]]; then
  for file in "${files[@]}"; do cp "/state/${file}" .; done
else
  : "${RUNNER_TOKEN:?First start: set RUNNER_TOKEN (repository Settings > Actions > Runners > New self-hosted runner)}"
  ./config.sh --unattended --replace --url "${REPO_URL}" --token "${RUNNER_TOKEN}" \
    --name "${RUNNER_NAME:-gandalf-builder}" --labels gandalf --work /work
  for file in "${files[@]}"; do cp "${file}" /state/; done
fi
unset RUNNER_TOKEN  # jobs must not see it
exec ./run.sh
