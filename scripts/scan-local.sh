#!/usr/bin/env bash
# Report-only scan of a repository on this machine. The source repository is never modified:
# a throw-away clone is scanned and the reports are written outside of it.
#
#   scripts/scan-local.sh <path-or-git-url> [options]
#     --ref REF          branch/tag/commit to scan (default: current HEAD / default branch)
#     --pr BASE          judge like a pull request: only changes of REF against BASE (default: full scan)
#     --configure CMD    command run in the clone before scanning to create compile_commands.json, e.g.
#                        --configure "cmake -S . -B build -DCMAKE_EXPORT_COMPILE_COMMANDS=ON"
#                        Runs inside the scanner image (cmake, clang, ninja available) unless
#     --configure-on-host  is given (needed when the build requires the host toolchain/dependencies)
#     --configure-image IMG  run --configure as root in IMG instead (e.g. ubuntu:24.04 with apt-get install
#                        autoconf automake libtool bear); file ownership is restored afterwards
#     --out DIR          report directory (default: ./scan-results/<name>-<timestamp>)
#     --image IMAGE      scanner image (default: ghcr.io/machonis7/demo-gandalf:1)
#     --misra            enable the MISRA C:2012 report
#     --keep             keep the temporary clone (for triage.py --source)
#   Extra settings can be passed as environment variables, e.g. EXCLUDE_DIRS=gen scripts/scan-local.sh repo
set -euo pipefail

usage() { sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }
[[ $# -ge 1 ]] || usage 1
SOURCE="$1"; shift
REF="" BASE="" CONFIGURE="" OUT="" MISRA=false KEEP=false CONFIGURE_ON_HOST=false CONFIGURE_IMAGE=""
IMAGE="${SCANNER_IMAGE:-ghcr.io/machonis7/demo-gandalf:1}"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --ref) REF="$2"; shift 2 ;;
    --pr) BASE="$2"; shift 2 ;;
    --configure) CONFIGURE="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    --image) IMAGE="$2"; shift 2 ;;
    --misra) MISRA=true; shift ;;
    --keep) KEEP=true; shift ;;
    --configure-on-host) CONFIGURE_ON_HOST=true; shift ;;
    --configure-image) CONFIGURE_IMAGE="$2"; shift 2 ;;
    -h|--help) usage 0 ;;
    *) echo "unknown option: $1" >&2; usage 1 ;;
  esac
done

run_docker() {
  if docker info >/dev/null 2>&1; then
    docker "$@"
  else
    sg docker -c "$(printf '%q ' docker "$@")"   # user was just added to the docker group
  fi
}

NAME="$(basename "${SOURCE%.git}")"
OUT="${OUT:-$PWD/scan-results/${NAME}-$(date +%Y%m%d-%H%M%S)}"
WORK="$(mktemp -d)"
[[ "${KEEP}" == "true" ]] || trap 'rm -rf "${WORK}"' EXIT
mkdir -p "${OUT}"

echo "==> Cloning ${SOURCE} into a temporary copy"
git clone --quiet --no-local "${SOURCE}" "${WORK}/${NAME}"
cd "${WORK}/${NAME}"
if [[ -d "${SOURCE}" ]]; then
  # A local checkout: also bring its remote-tracking branches (origin/*) into the clone.
  git fetch --quiet origin '+refs/remotes/origin/*:refs/remotes/origin/*'
fi
[[ -n "${REF}" ]] && git checkout --quiet "${REF}"
if [[ -n "${BASE}" ]]; then
  git rev-parse --verify --quiet "origin/${BASE}" >/dev/null || { echo "base branch ${BASE} not found" >&2; exit 2; }
fi
git rev-parse HEAD > "${OUT}/commit.txt"

COMPILE_ARGS=()
if [[ -n "${CONFIGURE}" ]]; then
  echo "==> Configure: ${CONFIGURE}"
  if [[ "${CONFIGURE_ON_HOST}" == "true" ]]; then
    bash -c "${CONFIGURE}" > "${OUT}/configure.log" 2>&1
  elif [[ -n "${CONFIGURE_IMAGE}" ]]; then
    run_docker run --rm -v "${PWD}:${PWD}" -w "${PWD}" -e DEBIAN_FRONTEND=noninteractive \
      --entrypoint bash "${CONFIGURE_IMAGE}" \
      -c "${CONFIGURE}; rc=\$?; chown -R $(id -u):$(id -g) .; exit \$rc" > "${OUT}/configure.log" 2>&1
  else
    run_docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -v "${PWD}:${PWD}" -w "${PWD}" \
      --entrypoint bash "${IMAGE}" -c "${CONFIGURE}" > "${OUT}/configure.log" 2>&1
  fi || { echo "configure failed, see ${OUT}/configure.log" >&2; exit 2; }
  db="$(find . -name compile_commands.json -not -path './.git/*' | head -n 1)"
  [[ -n "${db}" ]] || { echo "configure produced no compile_commands.json" >&2; exit 2; }
  COMPILE_ARGS=(-e "COMPILE_COMMANDS_DIR=$(dirname "${db#./}")")
fi

ENV_ARGS=()
for var in EXCLUDE_DIRS ADVISORY_PATHS CLANG_TIDY_CHECKS CLANG_TIDY_WERROR RUFF_SELECT RUFF_ADVISORY_RULES \
           CPPCHECK_ADVISORY_RULES VULTURE_MIN_CONFIDENCE OPENGREP_INTERFILE_DEPTH SHELLCHECK_SEVERITY \
           RUFF_BLOCKING_RULES BANDIT_WARNING_RULES SHELLCHECK_BLOCKING_RULES SHELLCHECK_ADVISORY_RULES \
           OPENGREP_BLOCKING_RULES FAIL_ON_DUPLICATION; do
  [[ -n "${!var:-}" ]] && ENV_ARGS+=(-e "${var}=${!var}")
done

if [[ -n "${BASE}" ]]; then SCOPE=lines; GATE="${GATE_LEVELS:-error}"; else SCOPE=full; GATE=none; fi
echo "==> Scanning (scope ${SCOPE}${BASE:+ against ${BASE}}) with ${IMAGE}"
start=$(date +%s)
set +e
# The clone is mounted at the same path so compile_commands.json paths stay valid.
run_docker run --rm -v "${PWD}:${PWD}" -w "${PWD}" -e GITHUB_WORKSPACE="${PWD}" \
  -e SCAN_SCOPE="${SCOPE}" -e GATE_LEVELS="${GATE}" -e BASE_REF="${BASE:-main}" -e ENABLE_MISRA="${MISRA}" \
  "${COMPILE_ARGS[@]}" "${ENV_ARGS[@]}" "${IMAGE}" > "${OUT}/scan.log" 2>&1
rc=$?
set -e
echo "duration_seconds=$(( $(date +%s) - start ))" >> "${OUT}/scan.log"
cp -R sarif-reports/. "${OUT}/" 2>/dev/null || true

echo
cat "${OUT}/summary.md" 2>/dev/null || tail -n 30 "${OUT}/scan.log"
echo
echo "Reports: ${OUT}"
if [[ "${KEEP}" == "true" ]]; then
  echo "Clone:   ${PWD} (delete when done)"
  echo "Triage:  $(dirname "$0")/triage.py ${OUT} --source ${PWD}"
else
  echo "Triage:  $(dirname "$0")/triage.py ${OUT}"
fi
exit "${rc}"
