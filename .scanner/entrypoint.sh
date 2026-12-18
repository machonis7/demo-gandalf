#!/usr/bin/env bash
# Gandalf entrypoint.
#
# Configuration precedence: environment variables > repository config file (.scanner.env) > defaults.
# In pull-request mode the config file is read from the target branch, so a PR cannot weaken its own gate.
#
# Configuration (environment variables or KEY=VALUE lines in .scanner.env):
#   BASE_REF              Target branch of the pull request (default: $GITHUB_BASE_REF or main; env only)
#   SCAN_SCOPE            lines | files | full (default: lines)
#                           lines - report only findings touching lines added/changed in the PR
#                           files - report findings anywhere in files changed in the PR
#                           full  - scan and report the whole repository (baseline / nightly)
#   GATE_LEVELS           SARIF levels that fail the gate (default: error; "none" or empty = never fail)
#                         Severity model: error = defect/vulnerability/secret (blocks), warning = likely issue,
#                         review it (annotated, does not block), note = style/quality hint (annotated).
#   GATE_MODE             enforce (default): blocking levels fail the gate. shadow: only ENFORCED_RULES fail it, the
#                         other findings are reported as "would block" (rollout phase). report: nothing blocks
#                         (full scans of existing code)
#   ENFORCED_RULES        Space-separated tool/rule regexes that block even in shadow mode
#   HEALTH_GATE           enforce (default): changed code that could not be analyzed fails the scan (exit 2);
#                         warn: only reported
#   POLICY_LOCKED         true: .scanner.env cannot change the gate or rule severities, only paths, limits and
#                         additional checks (env only; set by central CI)
#   ADVISORY_TOOLS        Reports that never fail the gate (default: jscpd,vulture,cppcheck-misra)
#   FAIL_ON_DUPLICATION   true makes jscpd blocking (default: false)
#   ENABLE_MISRA          true runs the Cppcheck MISRA C:2012 addon on .c files (default: false)
#   COMPILE_COMMANDS_DIR  Directory with a pre-generated compile_commands.json
#   EXCLUDE_DIRS          Comma-separated directories skipped by all tools except Gitleaks
#   EXCLUDE_EXTENSIONS    Comma-separated file extensions skipped by all tools (e.g. thrift)
#   Build-server integration (build server), see docs/USAGE.md "Running next to a build":
#     SCANNER_JOBS           Parallel jobs (default: nproc, limited by memory when CLANG_TIDY_MAX_MEM_MB is set)
#     CLANG_TIDY_MAX_MEM_MB  Address-space limit per clang-tidy process; files hitting it are listed as not analyzed
#     CPPCHECK_FILE_TIMEOUT  Seconds per file for Cppcheck (default: 0 = one Cppcheck run without a limit)
#     CLANG_TIDY_FILE_TIMEOUT Seconds per file for clang-tidy (default: 0 = no limit); files hitting it are not analyzed
#     CDB_SRC_PREFIX         Source root recorded in compile_commands.json, remapped to the workspace
#     SYSROOT_INCLUDE_DIR    The build environment's /usr/include, mounted into the scanner
#     GENERATED_SRC_DIR      Generated/untracked files of the build (thrift gen-cpp, config.h), laid out like the
#                            workspace; clang-tidy sees them on top of the workspace (env only)
#     SCANNER_OUTPUT_DIR     Report directory (default: <workspace>/sarif-reports; env only)
#   ADVISORY_PATHS        Regex of paths (tests, fuzzing, examples) whose findings never block; empty disables
#   Severity tuning (regexes over rule ids, see docs/USAGE.md):
#     CLANG_TIDY_WERROR, CLANG_TIDY_WARNING_RULES, CPPCHECK_ADVISORY_RULES, RUFF_BLOCKING_RULES, RUFF_ADVISORY_RULES, BANDIT_WARNING_RULES,
#     SHELLCHECK_BLOCKING_RULES, SHELLCHECK_ADVISORY_RULES, OPENGREP_BLOCKING_RULES
#   Tool tuning: CLANG_TIDY_CHECKS, RUFF_SELECT, VULTURE_MIN_CONFIDENCE, OPENGREP_INTERFILE_DEPTH, OPENGREP_TIMEOUT, SHELLCHECK_SEVERITY
#
# Single findings are accepted in .gandalf.yml (docs/USAGE.md "Suppressing findings").
# Exit codes: 0 passed, 1 quality gate failed, 2 analysis failed, 3 invalid configuration.
set -uo pipefail

log() { echo "==> $*"; }

# Drop root privileges to the owner of the workspace (uid 10001 if the workspace is root-owned).
if [[ "$(id -u)" -eq 0 && "${SCANNER_RUN_AS_ROOT:-false}" != "true" ]]; then
  ws_dir="${GITHUB_WORKSPACE:-$(pwd)}"
  ws_uid="$(stat -c %u "${ws_dir}")"
  ws_gid="$(stat -c %g "${ws_dir}")"
  if [[ "${ws_uid}" -eq 0 ]]; then
    echo "::warning::Workspace is owned by root; running the analysis as root. Pass --user to avoid this." >&2
  else
    exec setpriv --reuid="${ws_uid}" --regid="${ws_gid}" --clear-groups -- "$0" "$@"
  fi
fi

WORKSPACE="${GITHUB_WORKSPACE:-$(pwd)}"
cd "${WORKSPACE}" || exit 2

REPORT_DIR="${SCANNER_OUTPUT_DIR:-${WORKSPACE}/sarif-reports}"
TMP_DIR="$(mktemp -d)"
# The workspace may be mounted read-only next to a build (build server); CMake then configures in TMP_DIR.
if [[ -w "${WORKSPACE}" ]]; then
  BUILD_DIR="${WORKSPACE}/.scanner-build"
else
  BUILD_DIR="${TMP_DIR}/cmake-build"
fi
# The container may run as an arbitrary uid without a home directory: keep tool state in TMP_DIR
# and trust the mounted repository without writing a global git config.
export HOME="${TMP_DIR}/home"
mkdir -p "${HOME}"
export GIT_CONFIG_COUNT=2 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0="*"
# Match the UTF-8 paths used in SARIF and git diff instead of Git's octal quoting.
export GIT_CONFIG_KEY_1=core.quotePath GIT_CONFIG_VALUE_1=false
RULES_DIR="${SCANNER_RULES_DIR:-/opt/scanner/rules}"

# ---------------------------------------------------------------------------
# Diff base and repository configuration
# ---------------------------------------------------------------------------
BASE_BRANCH="${BASE_REF:-${GITHUB_BASE_REF:-main}}"
DIFF_BASE=""
for candidate in "origin/${BASE_BRANCH}" "${BASE_BRANCH}"; do
  if git rev-parse --verify --quiet "${candidate}" >/dev/null; then
    DIFF_BASE="${candidate}"
    break
  fi
done

CONFIG_FILE="${SCANNER_CONFIG_FILE:-.scanner.env}"
CONFIG_KEYS=" GATE_MODE ENFORCED_RULES HEALTH_GATE GATE_LEVELS ADVISORY_TOOLS FAIL_ON_DUPLICATION ENABLE_MISRA COMPILE_COMMANDS_DIR EXCLUDE_DIRS
  EXCLUDE_EXTENSIONS SCANNER_JOBS CLANG_TIDY_MAX_MEM_MB CPPCHECK_FILE_TIMEOUT CLANG_TIDY_FILE_TIMEOUT CDB_SRC_PREFIX SYSROOT_INCLUDE_DIR
  ADVISORY_PATHS CLANG_TIDY_CHECKS CLANG_TIDY_WERROR CLANG_TIDY_WARNING_RULES RUFF_SELECT RUFF_ADVISORY_RULES CPPCHECK_ADVISORY_RULES CPPCHECK_WARNING_RULES
  VULTURE_MIN_CONFIDENCE OPENGREP_INTERFILE_DEPTH OPENGREP_TIMEOUT SHELLCHECK_SEVERITY RUFF_BLOCKING_RULES BANDIT_WARNING_RULES
  SHELLCHECK_BLOCKING_RULES SHELLCHECK_ADVISORY_RULES OPENGREP_BLOCKING_RULES "
CONFIG_KEYS="${CONFIG_KEYS//$'\n'/ }"  # every key needs a blank on both sides for the lookup below
# The only settings .scanner.env may change when the policy is central (POLICY_LOCKED=true).
UNLOCKED_KEYS=" FAIL_ON_DUPLICATION ENABLE_MISRA COMPILE_COMMANDS_DIR EXCLUDE_DIRS EXCLUDE_EXTENSIONS SCANNER_JOBS CLANG_TIDY_MAX_MEM_MB CPPCHECK_FILE_TIMEOUT CLANG_TIDY_FILE_TIMEOUT CDB_SRC_PREFIX SYSROOT_INCLUDE_DIR OPENGREP_INTERFILE_DEPTH OPENGREP_TIMEOUT "
CONFIG_SOURCE="defaults"
load_config() {
  local content="" line key value
  if [[ "${SCAN_SCOPE:-lines}" != "full" && -n "${DIFF_BASE}" ]]; then
    # Pull request: trust only the configuration already merged into the target branch.
    if content="$(git show "${DIFF_BASE}:${CONFIG_FILE}" 2>/dev/null)"; then
      CONFIG_SOURCE="${DIFF_BASE}:${CONFIG_FILE}"
    fi
    if ! git diff --quiet "${DIFF_BASE}...HEAD" -- "${CONFIG_FILE}" 2>/dev/null; then
      echo "::notice::${CONFIG_FILE} is changed in this pull request; the change takes effect after merge."
    fi
  elif [[ -f "${CONFIG_FILE}" ]]; then
    content="$(cat "${CONFIG_FILE}")"
    CONFIG_SOURCE="${CONFIG_FILE}"
  fi
  while IFS= read -r line; do
    line="${line%$'\r'}"
    [[ "${line}" =~ ^[[:space:]]*(#|$) ]] && continue
    if [[ ! "${line}" =~ ^([A-Z_][A-Z0-9_]*)=(.*)$ ]]; then
      echo "::warning::${CONFIG_FILE}: ignoring malformed line: ${line}"
      continue
    fi
    key="${BASH_REMATCH[1]}"
    value="${BASH_REMATCH[2]}"
    if [[ "${CONFIG_KEYS}" != *" ${key} "* ]]; then
      echo "::warning::${CONFIG_FILE}: unknown setting ${key} ignored"
      continue
    fi
    if [[ "${POLICY_LOCKED:-false}" == "true" && "${UNLOCKED_KEYS}" != *" ${key} "* ]]; then
      echo "::warning::${CONFIG_FILE}: ${key} is part of the central policy and is ignored"
      continue
    fi
    if [[ "${value}" =~ ^\"(.*)\"$ || "${value}" =~ ^\'(.*)\'$ ]]; then
      value="${BASH_REMATCH[1]}"
    fi
    # Explicit environment variables (workflow inputs, docker -e) take precedence.
    printenv "${key}" >/dev/null || export "${key}=${value}"
  done <<< "${content}"
}
load_config

SCAN_SCOPE="${SCAN_SCOPE:-lines}"
GATE_LEVELS="${GATE_LEVELS-error}"
[[ "${GATE_LEVELS}" == "none" ]] && GATE_LEVELS=""
GATE_MODE="${GATE_MODE:-enforce}"
HEALTH_GATE="${HEALTH_GATE:-enforce}"
ENFORCED_RULES="${ENFORCED_RULES:-^gitleaks/ ^ruff/(F632|F821)$}"
if [[ ! "${GATE_MODE}" =~ ^(enforce|shadow|report)$ || ! "${HEALTH_GATE}" =~ ^(enforce|warn)$ ]]; then
  echo "::error::GATE_MODE must be enforce, shadow or report, HEALTH_GATE enforce or warn." >&2
  exit 3
fi
ADVISORY_TOOLS="${ADVISORY_TOOLS:-jscpd,vulture,cppcheck-misra}"
FAIL_ON_DUPLICATION="${FAIL_ON_DUPLICATION:-false}"
ENABLE_MISRA="${ENABLE_MISRA:-false}"
EXCLUDE_DIRS="${EXCLUDE_DIRS:-.git,.scanner-build,sarif-reports,build,third_party,vendor,node_modules,.venv,venv}"
CLANG_TIDY_CHECKS="${CLANG_TIDY_CHECKS:--*,clang-analyzer-*,-clang-analyzer-alpha.*,clang-analyzer-alpha.security.ArrayBoundV2,clang-analyzer-alpha.security.taint.TaintPropagation,clang-analyzer-alpha.unix.cstring.OutOfBounds,bugprone-*,cert-*,misc-unused-*,readability-function-cognitive-complexity,-bugprone-easily-swappable-parameters,-cert-err58-cpp}"
CLANG_TIDY_WERROR="${CLANG_TIDY_WERROR:-clang-analyzer-*,-clang-analyzer-deadcode.*,-clang-analyzer-security.insecureAPI.*,-clang-analyzer-optin.performance.*,bugprone-use-after-move,bugprone-dangling-handle,bugprone-undefined-memory-manipulation,bugprone-sizeof-expression,bugprone-infinite-loop,bugprone-unchecked-optional-access,cert-mem57-cpp,cert-str34-c,cert-flp30-c,cert-env33-c}"
# clang-tidy: checks promoted to errors (CLANG_TIDY_WERROR) that are reported as warnings: annotated, never blocking.
# Triage on a large internal C++ repository: unchecked-optional-access does not see through optional wrappers (IsSet()/Get()) or a
# has_value() kept in a bool (15 of 15 not actionable); signed-char-misuse flags thrift byte fields (13 of 14);
# cert-flp30-c/FloatLoopCounter flag integer loops that also advance a float (assimp: 4 of 4); UninitializedObject flags
# fields that are set later on purpose; EnumCastOutOfRange flags enums used as bit masks (ImageMagick: 57 findings).
# The experimental (alpha) checks were chosen on security patches of jq and libtiff:
# ArrayBoundV2 found one more defect with 28 findings in both projects.
CLANG_TIDY_WARNING_RULES="${CLANG_TIDY_WARNING_RULES:-^(bugprone-unchecked-optional-access|bugprone-signed-char-misuse|cert-str34-c|cert-flp30-c|clang-analyzer-optin\.cplusplus\.(VirtualCall|UninitializedObject)|clang-analyzer-optin\.core\.EnumCastOutOfRange|clang-analyzer-security\.FloatLoopCounter|clang-analyzer-alpha\..*)$}"
RUFF_SELECT="${RUFF_SELECT:-E,W,F,B,C90,N,UP,SIM}"
# Ruff: crashes and real bugs block; everything else selected is a warning; style/opinions are notes.
RUFF_BLOCKING_RULES="${RUFF_BLOCKING_RULES:-^(invalid-syntax$|E9|F63|F7|F82|B006|B012|B023|B026)}"
RUFF_ADVISORY_RULES="${RUFF_ADVISORY_RULES:-^(E|W|N|UP|SIM|C9|I|F401|F403|F405|F541|B007|B008|B009|B010|B028|B9)}"
# Bandit: high severity blocks, medium is a warning; rules listed here are always warnings.
BANDIT_WARNING_RULES="${BANDIT_WARNING_RULES:-^(B324)$}"
# ShellCheck: error-level findings block, plus destructive/unchecked commands listed here.
SHELLCHECK_BLOCKING_RULES="${SHELLCHECK_BLOCKING_RULES:-^SC(2114|2115|2164|2294)$}"
SHELLCHECK_ADVISORY_RULES="${SHELLCHECK_ADVISORY_RULES:-^SC(1090|1091|2148)$}"
# Opengrep: rules with severity ERROR block; community rules listed here are raised to error.
OPENGREP_BLOCKING_RULES="${OPENGREP_BLOCKING_RULES:-^(bash\.curl\.security\.|c\.lang\.security\.(use-after-free|function-use-after-free)$)}"
# Cppcheck: member initialization checks are reported as notes. Cppcheck gets the include directories of internal
# libraries only (system headers break it), misses types and constructors, and flags initialized members
# (internal C++ repository: ~430 of 440 blocking Cppcheck findings were uninitMemberVar*/selfInitialization false positives).
CPPCHECK_ADVISORY_RULES="${CPPCHECK_ADVISORY_RULES:-^(nullPointerRedundantCheck|uninitMemberVar|uninitMemberVarNoCtor|uninitMemberVarPrivate|selfInitialization|duplInheritedMember|noCopyConstructor|noOperatorEq|noDestructor|preprocessorErrorDirective)$}"
# Cppcheck: dangerousTypeCast flags every C-style pointer cast, also the valid read((char *)&value, size)
# (assimp: 108 findings); the few real aliasing bugs stay visible as warnings. *OutOfMemory reports every
# unchecked malloc/strdup: worth knowing, but not a reason to stop a pull request.
CPPCHECK_WARNING_RULES="${CPPCHECK_WARNING_RULES:-^(dangerousTypeCast|nullPointer(Arithmetic)?OutOfMemory)$}"
# Cppcheck results meaning "this file was not parsed": listed as not analyzed instead of as findings.
CPPCHECK_PARSE_FAILURE_RULES='^(syntaxError|internalAstError|unknownMacro|cppcheckError)$'
ADVISORY_PATHS="${ADVISORY_PATHS-(^|/)(tests?|testing|testdata|fuzz|fuzzing|examples?|benchmarks?)/|(^|/)test_[^/]*\.py\$|_test\.(py|c|cc|cpp)\$}"
VULTURE_MIN_CONFIDENCE="${VULTURE_MIN_CONFIDENCE:-60}"
# libtiff (147 C files, 8 CPUs): depth 2 takes 11 s and 0.8 GB, depth 3 60 s and 2.4 GB, depth 5 does not finish.
OPENGREP_INTERFILE_DEPTH="${OPENGREP_INTERFILE_DEPTH:-2}"
# ImageMagick (265 C files) does not finish in 300 s even with depth 1 and takes up to 12 GB; file by file it needs 18 s.
# The limit is set here and not with --interfile-timeout or --max-memory: with those Opengrep exits with 0, reports
# nothing about it and loses the findings inside single files as well.
OPENGREP_TIMEOUT="${OPENGREP_TIMEOUT:-120}"
SHELLCHECK_SEVERITY="${SHELLCHECK_SEVERITY:-info}"

CLANG_TIDY_MAX_MEM_MB="${CLANG_TIDY_MAX_MEM_MB:-0}"
CPPCHECK_FILE_TIMEOUT="${CPPCHECK_FILE_TIMEOUT:-0}"
CLANG_TIDY_FILE_TIMEOUT="${CLANG_TIDY_FILE_TIMEOUT:-0}"
EXCLUDE_EXTENSIONS="${EXCLUDE_EXTENSIONS:-}"
for setting in CLANG_TIDY_MAX_MEM_MB CPPCHECK_FILE_TIMEOUT CLANG_TIDY_FILE_TIMEOUT ${SCANNER_JOBS:+SCANNER_JOBS}; do
  if [[ ! "${!setting}" =~ ^[0-9]+$ ]]; then
    echo "::error::${setting} must be a non-negative integer, got '${!setting}'." >&2
    exit 3
  fi
done

# Memory available to this container: cgroup v2 limit if set, else physical memory.
available_mem_mb() {
  local limit
  limit="$(cat /sys/fs/cgroup/memory.max 2>/dev/null)"
  if [[ "${limit}" =~ ^[0-9]+$ ]]; then
    echo $(( limit / 1024 / 1024 ))
  else
    awk '/^MemTotal:/ {print int($2 / 1024)}' /proc/meminfo
  fi
}
if [[ -n "${SCANNER_JOBS:-}" && "${SCANNER_JOBS}" -gt 0 ]]; then
  JOBS="${SCANNER_JOBS}"
else
  JOBS="$(nproc)"
  # Heavy C++ files need several GB each: never start more clang-tidy processes than memory allows.
  if [[ "${CLANG_TIDY_MAX_MEM_MB}" -gt 0 ]]; then
    mem_jobs=$(( $(available_mem_mb) / CLANG_TIDY_MAX_MEM_MB ))
    (( mem_jobs < 1 )) && mem_jobs=1
    (( mem_jobs < JOBS )) && JOBS="${mem_jobs}"
  fi
fi

trap 'rm -rf "${TMP_DIR}" "${BUILD_DIR}"' EXIT
mkdir -p "${REPORT_DIR}"
if [[ ! -w "${REPORT_DIR}" ]]; then
  echo "::error::Report directory ${REPORT_DIR} is not writable by uid $(id -u)." >&2
  exit 3
fi
# Remove only what a previous run wrote: SCANNER_OUTPUT_DIR may point to a shared directory.
rm -rf "${REPORT_DIR}"/*.sarif "${REPORT_DIR}/summary.md" "${REPORT_DIR}/not-analyzed.tsv" "${REPORT_DIR}/full" \
  "${REPORT_DIR}/not-analyzed-logs" "${REPORT_DIR}"/{health.tsv,suppressions.json,result.json,problems.json,report.html}
policy.py check-config --report-dir "${REPORT_DIR}" --config "${WORKSPACE}/.gandalf.yml" || exit 3
# Files the analyzers could not process (tab-separated: tool, file, reason) end up in the summary.
NOT_ANALYZED="${REPORT_DIR}/not-analyzed.tsv"
: > "${NOT_ANALYZED}"
# These tools are configured to exit 0 even with findings. Check the exit
# status as well as the report, since either can be missing after a failure.
REQUIRED_TOOLS=()

if [[ "${FAIL_ON_DUPLICATION}" == "true" ]]; then
  ADVISORY_TOOLS="$(echo ",${ADVISORY_TOOLS}," | sed 's/,jscpd,/,/g; s/^,//; s/,$//')"
fi

IFS=',' read -r -a EXCLUDES <<< "${EXCLUDE_DIRS}"
IFS=',' read -r -a EXCLUDE_EXTS <<< "${EXCLUDE_EXTENSIONS}"
# Copied into packages by autoconf, automake and libtool.
AUTOTOOLS_FILES=" ltmain.sh config.guess config.sub configure install-sh depcomp missing compile mkinstalldirs ylwrap test-driver lndir.sh "
is_excluded() {
  local file="$1" dir ext
  [[ "${AUTOTOOLS_FILES}" == *" ${file##*/} "* ]] && return 0
  for dir in "${EXCLUDES[@]}"; do
    [[ -n "${dir}" && ( "${file}" == "${dir}/"* || "${file}" == *"/${dir}/"* ) ]] && return 0
  done
  for ext in "${EXCLUDE_EXTS[@]}"; do
    ext="${ext#.}"
    [[ -n "${ext}" && "${file}" == *".${ext}" ]] && return 0
  done
  return 1
}

# ---------------------------------------------------------------------------
# Target files
# ---------------------------------------------------------------------------
if [[ "${SCAN_SCOPE}" != "full" ]] && { [[ -z "${DIFF_BASE}" ]] || ! git merge-base "${DIFF_BASE}" HEAD >/dev/null 2>&1; }; then
  echo "::warning::Base ref '${BASE_BRANCH}' not available (checkout needs fetch-depth: 0); falling back to a full scan."
  SCAN_SCOPE="full"
fi

if [[ "${SCAN_SCOPE}" == "full" ]]; then
  mapfile -t TARGETS < <(git ls-files)
else
  mapfile -t TARGETS < <(git diff --name-only --diff-filter=ACMR "${DIFF_BASE}...HEAD")
fi

log "Gandalf ${SCANNER_VERSION:-dev}"
log "Configuration: ${CONFIG_SOURCE}"
log "Workspace: ${WORKSPACE}"
log "Scope: ${SCAN_SCOPE}${DIFF_BASE:+ (diff base ${DIFF_BASE})}, ${#TARGETS[@]} target file(s)"
# Files added and removed again leave no difference, but their secrets stay in the history: Gitleaks reads the commits.
if [[ ${#TARGETS[@]} -eq 0 && ( "${SCAN_SCOPE}" == "full" || -z "$(git rev-list -n 1 "${DIFF_BASE}..HEAD")" ) ]]; then
  log "No changed files. Nothing to scan."
  exit 0
fi

CPP_FILES=()
PY_FILES=()
SH_FILES=()
CHANGED_HEADERS=()
for f in "${TARGETS[@]}"; do
  [[ -f "${f}" ]] || continue
  is_excluded "${f}" && continue
  case "${f}" in
    *.c|*.cc|*.cpp|*.cxx) CPP_FILES+=("${f}") ;;
    *.h|*.hh|*.hpp|*.hxx|*.inl) CHANGED_HEADERS+=("${f}") ;;
    *.py) PY_FILES+=("${f}") ;;
    *.sh|*.bash) SH_FILES+=("${f}") ;;
    *.in) ;;  # template, not a script yet
    *)
      # tr: binary files without an extension would otherwise warn about NUL bytes.
      if grep -qE '^#!.*\b(ba)?sh\b' < <(head -n 1 "${f}" 2>/dev/null | tr -d '\0'); then
        SH_FILES+=("${f}")
      fi
      ;;
  esac
done

repo_files() {
  local f
  while IFS= read -r f; do
    is_excluded "${f}" || printf '%s\n' "${f}"
  done < <(git ls-files "$@")
}

if [[ ${#CHANGED_HEADERS[@]} -gt 0 && "${SCAN_SCOPE}" != "full" ]]; then
  # A header is analyzed through the files that include it; findings are still filtered to changed code.
  repo_files '*.c' '*.cc' '*.cpp' '*.cxx' '*.h' '*.hh' '*.hpp' '*.hxx' '*.inl' > "${TMP_DIR}/cpp-files.txt"
  mapfile -t CPP_FILES < <({
    [[ ${#CPP_FILES[@]} -gt 0 ]] && printf '%s\n' "${CPP_FILES[@]}"
    to_sarif.py affected --files "${TMP_DIR}/cpp-files.txt" --generated-src-dir "${GENERATED_SRC_DIR:-}" \
      "${CHANGED_HEADERS[@]}" | grep -xFf "${TMP_DIR}/cpp-files.txt"
  } | sort -u)
  log "${#CHANGED_HEADERS[@]} C/C++ header(s) changed: analysing ${#CPP_FILES[@]} file(s) that are changed or include them"
fi
mapfile -t REPO_PY_FILES < <(repo_files '*.py')

log "Tool versions:"
{
  clang-tidy --version | grep -m1 version
  cppcheck --version
  echo "ruff $(ruff --version | awk '{print $2}')"
  bandit --version 2>/dev/null | head -n1
  vulture --version
  echo "shellcheck $(shellcheck --version | awk '/^version/ {print $2}')"
  echo "opengrep $(opengrep --version 2>/dev/null)"
  echo "gitleaks $(gitleaks version)"
  echo "jscpd $(jscpd --version)"
} 2>/dev/null | sed 's/^/    /'

# ---------------------------------------------------------------------------
# 1. C/C++: clang-tidy + Cppcheck (+ optional MISRA)
# ---------------------------------------------------------------------------
if [[ ${#CPP_FILES[@]} -gt 0 ]]; then
  log "[C/C++] clang-tidy + Cppcheck on ${#CPP_FILES[@]} file(s)"

  CDB_DIR=""
  if [[ -n "${COMPILE_COMMANDS_DIR:-}" && -f "${COMPILE_COMMANDS_DIR}/compile_commands.json" ]]; then
    CDB_DIR="${COMPILE_COMMANDS_DIR}"
  elif [[ -f "${WORKSPACE}/compile_commands.json" ]]; then
    CDB_DIR="${WORKSPACE}"
  elif [[ -f "${WORKSPACE}/CMakeLists.txt" ]]; then
    if cmake -S "${WORKSPACE}" -B "${BUILD_DIR}" -G Ninja -DCMAKE_EXPORT_COMPILE_COMMANDS=ON >"${TMP_DIR}/cmake.log" 2>&1; then
      CDB_DIR="${BUILD_DIR}"
    else
      echo "::warning::CMake configure failed; C/C++ analysis runs without compile_commands.json. Provide COMPILE_COMMANDS_DIR for accurate results."
      tail -n 20 "${TMP_DIR}/cmake.log"
    fi
  fi
  CPPCHECK_CDB_DIR=""
  if [[ -n "${CDB_DIR}" ]]; then
    log "    compile_commands.json: ${CDB_DIR}"
    CDB_ARGS=(--input "${CDB_DIR}/compile_commands.json" --output-dir "${TMP_DIR}/cdb"
              --cppcheck-output-dir "${TMP_DIR}/cdb-cppcheck" --sanitize-clang)
    [[ -n "${CDB_SRC_PREFIX:-}" ]] && CDB_ARGS+=(--src-prefix-from "${CDB_SRC_PREFIX}" --src-prefix-to "${WORKSPACE}")
    [[ -n "${SYSROOT_INCLUDE_DIR:-}" ]] && CDB_ARGS+=(--sysroot-include "${SYSROOT_INCLUDE_DIR}")
    [[ -n "${GENERATED_SRC_DIR:-}" && -d "${GENERATED_SRC_DIR}" ]] && CDB_ARGS+=(--generated-src-dir "${GENERATED_SRC_DIR}")
    if to_sarif.py compile-db "${CDB_ARGS[@]}"; then
      CDB_DIR="${TMP_DIR}/cdb"
      CPPCHECK_CDB_DIR="${TMP_DIR}/cdb-cppcheck"
    else
      echo "::warning::Could not normalize compile_commands.json; using it as is."
    fi
  fi

  # With a compile database, only its translation units are analyzed: the others are not built in this
  # configuration (optional features), and clang-tidy would guess their flags from a neighbouring file.
  CPP_TARGETS=${#CPP_FILES[@]}
  if [[ -n "${CDB_DIR}" ]]; then
    declare -A IN_CDB=()
    while IFS= read -r src; do IN_CDB["${src}"]=1; done < <(jq -r '.[].file' "${CDB_DIR}/compile_commands.json")
    BUILT=() NOT_BUILT=()
    for f in "${CPP_FILES[@]}"; do
      if [[ -n "${IN_CDB["${WORKSPACE}/${f}"]:-}" ]]; then BUILT+=("${f}"); else NOT_BUILT+=("${f}"); fi
    done
    if [[ ${#BUILT[@]} -eq 0 ]]; then
      echo "::warning::No target file is in compile_commands.json (wrong CDB_SRC_PREFIX?); analysing all files with guessed flags."
      [[ "${SCAN_SCOPE}" == "full" ]] && printf "(all C/C++ files)\tno file is in compile_commands.json\n" >> "${REPORT_DIR}/health.tsv"
    elif [[ ${#NOT_BUILT[@]} -gt 0 ]]; then
      log "    ${#NOT_BUILT[@]} of ${#CPP_FILES[@]} file(s) not in compile_commands.json (not built in this configuration)"
      for f in "${NOT_BUILT[@]}"; do
        printf "compile-db\t%s\tnot in compile_commands.json (not built in this configuration)\n" "${f}" >> "${NOT_ANALYZED}"
      done
      CPP_FILES=("${BUILT[@]}")
    fi
  fi

  TIDY_ARGS=(--quiet "--header-filter=^${WORKSPACE}/.*")
  [[ -n "${CDB_DIR}" ]] && TIDY_ARGS+=(-p "${CDB_DIR}")
  if [[ -n "${GENERATED_SRC_DIR:-}" && -d "${GENERATED_SRC_DIR}" ]]; then
    # Generated files appear inside the workspace, where the build had them: quoted includes such as
    # "gen-cpp/X.h" next to a source or header resolve as in the build, and findings keep workspace paths.
    jq -n --arg ws "${WORKSPACE}" --arg gen "${GENERATED_SRC_DIR}" \
      '{version: 0, "case-sensitive": "true", "overlay-relative": false, "redirecting-with": "fallthrough",
        roots: [{type: "directory-remap", name: $ws, "external-contents": $gen}]}' > "${TMP_DIR}/gen-overlay.yaml"
    TIDY_ARGS+=("--vfsoverlay=${TMP_DIR}/gen-overlay.yaml")
  fi
  if [[ -f "${WORKSPACE}/.clang-tidy" ]]; then
    log "    using repository .clang-tidy configuration"
  else
    TIDY_ARGS+=(--allow-enabling-analyzer-alpha-checkers "--checks=${CLANG_TIDY_CHECKS}" "--warnings-as-errors=${CLANG_TIDY_WERROR}")
  fi
  limits=""
  [[ "${CLANG_TIDY_MAX_MEM_MB}" -gt 0 ]] && limits+=", memory limit ${CLANG_TIDY_MAX_MEM_MB} MB"
  [[ "${CLANG_TIDY_FILE_TIMEOUT}" -gt 0 ]] && limits+=", timeout ${CLANG_TIDY_FILE_TIMEOUT} s"
  log "    ${JOBS} parallel job(s)${limits:+ (clang-tidy per file${limits})}"
  # The errors of files that could not be analyzed are kept for diagnosis (to_sarif.py tidy-errors).
  mkdir -p "${REPORT_DIR}/not-analyzed-logs"
  : > "${TMP_DIR}/tidy-progress"
  TIDY_TOTAL=${#CPP_FILES[@]}
  export TMP_DIR REPORT_DIR CLANG_TIDY_MAX_MEM_MB CLANG_TIDY_FILE_TIMEOUT NOT_ANALYZED TIDY_TOTAL
  # shellcheck disable=SC2016  # the script is expanded by the inner bash, not here
  printf '%s\0' "${CPP_FILES[@]}" | xargs -0 -n 1 -P "${JOBS}" bash -c '
    file="${!#}"
    out="${TMP_DIR}/tidy-$(printf %s "${file}" | md5sum | cut -c1-16).txt"
    if [[ "${CLANG_TIDY_MAX_MEM_MB}" -gt 0 ]]; then
      ulimit -v "$(( CLANG_TIDY_MAX_MEM_MB * 1024 ))" 2>/dev/null || true
    fi
    limit=()
    [[ "${CLANG_TIDY_FILE_TIMEOUT}" -gt 0 ]] && limit=(timeout --kill-after=10 "${CLANG_TIDY_FILE_TIMEOUT}")
    log="${REPORT_DIR}/not-analyzed-logs/$(printf %s "${file}" | tr / _).txt"
    SECONDS=0
    "${limit[@]}" clang-tidy "${@:1:$#-1}" "${file}" > "${out}" 2>&1
    rc=$?
    elapsed=${SECONDS}
    reason=""
    # Exit code 1 also means "findings promoted to errors"; only signals and these messages mean no analysis.
    if [[ ${#limit[@]} -gt 0 && ( ${rc} -eq 124 || ${rc} -eq 137 ) ]]; then
      reason="timeout after ${CLANG_TIDY_FILE_TIMEOUT}s"
      # Partial output is not reported as findings; the last lines show where clang-tidy was.
      { echo "clang-tidy did not finish within ${CLANG_TIDY_FILE_TIMEOUT} s and was stopped. Last output:"
        tail -n 40 "${out}"; } > "${log}"
      : > "${out}"
    elif [[ ${rc} -ge 128 ]] || grep -qE "^(LLVM ERROR: out of memory|terminate called after throwing an instance of .std::bad_alloc)" "${out}"; then
      reason="crashed or out of memory (exit ${rc})"
    elif [[ ${rc} -gt 1 ]]; then
      reason="clang-tidy exited with code ${rc}"
    elif grep -q "^Error while processing " "${out}"; then
      reason="compiler errors (clang-diagnostic-error)"
    fi
    if [[ -n "${reason}" ]]; then
      printf "clang-tidy\t%s\t%s\n" "${file}" "${reason}" >> "${NOT_ANALYZED}"
      [[ -s "${log}" ]] || to_sarif.py tidy-errors --input "${out}" > "${log}"
    fi
    done_count=$(flock "${TMP_DIR}/tidy-progress" bash -c "echo >> \"\$1\"; wc -l < \"\$1\"" _ "${TMP_DIR}/tidy-progress")
    printf "    [%d/%d] %s %ds%s\n" "${done_count}" "${TIDY_TOTAL}" "${file}" "${elapsed}" "${reason:+ (${reason})}"
    exit 0
  ' _ "${TIDY_ARGS[@]}" || exit 2
  rmdir "${REPORT_DIR}/not-analyzed-logs" 2>/dev/null
  failed=$(grep -c "^clang-tidy	" "${NOT_ANALYZED}")
  if [[ "${failed}" -gt 0 ]]; then
    echo "::warning::clang-tidy could not analyze ${failed} of ${#CPP_FILES[@]} file(s): see not-analyzed.tsv and not-analyzed-logs/."
  fi
  cat "${TMP_DIR}"/tidy-*.txt > "${TMP_DIR}/clang-tidy.txt" 2>/dev/null
  grep -E ': (warning|error):' "${TMP_DIR}/clang-tidy.txt" | sort -u || true
  to_sarif.py convert --tool clang-tidy --input "${TMP_DIR}/clang-tidy.txt" \
    --output "${REPORT_DIR}/clang-tidy.sarif" --workspace "${WORKSPACE}" || exit 2

  CPPCHECK_ARGS=(
    "--enable=warning,style,performance,portability"
    --inline-suppr
    --quiet
    --suppress=missingIncludeSystem
    --suppress=missingInclude
    --suppress=unusedFunction
    --suppress=checkersReport
    --suppress=unmatchedSuppression
    --output-format=sarif
  )
  # Cppcheck gets the include directories of internal libraries only (see to_sarif.py compile-db).
  [[ -n "${CPPCHECK_CDB_DIR}" ]] && CDB_DIR="${CPPCHECK_CDB_DIR}"
  CPPCHECK_INCLUDES=()
  if [[ -z "${CDB_DIR}" ]]; then
    while IFS= read -r inc; do CPPCHECK_INCLUDES+=(-I "${inc}"); done < <(find . -type d -name include -not -path './.git/*' | head -n 20)
  fi
  if [[ "${CPPCHECK_FILE_TIMEOUT}" -gt 0 ]]; then
    # One Cppcheck process per file: a file that does not finish in time is listed as not analyzed.
    mkdir -p "${TMP_DIR}/cppcheck"
    export CPPCHECK_FILE_TIMEOUT CDB_DIR WORKSPACE
    # shellcheck disable=SC2016  # the script is expanded by the inner bash, not here
    printf '%s\0' "${CPP_FILES[@]}" | xargs -0 -n 1 -P "${JOBS}" bash -c '
      file="${!#}"
      target=("${file}")
      [[ -n "${CDB_DIR}" ]] && target=("--project=${CDB_DIR}/compile_commands.json" "--file-filter=${WORKSPACE}/${file}")
      out="${TMP_DIR}/cppcheck/$(printf %s "${file}" | md5sum | cut -c1-16).sarif"
      timeout --kill-after=10 "${CPPCHECK_FILE_TIMEOUT}" cppcheck "${@:1:$#-1}" -j 1 "--output-file=${out}" "${target[@]}"
      rc=$?
      if [[ ${rc} -eq 124 || ${rc} -eq 137 ]]; then
        rm -f "${out}"
        printf "cppcheck\t%s\ttimeout after %ss\n" "${file}" "${CPPCHECK_FILE_TIMEOUT}" >> "${NOT_ANALYZED}"
      elif [[ ${rc} -ne 0 || ! -s "${out}" ]]; then
        printf "cppcheck\t%s\tfailed to produce a complete report (exit %s)\n" "${file}" "${rc}" >> "${NOT_ANALYZED}"
        exit 1
      fi
      exit 0
    ' _ "${CPPCHECK_ARGS[@]}" "${CPPCHECK_INCLUDES[@]}"
    batch_rc=$?
    to_sarif.py merge --output "${REPORT_DIR}/cppcheck.sarif" "${TMP_DIR}"/cppcheck/*.sarif
    merge_rc=$?
    REQUIRED_TOOLS+=(--required-tool cppcheck "$((batch_rc != 0 ? batch_rc : merge_rc))")
  else
    if [[ -n "${CDB_DIR}" ]]; then
      CPPCHECK_TARGETS=("--project=${CDB_DIR}/compile_commands.json")
      for f in "${CPP_FILES[@]}"; do CPPCHECK_TARGETS+=("--file-filter=${WORKSPACE}/${f}"); done
    else
      CPPCHECK_TARGETS=("${CPP_FILES[@]}")
    fi
    cppcheck "${CPPCHECK_ARGS[@]}" -j "${JOBS}" "${CPPCHECK_INCLUDES[@]}" "--output-file=${REPORT_DIR}/cppcheck.sarif" \
      "${CPPCHECK_TARGETS[@]}"
    REQUIRED_TOOLS+=(--required-tool cppcheck "$?")
  fi

  if [[ "${ENABLE_MISRA}" == "true" ]]; then
    MISRA_FILES=()
    for f in "${CPP_FILES[@]}"; do [[ "${f}" == *.c ]] && MISRA_FILES+=("${f}"); done
    if [[ ${#MISRA_FILES[@]} -gt 0 ]]; then
      log "[C/C++] Cppcheck MISRA C:2012 addon on ${#MISRA_FILES[@]} C file(s)"
      # MISRA violations are emitted with Cppcheck severity "style", so it must be enabled.
      cppcheck --addon=misra --enable=style --quiet -j "${JOBS}" --suppress=missingIncludeSystem --suppress=missingInclude \
        --output-format=sarif "--output-file=${TMP_DIR}/misra.sarif" "${MISRA_FILES[@]}"
      jq '.runs[].results |= map(select(.ruleId | test("^misra-c20")))' "${TMP_DIR}/misra.sarif" \
        > "${REPORT_DIR}/cppcheck-misra.sarif" 2>/dev/null || true
    fi
  fi
fi

# ---------------------------------------------------------------------------
# 2. Python: Ruff + Bandit (+ Vulture dead code)
# ---------------------------------------------------------------------------
has_ruff_config() {
  [[ -f ruff.toml || -f .ruff.toml ]] || grep -qE '^\[tool\.ruff' pyproject.toml 2>/dev/null
}

if [[ ${#PY_FILES[@]} -gt 0 ]]; then
  log "[Python] Ruff + Bandit on ${#PY_FILES[@]} file(s)"
  RUFF_RULES=()
  if has_ruff_config; then
    log "    using repository Ruff configuration"
  else
    RUFF_RULES=(--select "${RUFF_SELECT}")
  fi
  ruff check --no-cache --exit-zero "${RUFF_RULES[@]}" --output-format=sarif \
    "--output-file=${REPORT_DIR}/ruff.sarif" "${PY_FILES[@]}"
  REQUIRED_TOOLS+=(--required-tool ruff "$?")
  ruff check --no-cache --exit-zero "${RUFF_RULES[@]}" --output-format=concise "${PY_FILES[@]}" | tail -n 40

  BANDIT_ARGS=(--exit-zero -q -ll -ii -f sarif -o "${REPORT_DIR}/bandit.sarif")
  grep -qE '^\[tool\.bandit' pyproject.toml 2>/dev/null && BANDIT_ARGS+=(-c pyproject.toml)
  bandit "${BANDIT_ARGS[@]}" "${PY_FILES[@]}" >/dev/null 2>&1
  REQUIRED_TOOLS+=(--required-tool bandit "$?")

  if [[ ${#REPO_PY_FILES[@]} -gt 0 ]]; then
    log "[Python] Vulture dead-code analysis over ${#REPO_PY_FILES[@]} repository file(s)"
    VULTURE_EXTRA=()
    [[ -f vulture_whitelist.py ]] && VULTURE_EXTRA+=(vulture_whitelist.py)
    vulture --min-confidence "${VULTURE_MIN_CONFIDENCE}" "${REPO_PY_FILES[@]}" "${VULTURE_EXTRA[@]}" > "${TMP_DIR}/vulture.txt" 2>&1
    to_sarif.py convert --tool vulture --input "${TMP_DIR}/vulture.txt" \
      --output "${REPORT_DIR}/vulture.sarif" --workspace "${WORKSPACE}"
  fi
fi

# ---------------------------------------------------------------------------
# 3. Bash: ShellCheck
# ---------------------------------------------------------------------------
if [[ ${#SH_FILES[@]} -gt 0 ]]; then
  log "[Bash] ShellCheck on ${#SH_FILES[@]} file(s)"
  # One file per process: when a sourced file (e.g. a 8k-line library) is passed together with
  # its callers, ShellCheck re-analyses it for every caller.
  # Separate outputs avoid interleaving large JSON arrays from parallel workers.
  mkdir -p "${TMP_DIR}/shellcheck" || exit 2
  # shellcheck disable=SC2016  # worker arguments are expanded in the child shell
  printf '%s\0' "${SH_FILES[@]}" | xargs -0 -n 1 -P "${JOBS}" bash -c '
    out="$1/report.$(printf %s "$3" | md5sum | cut -c1-16)"
    shellcheck --severity="$2" -f json -- "$3" > "$out"
    rc=$?
    # Exit 1 means ShellCheck found an issue in the script.
    [[ ${rc} -le 1 && -s "$out" ]]
  ' _ "${TMP_DIR}/shellcheck" "${SHELLCHECK_SEVERITY}"
  REQUIRED_TOOLS+=(--required-tool shellcheck "$?")
  cat "${TMP_DIR}"/shellcheck/report.* > "${TMP_DIR}/shellcheck.json" || exit 2
  jq -r '.[] | "\(.file):\(.line):\(.column): \(.level): \(.message) [SC\(.code)]"' \
    "${TMP_DIR}/shellcheck.json" 2>/dev/null | head -n 40
  to_sarif.py convert --tool shellcheck --input "${TMP_DIR}/shellcheck.json" \
    --output "${REPORT_DIR}/shellcheck.sarif" --workspace "${WORKSPACE}" || exit 2
fi

# ---------------------------------------------------------------------------
# 4. Taint / data-flow: Opengrep (always repository-wide for cross-file flows)
# ---------------------------------------------------------------------------
if [[ $(( ${#CPP_FILES[@]} + ${#PY_FILES[@]} + ${#SH_FILES[@]} )) -gt 0 ]]; then
  log "[Taint] Opengrep cross-file taint analysis (repository-wide)"
  OG_ARGS=(scan --quiet -j "${JOBS}" --timeout 60 --config "${RULES_DIR}" "--sarif-output=${REPORT_DIR}/opengrep.sarif")
  [[ -d "${WORKSPACE}/.opengrep" ]] && OG_ARGS+=(--config "${WORKSPACE}/.opengrep")
  for dir in "${EXCLUDES[@]}"; do [[ -n "${dir}" ]] && OG_ARGS+=(--exclude "${dir}"); done
  timeout --kill-after=10 "${OPENGREP_TIMEOUT}" opengrep "${OG_ARGS[@]}" --enable-interfile \
    --interfile-depth "${OPENGREP_INTERFILE_DEPTH}" "${WORKSPACE}" > "${TMP_DIR}/opengrep.txt" 2>&1
  OG_RC=$?
  if [[ ${OG_RC} -eq 124 || ${OG_RC} -ge 128 ]]; then
    reason="cross-file taint analysis stopped after ${OPENGREP_TIMEOUT}s"
    [[ ${OG_RC} -ne 124 ]] && reason="cross-file taint analysis crashed or out of memory (exit ${OG_RC})"
    echo "::warning::Opengrep: ${reason}; repeated file by file."
    printf "opengrep\t(flows between files)\t%s\n" "${reason}" >> "${NOT_ANALYZED}"
    rm -f "${REPORT_DIR}/opengrep.sarif"
    opengrep "${OG_ARGS[@]}" "${WORKSPACE}" > "${TMP_DIR}/opengrep.txt" 2>&1
    OG_RC=$?
  fi
  REQUIRED_TOOLS+=(--required-tool opengrep "${OG_RC}")
  if [[ ${OG_RC} -ne 0 ]]; then
    echo "::warning::Opengrep exited with code ${OG_RC}"
    tail -n 20 "${TMP_DIR}/opengrep.txt"
  fi
fi

# ---------------------------------------------------------------------------
# 5. Secrets: Gitleaks (PR commit range, never line-filtered)
# ---------------------------------------------------------------------------
GL_ARGS=(--no-banner --redact --exit-code 0 --report-format sarif --report-path "${REPORT_DIR}/gitleaks.sarif")
if [[ ! -f "${WORKSPACE}/.gitleaks.toml" ]]; then
  GL_ARGS+=(--config "${GITLEAKS_CONFIG:-/opt/scanner/gitleaks.toml}")
fi
if [[ "${SCAN_SCOPE}" == "full" ]]; then
  log "[Secrets] Gitleaks over the working tree"
  gitleaks dir "${GL_ARGS[@]}" "${WORKSPACE}"
else
  log "[Secrets] Gitleaks over commits ${DIFF_BASE}..HEAD"
  gitleaks git "${GL_ARGS[@]}" --log-opts="${DIFF_BASE}..HEAD" "${WORKSPACE}"
fi
REQUIRED_TOOLS+=(--required-tool gitleaks "$?")

# ---------------------------------------------------------------------------
# 6. Duplication: jscpd (repository-wide, filtered to clones touching changes)
# ---------------------------------------------------------------------------
log "[Duplication] jscpd (repository-wide)"
JSCPD_IGNORE=""
for dir in "${EXCLUDES[@]}"; do [[ -n "${dir}" ]] && JSCPD_IGNORE+="**/${dir}/**,"; done
jscpd \
  --min-lines 5 \
  --min-tokens 50 \
  --format "c,cpp,python,bash" \
  --gitignore \
  --ignore "${JSCPD_IGNORE%,}" \
  --reporters console,sarif \
  --output "${TMP_DIR}/jscpd" \
  "${WORKSPACE}" | grep -vE 'Auto-refactor|Support jscpd' || true
[[ -f "${TMP_DIR}/jscpd/jscpd-sarif.json" ]] && mv -f "${TMP_DIR}/jscpd/jscpd-sarif.json" "${REPORT_DIR}/jscpd.sarif"

# ---------------------------------------------------------------------------
# Normalize, filter to changed code, evaluate gate
# ---------------------------------------------------------------------------
# Severity policy. Only level "error" blocks by default (GATE_LEVELS=error):
#   error   - memory safety, UB, taint, vulnerabilities, secrets, crashing Python bugs, dangerous shell
#   warning - likely issues worth a look (medium Bandit, most Ruff bug patterns, ShellCheck warnings)
#   note    - style, naming, complexity, duplication, dead code, MISRA, anything in test/example paths
# For each report the first matching --rule-level wins.
LEVEL_ARGS=(
  --rule-level "gitleaks:.*=error"
  --rule-level "clang-tidy:${CLANG_TIDY_WARNING_RULES}=warning"
  --rule-level "ruff:${RUFF_BLOCKING_RULES}=error"
  --rule-level "ruff:${RUFF_ADVISORY_RULES}=note"
  --rule-level "ruff:.*=warning"
  --rule-level "bandit:${BANDIT_WARNING_RULES}=warning"
  --rule-level "shellcheck:${SHELLCHECK_BLOCKING_RULES}=error"
  --rule-level "shellcheck:${SHELLCHECK_ADVISORY_RULES}=note"
  --rule-level "opengrep:${OPENGREP_BLOCKING_RULES}=error"
  --rule-level "cppcheck:${CPPCHECK_ADVISORY_RULES}=note"
  --rule-level "cppcheck:${CPPCHECK_WARNING_RULES}=warning"
)
[[ "${FAIL_ON_DUPLICATION}" == "true" ]] && LEVEL_ARGS+=(--rule-level "jscpd:.*=error")
# Build output and generated files (configure, libtool, ...) are not part of the code under review.
git ls-files > "${TMP_DIR}/tracked-files.txt"
# Excluded code reaches the reports through #include.
while IFS= read -r f; do is_excluded "${f}" && printf '%s\n' "${f}"; done \
  < "${TMP_DIR}/tracked-files.txt" > "${TMP_DIR}/excluded-files.txt"
# In a pull request Gitleaks reads commits: a secret in a file that was deleted again is still exposed.
KEEP_UNTRACKED=()
[[ "${SCAN_SCOPE}" != "full" ]] && KEEP_UNTRACKED=(--keep-untracked gitleaks)
to_sarif.py normalize --report-dir "${REPORT_DIR}" --workspace "${WORKSPACE}" \
  --tracked-files "${TMP_DIR}/tracked-files.txt" "${KEEP_UNTRACKED[@]}" --excluded-files "${TMP_DIR}/excluded-files.txt" \
  --not-analyzed "${NOT_ANALYZED}" --parse-failure-rule "cppcheck:${CPPCHECK_PARSE_FAILURE_RULES}" \
  --demote cppcheck:warning=note \
  "${LEVEL_ARGS[@]}" "${REQUIRED_TOOLS[@]}" \
  --advisory-paths "${ADVISORY_PATHS}" || exit 2
policy.py suppress --report-dir "${REPORT_DIR}" --workspace "${WORKSPACE}" --scope "${SCAN_SCOPE}" \
  --not-analyzed "${NOT_ANALYZED}" --config "${WORKSPACE}/.gandalf.yml" || exit 3
HEALTH_ARGS=(--cpp-analyzed "${TIDY_TOTAL:-0}")
[[ "${SCAN_SCOPE}" != "full" ]] && HEALTH_ARGS+=(--diff-base "${DIFF_BASE}")
policy.py health --report-dir "${REPORT_DIR}" --workspace "${WORKSPACE}" --not-analyzed "${NOT_ANALYZED}" "${HEALTH_ARGS[@]}" || exit 2
if [[ "${SCAN_SCOPE}" != "full" ]]; then
  to_sarif.py filter --report-dir "${REPORT_DIR}" --workspace "${WORKSPACE}" \
    --diff-base "${DIFF_BASE}" --scope "${SCAN_SCOPE}" --exempt gitleaks --not-analyzed "${NOT_ANALYZED}" || exit 2
fi
GATE_ARGS=(--report-dir "${REPORT_DIR}" --workspace "${WORKSPACE}" --not-analyzed "${NOT_ANALYZED}"
           --levels "${GATE_LEVELS}" --advisory "${ADVISORY_TOOLS}" --mode "${GATE_MODE}" --enforced-rules "${ENFORCED_RULES}")
policy.py gate "${GATE_ARGS[@]}" --scope "${SCAN_SCOPE}" --health "${HEALTH_GATE}" --cpp-files "${CPP_TARGETS:-0}" \
  --scanner-version "${SCANNER_VERSION:-dev}" --commit "$(git rev-parse --short HEAD)" \
  --image "${SCANNER_IMAGE_ID:-}" --baseline "${BASELINE_DIR:-}" --diff-base "${DIFF_BASE}"
GATE_RC=$?
policy.py html "${GATE_ARGS[@]}" --meta "Commit $(git rev-parse --short HEAD) · scope ${SCAN_SCOPE} · Gandalf ${SCANNER_VERSION:-dev}"
[[ "${GITHUB_ACTIONS:-}" == "true" ]] && policy.py annotate "${GATE_ARGS[@]}"
{
  echo
  echo "<sub>Gandalf \`${SCANNER_VERSION:-dev}\` · configuration: \`${CONFIG_SOURCE}\` ·"
  echo "[how to read and suppress findings](${SCANNER_DOCS_URL:-docs/USAGE.md}#suppressing-findings)</sub>"
} >> "${REPORT_DIR}/summary.md"

chmod -R a+rwX "${REPORT_DIR}" 2>/dev/null || true
exit "${GATE_RC}"
