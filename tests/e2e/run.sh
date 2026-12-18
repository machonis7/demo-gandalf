#!/usr/bin/env bash
# End-to-end test of the scanner image: builds a throw-away git repository with a "legacy"
# commit on main and a "pull request" commit, runs the image and checks the gate result.
# Usage: tests/e2e/run.sh <image>
set -euo pipefail

IMAGE="${1:?usage: run.sh <image>}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT
FAILURES=0
REPORTS="${WORK}/repo/sarif-reports"

owner() { stat -c %u "$1" 2>/dev/null || stat -f %u "$1"; }

check() {
  local description="$1"; shift
  if "$@"; then
    echo "  ok   ${description}"
  else
    echo "  FAIL ${description}"
    FAILURES=$((FAILURES + 1))
  fi
}

sarif_query() {  # sarif_query <report> <ruleId|""> <uri|""> -> exit 0 when a matching result exists
  python3 - "${REPORTS}/$1.sarif" "$2" "$3" <<'PY'
import json, sys
path, rule, uri = sys.argv[1:4]
try:
    runs = json.load(open(path))["runs"]
except (OSError, ValueError):
    sys.exit(1)
for run in runs:
    for r in run.get("results") or []:
        loc = r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        if (not rule or r.get("ruleId") == rule) and (not uri or loc == uri):
            sys.exit(0)
sys.exit(1)
PY
}
has_rule() { sarif_query "$1" "$2" "${3:-}"; }
lacks_uri() { ! sarif_query "$1" "" "$2"; }
level_is() {  # level_is <report> <ruleId> <level>
  python3 - "${REPORTS}/$1.sarif" "$2" "$3" <<'PY'
import json, sys
path, rule, level = sys.argv[1:4]
runs = json.load(open(path))["runs"]
levels = {r.get("level") for run in runs for r in run.get("results") or [] if r.get("ruleId") == rule}
sys.exit(0 if levels == {level} else 1)
PY
}

USER_ARGS=(--user "$(id -u):$(id -g)")
run_scanner() {
  docker run --rm "${USER_ARGS[@]}" \
    -e BASE_REF=main -e GITHUB_WORKSPACE=/workspace \
    -v "${WORK}/repo:/workspace" -w /workspace "${IMAGE}" > "${WORK}/scan.log" 2>&1
}

git_commit() {
  git -C "${WORK}/repo" add -A
  git -C "${WORK}/repo" -c user.name=e2e -c user.email=e2e@example.com commit -q -m "$1"
}

mkdir -p "${WORK}/repo"
git -C "${WORK}/repo" init -q -b main
echo "sarif-reports/" >> "${WORK}/repo/.git/info/exclude"  # reports are never committed
cp -R "${HERE}/base/." "${WORK}/repo/"
git_commit "legacy baseline"
git -C "${WORK}/repo" update-ref refs/remotes/origin/main HEAD

echo "Scenario 1: pull request with new defects"
git -C "${WORK}/repo" checkout -q -b feature
cp -R "${HERE}/pr/." "${WORK}/repo/"
git_commit "feature with defects"
set +e; run_scanner; rc=$?; set -e
check "gate fails (exit 1)" test "${rc}" -eq 1
check "clang-tidy: null dereference" has_rule clang-tidy clang-analyzer-core.NullDereference src/main.cpp
check "cppcheck: null pointer" has_rule cppcheck nullPointer src/main.cpp
check "opengrep: C++ command injection taint" has_rule opengrep c-taint-command-injection src/main.cpp
check "opengrep: Python command injection taint" has_rule opengrep py-taint-command-injection app/api.py
check "bandit: shell=True" has_rule bandit B602 app/api.py
check "shellcheck: ls iteration" has_rule shellcheck SC2045 scripts/deploy.sh
check "gitleaks: password literal" has_rule gitleaks hardcoded-password app/api.py
check "secrets are level error (blocking)" level_is gitleaks hardcoded-password error
check "ShellCheck SC2045 is level error" level_is shellcheck SC2045 error
check "legacy C++ leak not reported" lacks_uri clang-tidy src/legacy.cpp
check "legacy C++ leak not reported (cppcheck)" lacks_uri cppcheck src/legacy.cpp
check "legacy Python file not reported" lacks_uri bandit app/legacy.py
check "summary written" test -s "${WORK}/repo/sarif-reports/summary.md"
check "reports owned by caller" test "$(owner "${WORK}/repo/sarif-reports/summary.md")" -eq "$(id -u)"

echo "Scenario 2: clean change in a legacy file"
git -C "${WORK}/repo" checkout -q main
git -C "${WORK}/repo" checkout -q -b clean
rm -rf "${WORK}/repo/sarif-reports"
cp "${HERE}/pr/src/legacy.cpp" "${WORK}/repo/src/legacy.cpp"
git_commit "clean change"
set +e; run_scanner; rc=$?; set -e
check "gate passes (exit 0)" test "${rc}" -eq 0

echo "Scenario 3: default user (no --user flag) drops root to the workspace owner"
rm -rf "${WORK}/repo/sarif-reports"
USER_ARGS=()
set +e; run_scanner; rc=$?; set -e
check "gate passes (exit 0)" test "${rc}" -eq 0
check "reports owned by workspace owner" test "$(owner "${WORK}/repo/sarif-reports/summary.md")" -eq "$(id -u)"
check "analysis did not run as root" bash -c "! grep -q 'running the analysis as root' '${WORK}/scan.log'"
# An arbitrary uid without an /etc/passwd entry in the image (e.g. CI runner uid 1001, Jenkins agents).
rm -rf "${WORK}/repo/sarif-reports"
chmod -R a+rwX "${WORK}/repo"
USER_ARGS=(--user 54321:54321)
set +e; run_scanner; rc=$?; set -e
check "arbitrary uid 54321 (no passwd entry) scans successfully" test "${rc}" -eq 0
# Docker Desktop maps the owner of bind-mounted files to the local user.
[[ "$(uname)" == "Darwin" ]] || check "reports written as uid 54321" test "$(owner "${WORK}/repo/sarif-reports/summary.md")" -eq 54321
rm -rf "${WORK}/repo/sarif-reports"

echo "Scenario 4: extension points (pip, npm) are available"
check "pip available" docker run --rm --entrypoint /opt/scanner-venv/bin/pip "${IMAGE}" --version
check "npm available" docker run --rm --entrypoint /opt/node/bin/npm "${IMAGE}" --version

echo "Scenario 5: a pull request cannot weaken its own gate via .scanner.env"
git -C "${WORK}/repo" checkout -q feature
git -C "${WORK}/repo" checkout -q -b weaken
rm -rf "${WORK}/repo/sarif-reports"
echo "GATE_LEVELS=none" > "${WORK}/repo/.scanner.env"
git_commit "try to disable the gate"
USER_ARGS=(--user "$(id -u):$(id -g)")
set +e; run_scanner; rc=$?; set -e
check "gate still fails (exit 1)" test "${rc}" -eq 1
check "change announced as effective after merge" grep -q "takes effect after merge" "${WORK}/scan.log"

echo "Scenario 6: .scanner.env from the target branch is applied"
git -C "${WORK}/repo" checkout -q main
rm -rf "${WORK}/repo/sarif-reports"
printf '# Repository settings\nGATE_LEVELS="none"\nEXCLUDE_DIRS=.git,app\n' > "${WORK}/repo/.scanner.env"
git_commit "report-only mode"
git -C "${WORK}/repo" update-ref refs/remotes/origin/main HEAD
git -C "${WORK}/repo" checkout -q feature
git -C "${WORK}/repo" -c user.name=e2e -c user.email=e2e@example.com rebase -q main
set +e; run_scanner; rc=$?; set -e
check "gate passes in report-only mode (exit 0)" test "${rc}" -eq 0
check "findings still reported" has_rule clang-tidy clang-analyzer-core.NullDereference src/main.cpp
check "EXCLUDE_DIRS applied" lacks_uri bandit app/api.py
check "config source shown" grep -q "Configuration: origin/main:.scanner.env" "${WORK}/scan.log"

echo "Scenario 7: compile_commands.json from the project's own configure step (docs/USAGE.md)"
git -C "${WORK}/repo" checkout -q -B real-build feature
rm -rf "${WORK}/repo/sarif-reports" "${WORK}/repo/.scanner.env"
docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -v "${WORK}/repo:${WORK}/repo" -w "${WORK}/repo" \
  --entrypoint cmake "${IMAGE}" -S . -B build -G Ninja -DCMAKE_EXPORT_COMPILE_COMMANDS=ON > "${WORK}/cmake.log" 2>&1
set +e
docker run --rm -v "${WORK}/repo:${WORK}/repo" -w "${WORK}/repo" -e GITHUB_WORKSPACE="${WORK}/repo" \
  -e BASE_REF=main -e GATE_LEVELS=error,warning -e COMPILE_COMMANDS_DIR=build "${IMAGE}" > "${WORK}/scan.log" 2>&1
rc=$?
set -e
check "gate fails (exit 1)" test "${rc}" -eq 1
check "project compile_commands.json used" grep -q "compile_commands.json: build" "${WORK}/scan.log"
check "clang-tidy finding with project database" has_rule clang-tidy clang-analyzer-core.NullDereference src/main.cpp

echo "Scenario 8: make/autotools layout (relative paths, compile directory src/) and generated files"
git -C "${WORK}/repo" checkout -q -B make-build feature
rm -rf "${WORK}/repo/sarif-reports" "${WORK}/repo/build"
cat > "${WORK}/repo/compile_commands.json" <<JSON
[{"directory": "${WORK}/repo/src", "file": "${WORK}/repo/src/main.cpp", "arguments": ["c++", "-I.", "-std=c++17", "-c", "-o", "main.o", "main.cpp"]},
 {"directory": "${WORK}/repo/src", "file": "legacy.cpp", "arguments": ["c++", "-I.", "-std=c++17", "-c", "-o", "legacy.o", "legacy.cpp"]}]
JSON
# Untracked, generated shell script as produced by autotools (must never be reported).
# shellcheck disable=SC2016  # literal script content (same pattern as autotools' libtool)
printf '#!/bin/sh\nsp=" "\nnl="\n"\nIFS="$sp\t$nl"\nfor f in $(ls); do echo $f; done\n' > "${WORK}/repo/libtool"
cp "${WORK}/repo/libtool" "${WORK}/repo/scripts/generated.sh"
git -C "${WORK}/repo" add scripts/generated.sh
git -C "${WORK}/repo" -c user.name=e2e -c user.email=e2e@example.com commit -q -m "tracked copy of the generated script"
set +e
docker run --rm -v "${WORK}/repo:${WORK}/repo" -w "${WORK}/repo" -e GITHUB_WORKSPACE="${WORK}/repo" \
  -e BASE_REF=main -e GATE_LEVELS=error,warning -e SCAN_SCOPE=full -e COMPILE_COMMANDS_DIR=. "${IMAGE}" > "${WORK}/scan.log" 2>&1
set -e
check "clang-tidy finding mapped to src/main.cpp" has_rule clang-tidy clang-analyzer-core.NullDereference src/main.cpp
check "same content in a tracked file is reported (opengrep)" has_rule opengrep bash.lang.security.ifs-tampering scripts/generated.sh
check "untracked generated script not reported (opengrep)" lacks_uri opengrep libtool
check "untracked generated script not reported (shellcheck)" lacks_uri shellcheck libtool
rm -f "${WORK}/repo/compile_commands.json" "${WORK}/repo/libtool"

echo "Scenario 9: custom Opengrep rules pass their annotated tests (tests/rules, ruleid/ok comments)"
rule_tests() {
  docker run --rm "${USER_ARGS[@]}" --entrypoint sh -v "${HERE}/../rules:/rule-tests:ro" "${IMAGE}" -c \
    'set -e; d=$(mktemp -d); for t in /rule-tests/*; do s=$(basename "${t%.*}");
       cp "/opt/scanner/rules/custom/${s}.yaml" "${t}" "${d}/"; done; opengrep test "${d}"' > "${WORK}/rules.log" 2>&1 \
    && grep -q "All tests passed" "${WORK}/rules.log"
}
check "rule tests pass" rule_tests

echo "Scenario 10: build-server mode (build server): read-only sources, build paths, reports outside the workspace"
git -C "${WORK}/repo" checkout -q -B build-server feature
rm -rf "${WORK}/repo/sarif-reports"
printf 'int broken( {\n' > "${WORK}/repo/src/broken.cpp"
# Generated file with a shell shebang, skipped by extension (the build server excludes *.thrift).
# shellcheck disable=SC2016  # literal script content
printf '#!/bin/sh\nfor f in $(ls); do echo $f; done\n' > "${WORK}/repo/src/gen.thrift"
git_commit "unparsable translation unit and a generated file"
mkdir -p "${WORK}/cdb" "${WORK}/out"
# Recorded by build-wrapper inside the build container: sources under /build/pkg, GCC-only flags, linker inputs.
python3 - "${WORK}/cdb/compile_commands.json" <<'PY'
import json, sys
flags = ["g++", "-Werror", "-Wl,--as-needed", "-rdynamic", "-I/usr/include", "-I.", "-std=c++17", "-c"]
entries = [{"directory": "/build/pkg", "file": f"/build/pkg/src/{name}.cpp",
            "arguments": flags + ["-o", f"{name}.o", f"src/{name}.cpp", "-lfoo"]}
           for name in ("main", "legacy", "broken")]
json.dump(entries, open(sys.argv[1], "w"))
PY
set +e
docker run --rm --user "$(id -u):$(id -g)" -v "${WORK}/repo:/workspace:ro" -v "${WORK}/cdb:/cdb:ro" \
  -v "${WORK}/out:/out" -e GITHUB_WORKSPACE=/workspace -w /workspace -e SCAN_SCOPE=full -e GATE_LEVELS=none \
  -e SCANNER_OUTPUT_DIR=/out -e COMPILE_COMMANDS_DIR=/cdb -e CDB_SRC_PREFIX=/build/pkg \
  -e SYSROOT_INCLUDE_DIR=/usr/include -e SCANNER_JOBS=2 -e CLANG_TIDY_MAX_MEM_MB=4096 \
  -e CPPCHECK_FILE_TIMEOUT=120 -e EXCLUDE_EXTENSIONS=thrift "${IMAGE}" > "${WORK}/scan.log" 2>&1
rc=$?
set -e
REPORTS="${WORK}/out"
check "report-only scan succeeds on a read-only workspace (exit 0)" test "${rc}" -eq 0
check "nothing written into the workspace" test ! -e "${WORK}/repo/sarif-reports"
check "clang-tidy: build paths remapped, GCC flags sanitized" \
  has_rule clang-tidy clang-analyzer-core.NullDereference src/main.cpp
check "cppcheck: per-file mode merged into one report" has_rule cppcheck nullPointer src/main.cpp
check "unparsable file listed as not analyzed" \
  grep -q $'^clang-tidy\tsrc/broken.cpp\tcompiler errors' "${WORK}/out/not-analyzed.tsv"
check "not analyzed files in the summary" grep -qF 'clang-tidy 1 of 3 C/C++ files (33 %)' "${WORK}/out/summary.md"
check "excluded extension not scanned (shellcheck)" lacks_uri shellcheck src/gen.thrift
REPORTS="${WORK}/repo/sarif-reports"

echo "Scenario 11: shadow mode, .gandalf.yml and analysis health"
policy_scan() {  # policy_scan <docker args...>: pull-request scan of the current branch; sets rc
  rm -rf "${REPORTS}"
  set +e
  docker run --rm --user "$(id -u):$(id -g)" -e BASE_REF=main -e GITHUB_WORKSPACE=/workspace -w /workspace \
    -v "${WORK}/repo:/workspace" "$@" "${IMAGE}" > "${WORK}/scan.log" 2>&1
  rc=$?
  set -e
}
# main is in report-only mode since scenario 6: the locked policy ignores that.
git -C "${WORK}/repo" checkout -q -f -B policy origin/main
cp "${HERE}/pr/src/main.cpp" "${WORK}/repo/src/main.cpp"
git_commit "null dereference"
policy_scan -e POLICY_LOCKED=true -e GATE_MODE=shadow
check "shadow mode reports and passes (exit 0)" test "${rc}" -eq 0
check "finding listed as would block" grep -q '### Would block once enforced' "${REPORTS}/summary.md"
check "HTML report written" test -s "${REPORTS}/report.html"
policy_scan -e POLICY_LOCKED=true
check "locked policy ignores GATE_LEVELS=none (exit 1)" test "${rc}" -eq 1
check "ignored setting announced" grep -q "GATE_LEVELS is part of the central policy" "${WORK}/scan.log"
# shellcheck disable=SC2016  # Markdown fences, not command substitution
sed -n '/^```yaml$/,/^```$/p' "${REPORTS}/summary.md" | sed '/^```/d' > "${WORK}/repo/.gandalf.yml"
git_commit "accept without a reason"
policy_scan -e POLICY_LOCKED=true
check "entry without a reason is rejected (exit 3)" test "${rc}" -eq 3
sed -i.bak 's/<why this is not a defect>/test data, never executed/' "${WORK}/repo/.gandalf.yml"
rm "${WORK}/repo/.gandalf.yml.bak"
git_commit "accept with a reason"
policy_scan -e POLICY_LOCKED=true
check "accepted findings do not block (exit 0)" test "${rc}" -eq 0
policy_scan -e POLICY_LOCKED=true -e OPENGREP_TIMEOUT=0.1
check "cross-file analysis that takes too long is listed" grep -q 'cross-file taint analysis stopped' "${REPORTS}/not-analyzed.tsv"
check "and repeated file by file" test -s "${REPORTS}/opengrep.sarif"
git -C "${WORK}/repo" checkout -q -B secret origin/main
cp "${HERE}/pr/app/api.py" "${WORK}/repo/removed.py"
git_commit "add a password"
git -C "${WORK}/repo" rm -q removed.py
git_commit "remove it again"
policy_scan -e POLICY_LOCKED=true -e GATE_MODE=shadow
check "secret removed in a later commit still blocks (exit 1)" test "${rc}" -eq 1
git -C "${WORK}/repo" checkout -q -B broken origin/main
printf 'int broken( {\n' > "${WORK}/repo/src/main.cpp"
git_commit "does not compile"
policy_scan -e POLICY_LOCKED=true -e GATE_MODE=shadow
check "changed file that cannot be analyzed fails the scan (exit 2)" test "${rc}" -eq 2

echo "Scenario 12: a changed header breaks a caller the pull request does not touch"
git -C "${WORK}/repo" checkout -q -f -B with-lookup origin/main
printf '#pragma once\ninline int* lookup() {\n    static int value = 1;\n    return &value;\n}\n' > "${WORK}/repo/src/lookup.h"
printf '#include "lookup.h"\n\nint main() {\n    int* found = lookup();\n    return *found;\n}\n' > "${WORK}/repo/src/main.cpp"
git_commit "lookup"
git -C "${WORK}/repo" update-ref refs/remotes/origin/main HEAD
policy_scan -e POLICY_LOCKED=true -e GATE_MODE=report -e SCAN_SCOPE=full -e SCANNER_IMAGE_ID=e2e
mkdir "${WORK}/last-full"
cp "${REPORTS}"/{problems.json,result.json,not-analyzed.tsv} "${WORK}/last-full/"
git -C "${WORK}/repo" checkout -q -b null-lookup
printf '#pragma once\ninline int* lookup() {\n    return nullptr;\n}\n' > "${WORK}/repo/src/lookup.h"
git_commit "lookup returns nothing"
policy_scan -e POLICY_LOCKED=true -e SCANNER_IMAGE_ID=e2e -e BASELINE_DIR=/baseline -v "${WORK}/last-full:/baseline:ro"
check "listed as new in unchanged code" grep -q '### New in unchanged code' "${REPORTS}/summary.md"
check "with the line of the caller" grep -qiE 'src/main.cpp:[45]`.*null' "${REPORTS}/summary.md"
check "but does not block (exit 0)" test "${rc}" -eq 0

echo "Scenario 13: Ruff syntax errors in shadow and enforce modes"
git -C "${WORK}/repo" checkout -q -f -B python-health origin/main
printf 'if True\n    pass\n' > "${WORK}/repo/check.py"
git_commit "invalid Python syntax"
policy_scan -e POLICY_LOCKED=true -e GATE_MODE=shadow
check "syntax errors are reported in shadow mode" test "${rc}" -eq 0
check "Ruff syntax errors keep their error level" level_is ruff invalid-syntax error
check "would block in enforce mode" grep -qF 'ruff/invalid-syntax' "${REPORTS}/summary.md"
policy_scan -e POLICY_LOCKED=true -e GATE_MODE=enforce
check "syntax errors block in enforce mode" test "${rc}" -eq 1
printf 'value = 1\n' > "${WORK}/repo/check.py"
printf '[lint\n' > "${WORK}/repo/ruff.toml"
git_commit "Ruff cannot load its configuration"
policy_scan -e POLICY_LOCKED=true -e GATE_MODE=shadow
check "failed Ruff analysis fails health in shadow mode" test "${rc}" -eq 2
check "summary names the failed tool" grep -qF '(ruff)' "${REPORTS}/summary.md"

echo "Scenario 14: Gitleaks is required even in a documentation-only change"
git -C "${WORK}/repo" checkout -q -f -B secrets-health origin/main
printf 'Documentation update\n' > "${WORK}/repo/README.md"
git_commit "documentation only"
policy_scan -e POLICY_LOCKED=true -e GATE_MODE=shadow -e GITLEAKS_CONFIG=/missing-gitleaks.toml
check "failed Gitleaks analysis fails health" test "${rc}" -eq 2
check "only Gitleaks failed" grep -qF '(gitleaks)' "${REPORTS}/summary.md"
check "Ruff was not required" test ! -f "${REPORTS}/ruff.sarif"

echo "Scenario 15: Git and SARIF agree on paths with spaces and non-ASCII characters"
git -C "${WORK}/repo" checkout -q -f -B python-paths origin/main
printf 'print(unknown)\n' > "${WORK}/repo/пример файла.py"
git_commit "Python source with a UTF-8 name"
policy_scan -e POLICY_LOCKED=true -e GATE_MODE=shadow
check "F821 blocks on a UTF-8 path" test "${rc}" -eq 1
check "Ruff uses the tracked path" has_rule ruff F821 "пример файла.py"

echo "Scenario 16: invalid analyzer configuration must not look like a clean scan"
git -C "${WORK}/repo" checkout -q -f -B required-analyzers origin/main
printf 'print(1)\n' > "${WORK}/repo/sample.py"
mkdir -p "${WORK}/repo/.opengrep"
printf 'rules: [\n' > "${WORK}/repo/.opengrep/broken.yaml"
printf '[tool.bandit]\ntests=["B0000"]\n' > "${WORK}/repo/pyproject.toml"
git_commit "invalid settings for two Python checks"
policy_scan -e POLICY_LOCKED=true -e GATE_MODE=shadow
check "analyzer failure is reported separately from findings" test "${rc}" -eq 2
check "Opengrep failure affects health" grep -qF '(opengrep)' "${REPORTS}/health.tsv"
check "Bandit failure affects health" grep -qF '(bandit)' "${REPORTS}/health.tsv"

echo "Scenario 17: custom rules survive PR filtering and advisory paths become notes"
git -C "${WORK}/repo" checkout -q -f -B rule-pipeline origin/main
# Explicitly include tests. Opengrep's built-in ignore list otherwise skips them.
printf '# Include the sample test directory\n' > "${WORK}/repo/.semgrepignore"
for folder in src tests; do
  mkdir -p "${WORK}/repo/${folder}"
  cp "${HERE}"/../rules/* "${WORK}/repo/${folder}/"
done
git_commit "annotated rule examples in source and test paths"
policy_scan -e POLICY_LOCKED=true -e GATE_MODE=shadow
check "custom rule locations and severity in final SARIF" python3 "${HERE}/check_rule_results.py" "${REPORTS}/opengrep.sarif"

if [[ ${FAILURES} -ne 0 ]]; then
  echo "${FAILURES} check(s) failed. Scanner output:"
  cat "${WORK}/scan.log"
  [[ -f "${WORK}/rules.log" ]] && { echo "Rule tests:"; cat "${WORK}/rules.log"; }
  exit 1
fi
echo "All end-to-end checks passed."
