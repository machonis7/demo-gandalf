# Using the static analysis gate

For developers and repository owners. Maintaining the scanner itself: [MAINTENANCE.md](MAINTENANCE.md).

- [Onboarding a repository](#onboarding-a-repository)
- [Where the results are](#where-the-results-are)
- [What blocks a pull request](#what-blocks-a-pull-request)
- [Suppressing findings](#suppressing-findings)
- [Shadow mode, analysis health and exit codes](#shadow-mode-analysis-health-and-exit-codes)
- [Debian packages](#debian-packages-cligandalf)
- [Repository configuration (`.scanner.env`)](#repository-configuration-scannerenv)
- [C/C++ projects with a real build](#cc-projects-with-a-real-build)
- [Jenkins and local runs](#jenkins-and-local-runs)
- [Evaluating a repository without changing it](#evaluating-a-repository-without-changing-it)
- [Troubleshooting](#troubleshooting)

## Onboarding a repository

1. Copy [`templates/static-analysis.yml`](../templates/static-analysis.yml) to `.github/workflows/static-analysis.yml`
   and [`templates/gandalf-accept.yml`](../templates/gandalf-accept.yml) to `.github/workflows/gandalf-accept.yml`
   with `scan-workflow: static-analysis.yml` (uncomment the `with:` lines). Pull requests get the blocking gate and one
   Gandalf comment; pushes to `main` and a nightly run produce a report-only full scan. Debian packages built on a
   builder use [`templates/gandalf-package.yml`](../templates/gandalf-package.yml) instead, see
   [Debian packages](#debian-packages-cligandalf).
2. Open a pull request with that file. The first run shows how noisy the repository is.
   Optional: run the [False-Positive Benchmark](../.github/workflows/benchmark.yml) with `repository: owner/name`
   for a full report before enabling the gate.
3. If needed, add a [`.scanner.env`](../templates/scanner.env) (for example `GATE_LEVELS=none` for a report-only
   introduction phase, `EXCLUDE_DIRS` for generated code, `COMPILE_COMMANDS_DIR` for C/C++).
4. Protect the configuration: add the lines from [`templates/CODEOWNERS`](../templates/CODEOWNERS) to
   `.github/CODEOWNERS`.
5. Make the check required: *Settings → Rules → Rulesets → New branch ruleset* targeting the default branch,
   *Require status checks to pass* → `static-analysis / Gandalf`.
   (Rulesets are enforced on organization repositories and on public repositories.)

Only code changed by a pull request is judged, so existing technical debt never blocks unrelated work.

## Where the results are

| Where | What you see |
|---|---|
| PR → **Conversation** | The Gandalf comment, updated on every scan: result, blocking problems with their ids for `/gandalf accept`, ready `.gandalf.yml` entries. The check `static-analysis / Gandalf` is red when something blocks. |
| PR → **Files changed** | Comments on changed lines for new problems (`line-comments`, 10 per scan), closed when the problem is gone. With `reviewdog-reporter: github-pr-check` also one check per tool with annotations. |
| Workflow run → **Summary** | Gate result, table per tool (findings in scanned files / new in this change / blocking), list of blocking findings with file and line, scanner version and configuration used. |
| Workflow run → **Artifacts** → `sarif-reports` | SARIF per tool (filtered to the change), `full/` (unfiltered), `summary.md`. Open with any SARIF viewer (e.g. the VS Code *SARIF Viewer* extension). |
| **Security → Code scanning** | Only with `upload-code-scanning: true` on public repositories or with GitHub Code Security. |

Data-flow (taint) findings contain the full path from the untrusted source to the dangerous call in the SARIF
file (`codeFlows`); the annotation is placed on the sink.

## What blocks a pull request

Every finding has one of three levels. Only **error** blocks (default `GATE_LEVELS=error`), and only when it is on a
line added or changed by the pull request (for data-flow findings: any step of the flow; for clones: either copy).

| Level | Meaning | In the PR | Blocks |
|---|---|---|---|
| **error** | Defect, vulnerability or secret | red *failure* annotation, tool check red | ✅ |
| **warning** | Likely issue, worth a look | yellow *warning* annotation | ❌ |
| **note** | Style or quality hint | grey *notice* annotation | ❌ |

| Tool | error (blocks) | warning | note |
|---|---|---|---|
| clang-tidy | Clang Static Analyzer defects (null deref, leaks, use-after-free, uninitialized values, division by zero) and selected CERT/bugprone checks (`CLANG_TIDY_WERROR`) | `CLANG_TIDY_WARNING_RULES`: unchecked `std::optional` access, `signed char` misuse, out-of-bounds access (experimental clang checks); sizes cut to `int`, products overflowing before they are widened | all other checks (`insecureAPI`, complexity, unused code, …) |
| Cppcheck | errors and warnings: out-of-bounds, leaks, double free, overflow, uninitialized variables | – | style, performance, portability, member initialization (`uninitMemberVar*`, `selfInitialization`) and other `CPPCHECK_ADVISORY_RULES` |
| Opengrep | rules with severity ERROR: command/SQL injection, unsafe deserialization, format string, buffer overflow from untrusted input; `curl \| bash`, use-after-free (`OPENGREP_BLOCKING_RULES`) | path traversal, other WARNING rules | INFO rules |
| Bandit | high severity (`shell=True`, …) | medium severity, `BANDIT_WARNING_RULES` (weak hash) | – |
| Ruff | crashing bugs: syntax errors, undefined names, mutable defaults (`RUFF_BLOCKING_RULES`) | other selected rules (unused variables, `lru_cache` on methods, …) | style, PEP 8, naming, imports, complexity (`RUFF_ADVISORY_RULES`) |
| ShellCheck | error-level checks and destructive/unchecked commands: `rm -rf "$VAR"/*`, `cd` without check (`SHELLCHECK_BLOCKING_RULES`) | other warnings (unused variables, …) | info/style (SC2086 quoting), cannot follow `source` (`SHELLCHECK_ADVISORY_RULES`) |
| Gitleaks | every secret, also in tests | – | – |
| jscpd, Vulture, MISRA | – (jscpd with `FAIL_ON_DUPLICATION=true`) | shown | shown |

Findings in tests, fuzzing and examples (`ADVISORY_PATHS`) become notes, except secrets. This only changes
the severity of reported findings. Opengrep 2.1.0 skips `tests/` by default. To include it, define an explicit
`.semgrepignore` at the repository root and list the paths you want Opengrep to skip. Review the resulting
scope before adopting this change, as the file replaces Opengrep's built-in ignore list.
`GATE_LEVELS=error,warning` makes the gate stricter; `GATE_LEVELS=none` turns it into a report.

## Suppressing findings

Comment on the pull request with the id of the finding and the reason (needs
[`templates/gandalf-accept.yml`](../templates/gandalf-accept.yml) in the repository):

```
/gandalf accept f98b5b -- only the base class part is moved
/gandalf accept f98b5b 71ac74 -- both values are checked by the caller
```

`--` separates the ids from the reason; without it the reason starts at the first word that is not an id. An unknown id
rejects the whole command, and so does a report of an older commit: wait for the scan of the last one. The ids are in
the summary and on every card of `report.html`, which can be searched by id.

The bot commits the entry to `.gandalf.yml` on the pull request branch and starts the scan again, so the reason is part
of the review. Run `git pull` before the next push. Only people with write access can do this; in pull requests from
forks add the entry by hand. The summary contains it, ready to copy:

```yaml
version: 1
suppressions:
  - rule: "clang-tidy/clang-analyzer-unix.Malloc"
    path: "src/a.cpp"
    fingerprint: "0cc09acea576e457"
    also: ["5d1c8f0b1f9c2a77"]       # the same problem reported by other tools
    reason: "ownership moves to the registry"
    expires: 2027-06-30              # optional
```

* One entry accepts one problem, identified by the rule, the file and the code around it: moved code keeps its entry,
  changed code is reported again. A change somewhere else (e.g. of a type) is not detected.
* An entry without a reason (at least 10 characters), with an unknown key or for a secret is an error (exit code 3).
* `.gandalf.yml` cannot change rule severities or exclude directories. Protect it with CODEOWNERS.
* Full scans list entries whose finding is gone (`stale`) or whose date has passed (`expired`). An entry for a
  file that could not be analyzed is not called stale.
* Accepted findings stay in the SARIF reports (`suppressions`) and in `report.html`.
* A null pointer that clang can only reach by assuming that an `assert`-like macro failed is a warning: write
  `assert(p != nullptr)` where the code guarantees it, and the finding does not block.
* A "Potential memory leak" whose memory only `std::function` or `boost::function` allocated is a warning: the analyzer
  does not follow how they free the stored callable. A leak of memory allocated in the project's code still blocks.
* Findings of several tools about one defect (same file, at most 3 lines apart, same kind, same variable) are shown as
  one problem; the other rules and lines are listed with it. Two variables on one line are two problems.
* Python syntax errors in one file are one problem, led by the first: the others usually follow from it. A stack
  address kept in a global variable is one problem, though clang reports it at every `return`.

Inline suppressions of the tools keep working:

| Tool | Inline suppression | Repository-wide |
|---|---|---|
| clang-tidy | `// NOLINT(bugprone-xyz): reason` or `// NOLINTNEXTLINE(rule)` | `.clang-tidy` (`Checks: -rule`) |
| Cppcheck (incl. MISRA) | `// cppcheck-suppress nullPointer` on the line above | `CPPCHECK_ADVISORY_RULES` in `.scanner.env` |
| Ruff | `# noqa: B006` | `ruff.toml` / `[tool.ruff]` (`per-file-ignores`) |
| Bandit | `# nosec B602` | `[tool.bandit]` in `pyproject.toml` (`skips`) |
| Vulture | – | `vulture_whitelist.py` in the repository root |
| ShellCheck | `# shellcheck disable=SC2086` above the line | `.shellcheckrc` |
| Opengrep (taint) | `# nosemgrep: py-taint-command-injection` / `// nosemgrep: rule-id` | – |
| Gitleaks | `# gitleaks:allow` at the end of the line | `.gitleaksignore` (finding fingerprint) |
| jscpd | `// jscpd:ignore-start` … `// jscpd:ignore-end` | `EXCLUDE_DIRS` |

Changes to repository-wide configuration should be approved via CODEOWNERS.

## Shadow mode, analysis health and exit codes

| Setting | Default | Purpose |
|---|---|---|
| `GATE_MODE` | `enforce` | `shadow`: only `ENFORCED_RULES` block, other error-level findings are listed as *would block* (rollout); `report`: nothing blocks (full scans of existing code) |
| `ENFORCED_RULES` | `^gitleaks/ ^ruff/(F632\|F821)$` | `tool/rule` regexes that block in shadow mode |
| `HEALTH_GATE` | `enforce` | `warn`: missing analysis is reported but does not fail |
| `POLICY_LOCKED` | `false` | `true` (set by central CI): `.scanner.env` cannot change the gate or severities |

**Analysis health** checks Gitleaks and, when scheduled, Ruff, Bandit, ShellCheck, Cppcheck and Opengrep.
Failed runs and missing or invalid required reports fail this check. A valid report with zero findings passes.
Individual Cppcheck timeouts and a successful file-by-file retry after an Opengrep timeout are listed as coverage
limitations. A total loss of Cppcheck output fails the scan. Vulture, optional MISRA checks and duplication
reports do not have this completeness check.
Health also fails when clang-tidy could not
analyze a file changed in the pull request, when a file stopped compiling because of an error in a changed header, or
when no C/C++ file at all could be analyzed. Files that fail for older reasons are only listed.

| Exit code | Meaning |
|---|---|
| 0 | Passed |
| 1 | Quality gate failed: blocking findings |
| 2 | Analysis failed or incomplete |
| 3 | Invalid configuration (`.gandalf.yml`, settings) |

Reports: `summary.md`, `report.html` (filterable, self-contained), `result.json` (machine-readable), `*.sarif`,
`not-analyzed.tsv`, `not-analyzed-logs/`.

Check `result.json.coverage` alongside `analysis_health`. Even a passing scan can exclude optional files from
this build (`cpp_outside_build`, out of `cpp_files`), skip individual statements (`opengrep_partial_files`),
retry without cross-file analysis (`opengrep_interfile_fallback`) or miss files (`failed_files_by_tool`).
`failed_tools` lists checks that failed across the run. File counts are distinct within each tool and can overlap
between tools. See `not-analyzed.tsv` for the paths and reasons.

When a scan skips a file, `gandalf publish` leaves existing comments on that path open. A scan-wide failure
or missing cross-file analysis keeps all unresolved comments open. Explicitly accepted findings still close.

## Debian packages: `cli/gandalf`

Builds the package from `debian/rules` in a Debian container with its build dependencies, records the compiler calls,
snapshots headers and generated files, and scans with them:

```bash
cli/gandalf run path/to/package                      # whole package
cli/gandalf run path/to/package --diff origin/main   # only what a pull request changes
```

Pull requests without C/C++ changes skip the build. The build runs in a copy, the checkout is not modified. A changed
header is analyzed through the files that include it, directly or through other headers.
The coverage summary also includes those files, even when their own lines did not change.

### What changed since the last full scan

With `--baseline DIR` (reports of an earlier full scan) the summary of a full scan lists the new and the fixed problems.
Both scans must have `scope=full` and `analysis_health=passed`. Otherwise the comparison is skipped and `result.json`
omits the `new` and `fixed` counts. Findings are recognized by their code, so one that only moved is neither.
Keep `not-analyzed.tsv` with both JSON files. A change in a tool's coverage can otherwise look like a new or fixed finding.
The package workflow keeps the last result of a branch in the GitHub Actions cache. If the cache is unused for 7 days,
GitHub deletes it and the next scan starts a new one.

A pull request scan with the same option (the workflow passes the last full scan of the target branch) also lists
**New in unchanged code**: findings of blocking level that the full scan did not have, for example a caller that now gets
a null pointer. They never block. Nothing is listed if the scanner image changed since the full scan, and files that the
target branch changed between that scan and the point where the branch starts, or that the full scan could not analyze, are left out.

## Repository configuration (`.scanner.env`)

Optional `KEY=VALUE` file in the repository root ([template](../templates/scanner.env)). In pull requests it is
**read from the target branch**: a pull request cannot weaken its own gate; changes apply after merge.
Precedence: workflow inputs > `.scanner.env` > defaults. The file and configuration in use are printed in the
job summary.

| Setting | Default | Purpose |
|---|---|---|
| `GATE_LEVELS` | `error` | SARIF levels that fail the gate; `error,warning` = stricter; `none` = report only |
| `EXCLUDE_DIRS` | `.git,build,third_party,vendor,node_modules,.venv,venv,…` | Directories skipped by all tools except Gitleaks. Files copied by autotools (`ltmain.sh`, `configure`, …) are always skipped |
| `EXCLUDE_EXTENSIONS` | – | File extensions skipped by all tools, e.g. `thrift` |
| `ADVISORY_PATHS` | tests, fuzz(ing), examples, `test_*.py`, `*_test.*` | Regex of paths whose findings never block (secrets excepted); empty disables |
| `ADVISORY_TOOLS` | `jscpd,vulture,cppcheck-misra` | Reports that never block |
| `FAIL_ON_DUPLICATION` | `false` | Make jscpd blocking |
| `ENABLE_MISRA` | `false` | Cppcheck MISRA C:2012 addon on `.c` files (advisory) |
| `COMPILE_COMMANDS_DIR` | – | Directory with `compile_commands.json` from the real build |
| `SCANNER_JOBS` | `nproc`, limited by memory (below) | Parallel analyzer processes |
| `CLANG_TIDY_MAX_MEM_MB` | `0` (no limit) | Memory limit per clang-tidy process; also caps the default `SCANNER_JOBS` to available memory / limit |
| `CPPCHECK_FILE_TIMEOUT` | `0` (one run, no limit) | Seconds per file; Cppcheck then runs per file |
| `CLANG_TIDY_FILE_TIMEOUT` | `0` (no limit) | Seconds per file for clang-tidy; slower files are listed as not analyzed |
| `CDB_SRC_PREFIX`, `SYSROOT_INCLUDE_DIR` | – | See [Running next to a build](#running-next-to-a-build-build-server) |
| `CLANG_TIDY_CHECKS`, `CLANG_TIDY_WERROR` | see `entrypoint.sh` | Used when the repository has no `.clang-tidy` |
| `CLANG_TIDY_WARNING_RULES` | `unchecked-optional-access`, `signed-char-misuse`/`cert-str34-c`, `clang-analyzer-alpha.*`, … | clang-tidy rule-id regex reported as warning (listed, never blocking): checks with many false alarms on real code |
| `CPPCHECK_ADVISORY_RULES` | `nullPointerRedundantCheck`, `uninitMemberVar*`, `selfInitialization`, `duplInheritedMember` | Cppcheck rule-id regex reported as note (member checks: Cppcheck often misses constructors without system headers) |
| `CPPCHECK_WARNING_RULES` | `dangerousTypeCast`, `nullPointerOutOfMemory`, `nullPointerArithmeticOutOfMemory` | Cppcheck rule-id regex reported as warning |
| `RUFF_SELECT` | `E,W,F,B,C90,N,UP,SIM` | Used when the repository has no Ruff configuration |
| `RUFF_BLOCKING_RULES` | `^(invalid-syntax$\|E9\|F63\|F7\|F82\|B006\|B012\|B023\|B026)` | Ruff rules reported as errors, including Python syntax errors. In shadow mode only the enforced rules block. |
| `RUFF_ADVISORY_RULES` | style, naming, imports, complexity, opinionated Bugbear | Ruff rule-id regex reported as note |
| `BANDIT_WARNING_RULES` | `^(B324)$` | Bandit rules never above warning (high severity otherwise blocks) |
| `SHELLCHECK_BLOCKING_RULES` | `^SC(2114\|2115\|2164\|2294)$` | ShellCheck warnings raised to error |
| `SHELLCHECK_ADVISORY_RULES` | `^SC(1090\|1091\|2148)$` | ShellCheck checks reported as note |
| `OPENGREP_BLOCKING_RULES` | `curl \| bash`, C use-after-free | Opengrep rules raised to error (rules with severity ERROR always block) |
| `SHELLCHECK_SEVERITY` | `info` | Minimum ShellCheck severity reported |
| `VULTURE_MIN_CONFIDENCE` | `60` | Vulture threshold |
| `OPENGREP_INTERFILE_DEPTH` | `2` | Call hops followed by cross-file taint analysis; time and memory grow fast with it |
| `OPENGREP_TIMEOUT` | `120` | Seconds for the cross-file analysis; then it is repeated file by file and listed as *not analyzed* |

Native tool configuration in the repository is respected as well: `.clang-tidy`, `ruff.toml`/`[tool.ruff]`,
`[tool.bandit]`, `.gitleaks.toml` (replaces the scanner's Gitleaks rules), `.opengrep/` (additional Opengrep
rules), `vulture_whitelist.py`.

Reusable workflow inputs: `image`, `scan-scope` (`lines`/`files`/`full`), `gate-levels`, `fail-on-duplication`,
`enable-misra`, `pull-request` (scan this pull request, as `/gandalf accept` does), `line-comments` (`0`: only the
Gandalf comment), `reviewdog-reporter` (`none` by default, `github-pr-check`/`github-pr-review` add reviewdog
annotations), `upload-code-scanning`, `extra-env`, `timeout-minutes`.

## C/C++ projects with a real build

Without help the scanner configures `CMakeLists.txt` itself with clang, which is enough for self-contained
projects. Projects with dependencies (Conan, vcpkg, SDKs, generated headers) should give the scanner the
`compile_commands.json` of their real configure step. Run that step in the same job, then the image directly:

```yaml
jobs:
  static-analysis:
    runs-on: ubuntu-latest
    permissions: { contents: read }
    steps:
      - uses: actions/checkout@v7
        with: { fetch-depth: 0 }
      - name: Configure (project-specific: install dependencies, generate headers)
        run: cmake -S . -B build -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
      - name: Static analysis
        run: |
          # The checkout is mounted at the same path, so paths in compile_commands.json stay valid.
          docker run --rm -v "$PWD:$PWD" -w "$PWD" -e GITHUB_WORKSPACE="$PWD" \
            -e BASE_REF="${{ github.base_ref || 'main' }}" -e COMPILE_COMMANDS_DIR=build \
            ghcr.io/machonis7/demo-gandalf:1
      - if: always()
        uses: actions/upload-artifact@v7
        with: { name: sarif-reports, path: sarif-reports/ }
```

Headers of third-party dependencies must be readable inside the container (inside the checkout, or mount their
install prefix at the same path with an extra `-v`).

## Running next to a build (build server)

On a build server the analysis runs after the real build, in a separate scanner container: the sources and the
build environment's headers are mounted, the reports go to a directory outside the sources.

```bash
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$SRC:/workspace:ro" -v "$OUT:/out" -v "$CDB_DIR:/cdb:ro" -v "$BUILDENV_ROOT/usr/include:/sysroot/include:ro" \
  -e GITHUB_WORKSPACE=/workspace -w /workspace -e SCANNER_OUTPUT_DIR=/out \
  -e COMPILE_COMMANDS_DIR=/cdb -e CDB_SRC_PREFIX=/path/of/sources/in/the/build -e SYSROOT_INCLUDE_DIR=/sysroot/include \
  -v "$GENERATED:/gen-src:ro" -e GENERATED_SRC_DIR=/gen-src \
  -e EXCLUDE_EXTENSIONS=thrift -e CLANG_TIDY_MAX_MEM_MB=5120 -e CPPCHECK_FILE_TIMEOUT=600 -e CLANG_TIDY_FILE_TIMEOUT=1200 \
  -e SCAN_SCOPE=full -e GATE_LEVELS=none ghcr.io/machonis7/demo-gandalf:1
```

What the scanner does with the recorded `compile_commands.json` (build-wrapper or bear):

- `CDB_SRC_PREFIX` paths become workspace paths; build-relative results (`../../src/x.cpp`) are mapped to
  repository files.
- Only translation units in `compile_commands.json` are analyzed. Sources the build did not compile (optional
  features disabled in this build environment) are listed as not analyzed instead of being parsed with guessed
  flags. If no target file is in the database (wrong `CDB_SRC_PREFIX`), all files are analyzed with a warning.
- Packages that copy their sources before the build (expat: `expat/` to `src/`): a compiled copy with the same name and
  content as a repository file is replaced by that file. This needs `GENERATED_SRC_DIR`, where the copies are.
- Out-of-tree builds (`dh -B build`, `cmake -B build`): a build directory that is not in the mounted sources is
  replaced by an existing one in the database (clang-tidy aborts otherwise); include paths are not affected.
- `GENERATED_SRC_DIR` holds the generated and untracked files of the build (thrift `gen-cpp/`, `config.h`) in the
  workspace layout. clang-tidy sees them inside the workspace through a VFS overlay, so `#include "gen-cpp/x.h"`
  next to a source or header resolves as in the build; Cppcheck gets the mirrored include directories.
- `/usr/include/...` include paths point into `SYSROOT_INCLUDE_DIR` and are passed to clang as `-isystem`: the
  build environment's libraries (Boost, Thrift, SDKs) are not code under review, so no diagnostics are computed in
  them. For C++ the scanner's own libstdc++ is replaced by the newest one found there (`-nostdinc++`), searched
  first, so headers of another distribution/GCC are used as is.
- GCC-only and linker flags (`-Werror`, `-l…`, `-Wl,…`, `-rdynamic`, …) are dropped for clang;
  `-Wno-enum-constexpr-conversion` keeps old Boost parseable with clang 18.
- Cppcheck gets a second database without system include directories (glibc and Boost macros break it), but
  with the include directories of internal libraries (`/usr/include/<lib>/…`).
- Files clang-tidy cannot parse or that exceed `CLANG_TIDY_MAX_MEM_MB` or `CLANG_TIDY_FILE_TIMEOUT`, files that
  exceed `CPPCHECK_FILE_TIMEOUT`, files Cppcheck (`syntaxError`, `internalAstError`, `unknownMacro`) or Opengrep
  could not parse and files not in the compile database are listed in `not-analyzed.tsv` (`tool`, `file`,
  `reason`); `not-analyzed-logs/` has the clang-tidy errors of each such file (compiler errors first, with their
  notes; warnings left out) or, after a timeout, the last output. The summary starts with a warning
  and groups them by reason. Parse failures are not findings and never block; in pull requests only changed files
  are listed.
- The workspace can be read-only; nothing is written into it. Only scanner outputs (`*.sarif`, `summary.md`,
  `not-analyzed.tsv`, `not-analyzed-logs/`, `full/`) are removed from `SCANNER_OUTPUT_DIR` before a run.

The log shows clang-tidy progress per file (`[12/235] src/x.cpp 41s`), so slow files are visible during the run.

Memory: heavy C++ files (Boost MSM/SML) need 3-5 GB in clang-tidy. With `CLANG_TIDY_MAX_MEM_MB` set and no
`SCANNER_JOBS`, the scanner starts at most `container memory / limit` clang-tidy processes.

## Jenkins and local runs

```bash
docker run --rm -v "$PWD:/workspace" -w /workspace -e GITHUB_WORKSPACE=/workspace \
  -e BASE_REF=main -e SCAN_SCOPE=lines ghcr.io/machonis7/demo-gandalf:1
```

- Exit code: `0` passed, `1` gate failed, `2` configuration error.
- Reports: `sarif-reports/`. The analysis runs as the owner of the mounted directory (never root).
- `SCAN_SCOPE=full GATE_LEVELS=none` produces a full technical-debt report.
- Jenkins pipeline: [`templates/Jenkinsfile`](../templates/Jenkinsfile) (Warnings NG plugin shows the SARIF).

## Evaluating a repository without changing it

Before onboarding, scan a repository locally (Docker required). Nothing is committed or pushed and the source
checkout is untouched: a temporary clone is scanned and reports are written outside it.

```bash
# Full report (technical debt overview, never fails)
scripts/scan-local.sh git@github.com:org/service.git --keep

# As a pull request would see it: changes of a branch against main
scripts/scan-local.sh ~/src/service --ref origin/feature/x --pr main

# C/C++ with a compile database (configure runs inside the scanner image; add --configure-on-host
# when the build needs the host toolchain or dependencies)
scripts/scan-local.sh ~/src/firmware --configure "cmake -S . -B build -G Ninja -DCMAKE_EXPORT_COMPILE_COMMANDS=ON"

# autotools/make projects: configure in a throw-away build image, capture flags with bear
scripts/scan-local.sh ~/src/lib --configure-image ubuntu:24.04 --configure \
  "apt-get update -qq && apt-get install -y -qq autoconf automake libtool make gcc pkg-config bear && autoreconf -i && ./configure && bear -- make -k"

# Group findings by rule, show code lines, fill in TP/FP -> <report-dir>/triage.md
scripts/triage.py scan-results/service-<timestamp> --source <clone printed by --keep>
```

Settings can be tried without a `.scanner.env`, e.g. `EXCLUDE_DIRS=.git,build,gen scripts/scan-local.sh …`.

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| "Base ref … not available; falling back to a full scan" | Checkout without history. Use `fetch-depth: 0` (the reusable workflow does). |
| `clang-diagnostic-error` notes, missing headers | No usable `compile_commands.json`; see [C/C++ projects](#cc-projects-with-a-real-build). |
| "Not analyzed" section in the summary | Files the analyzers could not process (`not-analyzed.tsv` has the reason, `not-analyzed-logs/` the clang-tidy errors). `compile-db` entries are sources the build did not compile. |
| Report directory not writable | Do not pass `--user`, pass the uid that owns the checkout, or set `SCANNER_OUTPUT_DIR`. |
| No PR annotations, only the summary | Fork pull requests get a read-only token; the gate result is still enforced. |
| Check never appears on a pull request | The pull request has merge conflicts; GitHub does not run workflows until they are resolved. |
| Setting in `.scanner.env` has no effect in the PR | Intended: the target-branch version is used until the change is merged. |
