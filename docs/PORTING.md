# Porting Gandalf to production

Written for an engineer or a coding agent who moves this demo into the company's own GitHub organization and connects
it to the company's package build tool. Read it fully before changing anything. Words used below:

* **this repository**: `demo-gandalf`, the source to port. Everything here works and is tested (unit, e2e, real
  pull requests).
* **the build tool**: the company tool that builds Debian packages in their build environments on build servers. In
  this repository its role is played by [`cli/gandalf`](../cli/gandalf) and [`buildenv/`](../buildenv), which
  imitate it. The port connects the build tool to the scanner the same way; it does not ship `cli/gandalf` as the
  build tool.
* **product repository**: a repository whose pull requests are scanned.

Company-specific details (names of the build tool's files, earlier results on internal code) are kept outside this
public repository; ask the owner for them.

## 1. What has to work in production

| Event | What happens | Blocks? |
|---|---|---|
| Pull request in a Debian package repository | The build tool builds the package from the PR head, records the compile database, the scanner checks the changed lines, one Gandalf comment is created or updated, new problems get comments on their lines | Shadow mode first: only `ENFORCED_RULES` block; later every error-level finding on a changed line. A failed analysis of changed code blocks (`HEALTH_GATE`) |
| Pull request in a repository without a package build (Python, Bash) | [`scan.yml`](../.github/workflows/scan.yml) runs the image on the checkout, same comment | Same |
| `/gandalf accept <id> -- <reason>` in a PR | [`accept.yml`](../.github/workflows/accept.yml) commits the entry to `.gandalf.yml` on the PR branch, answers, starts the scan again | The accepted problem no longer blocks |
| Push to the default branch, nightly | Full scan, report only; its results become the baseline for the next full scan and for "New in unchanged code" in PRs | Never |

Developers see only the PR: the comment, line comments and the required check. Everything else is for the owners.

## 2. Components and their contracts

### 2.1 Scanner image ([`.scanner/`](../.scanner))

One image with all analyzers, the severity policy and the PR publisher. It does not build anything.

Inputs (environment; full list at the top of [`entrypoint.sh`](../.scanner/entrypoint.sh) and in
[USAGE.md](USAGE.md#repository-configuration-scannerenv)):

| Variable | Pull request | Full scan | Meaning |
|---|---|---|---|
| `GITHUB_WORKSPACE` | `/workspace` | `/workspace` | Checkout, mounted read-only, must be a git work tree with the target branch fetched |
| `SCANNER_OUTPUT_DIR` | `/scan-output` | `/scan-output` | Reports, writable |
| `SCAN_SCOPE` | `lines` | `full` | What is reported |
| `BASE_REF` | target branch | – | `origin/<BASE_REF>` must exist in the checkout |
| `GATE_MODE` | `shadow`, later `enforce` | `report` | |
| `HEALTH_GATE` | `enforce` | `enforce` | Changed code that could not be analyzed fails (exit 2) |
| `POLICY_LOCKED` | `true` | `true` | `.scanner.env` of the repository cannot weaken the gate |
| `COMPILE_COMMANDS_DIR` | `/bw-output` | `/bw-output` | Directory with `compile_commands.json` of the real build |
| `CDB_SRC_PREFIX` | e.g. `/workdir/src` | same | Source root recorded in the compile database; remapped to `/workspace` |
| `SYSROOT_INCLUDE_DIR` | `/sysroot/usr/include` | same | Snapshot of the build environment's headers (section 4.2) |
| `GENERATED_SRC_DIR` | `/gen-src` | same | Generated sources, laid out like the source tree |
| `BASELINE_DIR` | `/baseline` | `/baseline` | Reports of the last healthy full scan of the target branch (optional) |
| `SCANNER_IMAGE_ID` | image id | image id | Lets the baseline comparison tell a scanner update from a code change |
| `CLANG_TIDY_FILE_TIMEOUT`, `CPPCHECK_FILE_TIMEOUT` | `600`, `300` | same | Seconds per file; a file over the limit is listed as not analyzed instead of hanging the job |
| `SCANNER_JOBS`, `CLANG_TIDY_MAX_MEM_MB` | builder size | same | |

Run it as the owner of the workspace (`--user uid:gid`), never as root.

Outputs in the report directory: `summary.md` (PR comment and job summary), `problems.json` (grouped problems with
ids and fingerprints), `result.json` (health, counts, commit, image), `not-analyzed.tsv`, `report.html`, one SARIF
file per tool, `suppressions.json`, `not-analyzed-logs/`.

Exit codes: `0` passed, `1` quality gate failed, `2` analysis failed (or, from the CLI, the build failed), `3`
invalid configuration. Any other code is a crash of the job.

### 2.2 Build data (produced by the build tool, section 4)

| Item | Requirement |
|---|---|
| `compile_commands.json` | Every compiler call of `debian/rules build-arch`, paths under `CDB_SRC_PREFIX`. Recorded by `bear` here; Sonar build-wrapper output converted to this format works too. One entry per file is used, the first |
| `usr-include/` | Copy of the build environment's `/usr/include`; headers from other include directories named in the compiler calls under `usr-include/_root/<absolute path>` |
| `gen-src/` | Every C/C++ file the build created (not copied from the checkout), same relative paths as in the source tree |

### 2.3 Pull request publisher ([`cli/github_pr.py`](../cli/github_pr.py), also `/usr/local/bin/github_pr.py` in the image)

```sh
docker run --rm -e GH_TOKEN -e GITHUB_REPOSITORY -e GITHUB_API_URL -v "$REPORTS:/reports:ro" \
  --entrypoint github_pr.py "$IMAGE" publish /reports --pr "$PR" --commit "$HEAD_SHA" \
  --report-url "$URL" --line-comments 10
```

* Token: `pull-requests: write` (and `contents: read`). `GITHUB_API_URL` for GitHub Enterprise Server.
  `GANDALF_BOT` = login of the token's owner when it is not `github-actions[bot]` (the publisher finds its own
  comments by it).
* Does nothing when `HEAD_SHA` is no longer the PR head (an old run started again must not overwrite a newer result).
* Writes the ids and a `gandalf-head` marker into the comment; `/gandalf accept` refuses a comment of an older commit.

### 2.4 Accept workflow ([`accept.yml`](../.github/workflows/accept.yml), template [`gandalf-accept.yml`](../templates/gandalf-accept.yml))

* Triggered by `issue_comment`; runs only code of this repository, never code of the PR.
* Checks that the author has write access, the ids exist in the latest comment and the comment is for the PR head;
  commits `.gandalf.yml` to the PR branch; then dispatches the scan workflow (`scan-workflow` input) with
  `inputs.pull-request=<number>` on the PR branch.
* Why the dispatch: a commit made with `GITHUB_TOKEN` starts no workflow. With a GitHub App token (`secrets.token`)
  the commit itself starts the scan and no dispatch is made.
* Contract for the scan workflow: `workflow_dispatch` with a string input `pull-request`; with it, scan the branch head
  as that pull request (`BASE_REF` from the PR, scope `lines`, gate on) and publish to it. Both
  [`package-scan.yml`](../.github/workflows/package-scan.yml) and [`scan.yml`](../.github/workflows/scan.yml) do this.
* Branch protection of product repositories must allow the token to push to PR branches.

### 2.5 Baseline

After a full scan with exit 0 keep `problems.json`, `result.json` and `not-analyzed.tsv`. Give them to the next full
scan of the same branch (summary "Since the last scan: N new, M fixed") and to PR scans of that target branch ("New
in unchanged code", never blocks). Here they are kept in the Actions cache, key
`gandalf-baseline-<branch>-<run>-<attempt>`, restored by prefix. Outside Actions use any per-branch store; a missing
baseline only removes these two sections.

## 3. Moving the repository

1. Copy the whole repository with history into the company organization (do not cherry-pick: tests, docs and code
   depend on each other). Leave out `runner/` (a laptop as builder) unless a builder is set up the same way.
2. Replace `machonis7/demo-gandalf` (repository and image) everywhere: `grep -rIn machonis7 --exclude-dir=.git .`
   Today: workflows `accept.yml`, `package-scan.yml`, `scan.yml`, `benchmark.yml`; `.scanner/Dockerfile` (label);
   `cli/gandalf` (default image); `templates/*`; `README.md`, `docs/USAGE.md`; `scripts/scan-local.sh`;
   `benchmark/scan.sh`.
3. Image registry: `build-scanner.yml` pushes to `ghcr.io/<owner>/<IMAGE_NAME>`. Point it to the internal registry and
   make the image pullable by every builder and runner.
4. Actions: all are pinned by SHA. On GitHub Enterprise Server check that each one is available (or mirror it).
5. `templates/CODEOWNERS`: replace `@org/appsec` with the owning team. `.gandalf.yml` is in the list on purpose:
   every accepted finding is approved by that team.
6. Run the checks of this repository (section 7.1) on the new location before anything else.

## 4. Connecting the build tool

The build tool must do what `cli/gandalf run` does. Read [`cli/gandalf`](../cli/gandalf) (≈300 lines) next to the
build tool's own Gandalf integration; the list below is what matters.

### 4.1 Order of steps

1. **Check `.gandalf.yml` first** (`policy.py check-config`, see `config_is_valid()`), so a typo does not cost a build.
   Exit 3 on error.
2. **Decide whether C/C++ is in scope**: in a PR, any changed `.c .cc .cpp .cxx .h .hh .hpp .hxx .inl` file; in a full
   scan, any such file. If not, skip build and prepare and scan without build data (Python, shell and secrets are
   still scanned).
3. **Build from a clean copy of the tracked files** (`git ls-files --cached --others --exclude-standard`), not in the
   checkout: builds modify tracked files. Write the list of copied files (`sources.txt`); every other C/C++ file after
   the build is generated.
4. **Record the build**: `fakeroot debian/rules clean`, then `debian/rules build-arch` under the compile database
   recorder, `DEB_BUILD_OPTIONS="nocheck nodoc parallel=N"`. Remove an old compile database first: debhelper skips
   finished steps, and their compiler calls would be missing. ccache is fine; strip `/usr/lib/ccache/` from the
   recorded compiler.
5. **On a build failure**, do not scan: write `summary.md` with the first compiler error (`write_build_failure()`),
   publish it, exit 2.
6. **Prepare** (section 4.2) inside the build environment while it still exists.
7. **Scan**: run the image with the variables of section 2.1. Mount the checkout read-only, not the build copy.
8. **Publish** to the PR (section 2.3), upload the report directory as an artifact, keep the baseline after a healthy
   full scan (section 2.5), exit with the scanner's code.

### 4.2 Prepare: requirements learned the hard way

Compare with [`buildenv/gandalf-prepare`](../buildenv/gandalf-prepare); each line fixed a real failure:

* Copy `/usr/include` completely (dereference nothing, keep symlinks).
* Also copy headers from every other `-I`/`-isystem` directory under `/usr` or `/opt` named in the compiler calls,
  except the compiler's own (`/usr/lib/gcc`, `/usr/lib/llvm*`), to `usr-include/_root/<path>`. Example:
  `glibconfig.h` lives in `/usr/lib/<arch>/glib-2.0/include`; without it every GLib/D-Bus file fails.
* Generated files: all of `.h .hh .hpp .hxx .inl .inc .ipp .tcc .def .c .cc .cpp .cxx` that are not in
  `sources.txt`. `.inc`/`.def` matter (jq's `builtin.inc`).
* Prune `CMakeFiles` and `debian/<package>/usr` (packaging output), but **not** the rest of `debian/`: some packages
  build there (ImageMagick builds in `debian/build-quantum-q16`; without it the scanner took a stale config header).
* Never snapshot the build tool's own output directory into `gen-src` (it recurses if that directory is inside the
  source tree).
* Sources copied before the build (expat builds from `src/`, a copy of `expat/`) are mapped back to the repository
  files by the scanner (`use_original_sources`); nothing to do, but keep the compile database paths real.
* A compile database `directory` that does not exist in the scanner (out-of-tree build dirs) is handled by the
  scanner; earlier versions aborted clang-tidy on every file (`LLVM ERROR: Cannot chdir`).

### 4.3 Defaults that were tuned

* Pull requests: `GATE_MODE=shadow`; `ENFORCED_RULES` default `^gitleaks/ ^ruff/(F632|F821)$` (secrets and certain
  Python crash bugs; `entrypoint.sh`); full scans `report`. Switch to `enforce` per repository after the shadow phase (section 6).
* Timeouts `CLANG_TIDY_FILE_TIMEOUT=600`, `CPPCHECK_FILE_TIMEOUT=300`: on a large C++ repository 40 files hit a 600 s
  Cppcheck limit and took most of a 2.5 h full scan. A PR touches few files, so this matters for full scans.
* Old C code: implicit declarations and similar gcc warnings are not errors for clang here (`LEGACY_C_FLAGS`).
* The image analyses for the host architecture of the builder. Builders and packages are x86_64; an arm64 machine
  needs the amd64 image (emulated) or clang-tidy with `--target=x86_64-linux-gnu` (not part of the scanner).

## 5. CI wiring

### 5.1 Debian package repositories

[`templates/gandalf-package.yml`](../templates/gandalf-package.yml) calls
[`package-scan.yml`](../.github/workflows/package-scan.yml) on a self-hosted builder. In production replace its
"Build and scan" step with a call of the build tool (section 4); keep the rest of the workflow:

* events `pull_request`, `push` to the default branch, `workflow_dispatch` with `pull-request`;
* code from forks never runs on the builder (`if:` on the job);
* concurrency per PR, an older scan is cancelled;
* baseline cache restore/save, artifact upload, publish, the result step that maps exit codes to messages.

If the build tool runs in **Jenkins** instead of Actions: the scan, publish and baseline parts are the same (the
publisher only needs a token). The accept workflow must then start the Jenkins job instead of dispatching a workflow:
`accept()` in `github_pr.py` takes a workflow name today; add a second way (a Jenkins webhook URL and token) and keep
the rest. The required check then has to be reported by Jenkins (GitHub Checks or commit status) under a stable name.

### 5.2 Repositories without a package build

[`templates/static-analysis.yml`](../templates/static-analysis.yml) and
[`templates/gandalf-accept.yml`](../templates/gandalf-accept.yml) with `scan-workflow: static-analysis.yml`. Copy as they
are. Note in the template: `cond && '' || 'none'` is always `'none'` in Actions expressions; it is written
`!cond && 'none' || ''`.

### 5.3 Repository settings

* Ruleset on the default branch: require the check (`gandalf / Gandalf` for packages, `static-analysis / Gandalf`
  otherwise: caller job id / job name; confirm it on the first PR).
* Workflow permissions as in the templates; the accept workflow needs `contents: write`, `pull-requests: write`,
  `actions: write`.
* Without a GitHub App token, scans started by the accept commit may wait for approval in some settings; the accept
  workflow deletes such a waiting run of the scan workflow and dispatches its own.

## 6. Rollout

1. Two or three repositories (one large C/C++ package, one Python): PRs in shadow mode for two weeks. Every
   "would block" finding is triaged: real defect, accepted with `/gandalf accept`, or a rule to change centrally.
2. Change rule severities only in this repository (policy defaults), never per repository; `POLICY_LOCKED=true`
   prevents the latter.
3. Then `mode: enforce` per repository and the required check. Secrets block from day one.
4. Private keys and certificates committed as test data are reported as secrets: decide with the security team whether
   they are removed or accepted one by one (an accepted secret still needs a reason).

## 7. Verification

### 7.1 This repository, after every change

```sh
docker build -f .scanner/Dockerfile -t gandalf:next .
docker run --rm --entrypoint bash -v "$PWD:/m:ro" -w /m gandalf:next -c \
  'python3 -m unittest discover -s tests && ruff check --select E,F,B,W --ignore E501,B905 . &&
   shellcheck .scanner/entrypoint.sh tests/e2e/run.sh buildenv/gandalf-prepare benchmark/*.sh'
bash tests/e2e/run.sh gandalf:next          # 72 checks
actionlint .github/workflows/*.yml templates/*.yml
```

CI (`build-scanner.yml`) runs the same plus Trivy and publishes the image; a tag `vX.Y.Z` makes a release and moves
`vX` ([MAINTENANCE.md](MAINTENANCE.md#releasing)).

### 7.2 End to end, in a test repository per kind, before the first product repository

Open one PR per scenario; all of them passed in the demo:

| PR | Expected |
|---|---|
| Documentation only | Passed, no build (no C/C++ changed) |
| A real bug in changed C/C++ code | Comment with one problem and its id, line comment; would block (shadow) or blocks (enforce) |
| A false positive | `/gandalf accept <id> -- <reason>` → bot commit of `.gandalf.yml`, answer, new scan passes with "1 suppressed" |
| A broken header include | Analysis health FAILED, exit 2, the file and the compiler error in the summary |
| Old findings in code the PR does not touch | Passed; "New in unchanged code" lists only findings the PR caused |
| A committed secret / the same secret removed again | Blocks / passes |
| Accept with an unknown id or on an outdated comment | Rejected, nothing committed |
| Re-run of an older scan after a newer one | The comment is not changed ("not the last commit") |

And: two full scans of the same commit in a row report "0 new, 0 fixed"; a full scan after a scanner update says so.

### 7.3 Real code

Run a full scan of one large internal package next to its real build and check: `Analysis health` passed, the share
of C/C++ files clang-tidy could not compile (compile errors in the code itself are expected and listed with the
compiler message), and a manual look at every would-block finding.

## 8. Do not

* Do not let the build or the scanner see a token. Only the publisher and the accept workflow get one.
* Do not run code of forks on builders.
* Do not change severities per repository or allow `.scanner.env` to weaken the gate in pull requests.
* Do not use CodeQL on internal code: its licence allows it only for open source
  ([CODEQL-COMPARISON.md](CODEQL-COMPARISON.md)).
* Do not add tool-specific markers to product code; accepting goes through `.gandalf.yml`.

## 9. Open decisions (owner)

1. Where the build tool runs in CI: GitHub Actions (everything above applies) or Jenkins (section 5.1).
2. Where the baseline is stored outside Actions.
3. Length of the shadow phase and the first enforced rules.
4. Committed keys and certificates in product repositories.
