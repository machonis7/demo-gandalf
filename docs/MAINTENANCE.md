# Maintaining the scanner

For the team that owns the scanner. Using it in a repository: [USAGE.md](USAGE.md).

- [Repository layout](#repository-layout)
- [How a scan works](#how-a-scan-works)
- [Updating tools](#updating-tools)
- [Changing rules and policy](#changing-rules-and-policy)
- [Releasing](#releasing)
- [Build pipeline](#build-pipeline)

## Repository layout

| Path | Purpose |
|---|---|
| [`.scanner/Dockerfile`](../.scanner/Dockerfile) | The image: every tool version (`ARG …_VERSION`) and download checksum (`ARG …_SHA256`) |
| [`.scanner/entrypoint.sh`](../.scanner/entrypoint.sh) | Orchestration: target files, running the tools, defaults of every setting |
| [`.scanner/to_sarif.py`](../.scanner/to_sarif.py) | SARIF conversion, normalization, new-code filter, compile database handling |
| [`.scanner/policy.py`](../.scanner/policy.py) | Severity policy, `.gandalf.yml`, grouping into problems and fingerprints, gate, `summary.md`, `report.html`, comparison with the last full scan |
| [`.scanner/rules/`](../.scanner/rules) | Custom Opengrep rules: taint (Python, C/C++) and POSIX API misuse (C/C++) |
| [`tests/rules/`](../tests/rules) | Annotated test files for custom rules (`// ruleid:` / `// ok:`), run by the e2e test |
| [`.scanner/registry-rules.txt`](../.scanner/registry-rules.txt) | Selected rules from opengrep-rules (pinned commit) |
| [`.scanner/gitleaks.toml`](../.scanner/gitleaks.toml) | Gitleaks defaults + extra secret rules |
| [`.github/workflows/scan.yml`](../.github/workflows/scan.yml) | Reusable workflow for repositories without a package build (`@v1`) |
| [`.github/workflows/package-scan.yml`](../.github/workflows/package-scan.yml) | Reusable workflow for Debian packages: build on the builder, scan, comment (`@main`) |
| [`.github/workflows/accept.yml`](../.github/workflows/accept.yml) | Reusable workflow answering `/gandalf accept` comments |
| [`cli/gandalf`](../cli/gandalf), [`cli/github_pr.py`](../cli/github_pr.py) | Package scans (build, prepare, scan, publish); pull request comment and `/gandalf accept` (also in the image) |
| [`buildenv/`](../buildenv) | Build environment of a package: records the compile database, collects headers and generated files |
| [`runner/`](../runner) | A computer as self-hosted builder (Docker Compose) |
| [`benchmark/`](../benchmark) | Comparison with CodeQL on known vulnerabilities ([CODEQL-COMPARISON.md](CODEQL-COMPARISON.md)) |
| [`.github/workflows/build-scanner.yml`](../.github/workflows/build-scanner.yml) | Test → build → e2e → Trivy → publish → release |
| [`.github/workflows/benchmark.yml`](../.github/workflows/benchmark.yml) | Full report-only scans for false-positive measurement |
| [`scripts/bump-tool.py`](../scripts/bump-tool.py) | Check and bump tool versions with checksums |
| [`scripts/scan-local.sh`](../scripts/scan-local.sh), [`scripts/triage.py`](../scripts/triage.py) | Local report-only scan of any repository and TP/FP triage sheet |
| [`tests/`](../tests) | Unit tests of the scripts; [`tests/e2e/run.sh`](../tests/e2e/run.sh) end-to-end test of the image |
| [`templates/`](../templates) | Files repositories copy when onboarding |

## How a scan works

```mermaid
flowchart LR
  A[git diff base...HEAD] --> B{changed files}
  B -->|.c .cpp .h| C[clang-tidy + Cppcheck]
  B -->|.py| D[Ruff + Bandit]
  B -->|.sh| E[ShellCheck]
  R[whole repository] --> F[Opengrep taint]
  R --> G[jscpd duplication]
  R --> H[Vulture dead code]
  K[PR commits] --> I[Gitleaks]
  C & D & E & F & G & H & I --> N[normalize: paths, levels, dedupe]
  N --> Q[filter: findings on changed lines]
  Q --> S[gate + summary.md]
  S --> T[Gandalf comment, line comments, SARIF artifacts]
```

Severity policy: each finding ends up as `error` (blocks), `warning` or `note`. The defaults of the
`*_BLOCKING_RULES`, `*_WARNING_RULES`, `*_ADVISORY_RULES` and `CLANG_TIDY_WERROR` settings at the top of
`entrypoint.sh` feed the `LEVEL_ARGS` list near the end of the file (first matching rule wins per report);
`GATE_LEVELS` (default `error`) decides which levels fail the gate in `to_sarif.py gate`.

## Updating tools

```bash
GITHUB_TOKEN=$(gh auth token) scripts/bump-tool.py --check   # pinned vs. latest
scripts/bump-tool.py opengrep                                # latest release, checksum recomputed
scripts/bump-tool.py node 22.24.0                            # explicit version
```

Then open a pull request. CI builds the image, runs the end-to-end test and Trivy. For analyzers
(clang-tidy, Cppcheck, Ruff, Bandit, Opengrep, ShellCheck, Gitleaks) also run the
[benchmark](../.github/workflows/benchmark.yml) on the reference set and one internal repository, and compare the
number of blocking findings with the previous release before releasing: new versions add checks.

Special cases:

- **Base image**: Dependabot proposes digest updates of `ubuntu:24.04` weekly; merge them after CI is green.
  Moving to a new Ubuntu release also changes LLVM (`LLVM_VERSION`, `libstdc++-*-dev`) and must be treated as a
  minor release with a benchmark run.
- **Gitleaks** is rebuilt from source. After bumping it, check whether `GITLEAKS_MODULE_UPGRADES` is still needed
  (remove modules the release already contains; Trivy in CI shows what is left).
- **Actions** are pinned by commit SHA; Dependabot updates them weekly.
- **Trivy blocks publishing** on fixable CRITICAL vulnerabilities. Usual fix: bump the affected tool; if upstream has
  no fix yet, rebuild it (as for Gitleaks) or wait.

## Changing rules and policy

- **Custom rules**: edit `.scanner/rules/*.yaml` (Opengrep/Semgrep syntax). For a rule file `<name>.yaml`, put
  annotated examples in `tests/rules/<name>.<ext>`: `// ruleid: <id>` above lines that must match and `// ok: <id>`
  above lines that must not. The e2e test runs `opengrep test` on them inside the image. It also checks the
  final SARIF for both source and test paths, including rule IDs, line numbers and severity. Update
  `tests/e2e/check_rule_results.py` for intentional changes to the expected default levels. Run the benchmark (or
  `scripts/scan-local.sh` on a few real projects) to check for new false positives.
- **Closing a gap found by another tool**: reproduce it in `tests/rules/`, write the rule, check that it fires on the
  original code and stays silent on large projects (v1.4.0: `readlink`/`getpwnam_r` rules, found by comparing with
  SonarQube, checked on util-linux, shadow and systemd).
- **Community rules**: add paths to `registry-rules.txt`; update the pinned commit with `scripts/bump-tool.py opengrep-rules`.
- **Blocking vs. advisory**: change the severity defaults in `entrypoint.sh` (see USAGE.md, "What blocks a pull
  request"). Repositories can override them in `.scanner.env`.
- Every behavior change: unit test in `tests/test_to_sarif.py` or a check in `tests/e2e/run.sh`, and a note in the
  release.

## Releasing

```bash
git tag v1.3.0 && git push origin v1.3.0
```

CI then builds, tests and publishes `ghcr.io/<owner>/demo-gandalf:1.3.0`, `:1.3`, `:1`, moves the `v1`
tag of this repository to the release and creates a GitHub Release with the image digest.

Repositories use `scan.yml@v1` with the `:1` image and pick the release up on their next run. To freeze a
repository, pin both: `scan.yml@v1.3.0` and `image: ghcr.io/<owner>/demo-gandalf:1.3.0` (or a digest).

Versioning: patch = fixes and tool patch updates; minor = new checks, new tool versions, policy changes (may add
findings); major = breaking changes to workflow inputs, settings or outputs (new `v2` tag, repositories opt in).

Rollback: re-tag the previous release commit as a new patch version (`git tag v1.3.1 <old-commit>`), or let
repositories pin the previous image temporarily.

Access for consuming repositories: the GHCR package (*Packages → demo-gandalf → Package settings*) is **Internal** or
**Private** with *Manage Actions access* granting the consuming repositories, or Public. While this repository is
private, *Settings → Actions → General → Access* must allow repositories of the organization to use `scan.yml`.

## Build pipeline

`build-scanner.yml` on every pull request and on `main`:

1. Unit tests (`python3 -m unittest discover -s tests`) and ShellCheck of the scripts.
2. Image build (amd64, GitHub Actions cache).
3. End-to-end test: throw-away repository with legacy debt and a pull request; checks detections per tool,
   new-code filter, `.scanner.env` handling, privilege drop and the project-`compile_commands.json` mode.
4. Trivy: table in the job summary, SARIF in the Security tab, fixable CRITICAL blocks publishing.
5. On `main`/tags: push with SBOM and provenance attestations; on tags: release job.

Local checks before a pull request:

```bash
python3 -m unittest discover -s tests -v
shellcheck .scanner/entrypoint.sh tests/e2e/run.sh
docker build -f .scanner/Dockerfile -t scanner:dev . && tests/e2e/run.sh scanner:dev
```
