# Gandalf

*You shall not pass.* Zero-license-cost static analysis gate for **C, C++, Python and Bash**: a replacement for
SonarQube / GitHub Advanced Security in pull requests. One container image with pinned open-source analyzers, a reusable
GitHub Actions workflow, SARIF 2.1.0 output; runs the same way in Jenkins or locally.

- Judges only the code a pull request changes ("clean as you code"): legacy debt never blocks unrelated work.
- Three levels: **error** blocks the merge (memory-safety and UB defects, taint, vulnerabilities, secrets, crashing
  bugs, dangerous shell commands); **warning** (likely issues) and **note** (style, complexity, duplication, dead
  code) are shown as annotations but never block.
- One Gandalf comment per pull request, comments on changed lines, a job summary, `report.html` and SARIF; works on
  private repositories without GitHub Code Security.
- A false positive is accepted in the pull request: `/gandalf accept <id> -- <reason>` commits the entry to
  `.gandalf.yml`, so the reason is reviewed with the change.
- Debian packages are built in their build environment first, so C/C++ is analyzed with the real compiler flags.

| Document | For |
|---|---|
| [docs/USAGE.md](docs/USAGE.md) | Developers and repository owners: onboarding, reading results, suppressing findings, configuration |
| [docs/MAINTENANCE.md](docs/MAINTENANCE.md) | Scanner owners: updating tools and rules, releasing, build pipeline |
| [docs/EVALUATION.md](docs/EVALUATION.md) | Decision record: tool comparison, coverage, false-positive benchmark |
| [docs/CODEQL-COMPARISON.md](docs/CODEQL-COMPARISON.md) | Gandalf and CodeQL on 133 known vulnerabilities of four Debian packages |
| [docs/PORTING.md](docs/PORTING.md) | Moving the demo into production: contracts, build tool integration, rollout, verification |

## Quick start

1. Copy [`templates/static-analysis.yml`](templates/static-analysis.yml) to `.github/workflows/` of the repository:

   ```yaml
   jobs:
     static-analysis:
       uses: machonis7/demo-gandalf/.github/workflows/scan.yml@v1
   ```

2. Require the check `static-analysis / Gandalf` in a branch ruleset.
3. To accept false positives with a comment: [`templates/gandalf-accept.yml`](templates/gandalf-accept.yml) with
   `scan-workflow: static-analysis.yml`.
4. Optional: [`.scanner.env`](templates/scanner.env) for repository settings, [`CODEOWNERS`](templates/CODEOWNERS)
   lines to protect them and `.gandalf.yml`.

Debian packages: [`templates/gandalf-package.yml`](templates/gandalf-package.yml) and a self-hosted builder, see
[USAGE.md](docs/USAGE.md#debian-packages-cligandalf).

Outside GitHub Actions:

```bash
docker run --rm -v "$PWD:/workspace" -w /workspace -e GITHUB_WORKSPACE=/workspace \
  -e BASE_REF=main ghcr.io/machonis7/demo-gandalf:1
```

## What is scanned

| Concern | C / C++ | Python | Bash |
|---|---|---|---|
| Memory safety (overflow, UAF, null deref, leaks) | clang-tidy `clang-analyzer-*`, Cppcheck, Opengrep UAF/double-free and `readlink` off-by-one | – | – |
| Undefined behavior / runtime errors (uninit, overflow, div-by-zero) | clang-analyzer, Cppcheck, Opengrep `getpwnam_r` misuse | Ruff `F`/`B` | ShellCheck |
| Taint / data-flow (untrusted input → dangerous call) | Opengrep custom taint rules (cross-function; cross-file for C++) | Opengrep taint rules (cross-file) | Opengrep `curl-eval`, `curl-pipe-bash` |
| Security patterns | clang-tidy `cert-*`, `bugprone-*` | Bandit (`-ll -ii`) | ShellCheck |
| Coding standards | CERT C/C++ (clang-tidy `cert-*`), MISRA C:2012 via Cppcheck addon (opt-in) | PEP 8 (Ruff `E`/`W`/`N`) | ShellCheck |
| Code quality (complexity, smells, dead code) | `readability-function-cognitive-complexity`, `misc-unused-*`, Cppcheck style | Ruff `C90`/`SIM`/`UP`, Vulture | ShellCheck |
| Duplication | jscpd | jscpd | jscpd |
| Hardcoded secrets | Gitleaks (+ URL credentials, password literals) | Gitleaks | Gitleaks |

All versions are pinned in [`.scanner/Dockerfile`](.scanner/Dockerfile); `scripts/bump-tool.py --check` shows
available updates.

## Image security

Base image pinned by digest, every download checksum-verified, analysis never runs as root, Gitleaks rebuilt with
patched dependencies. Each build runs unit tests, an end-to-end test of the image and a Trivy scan (fixable
CRITICAL vulnerabilities block publishing) and publishes SBOM and provenance attestations. Actions are pinned by
SHA; Dependabot keeps actions and the base image current. Details: [MAINTENANCE.md](docs/MAINTENANCE.md#build-pipeline).
