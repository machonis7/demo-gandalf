# Static Code Analysis for C/C++, Python and Bash — Tool Evaluation & Recommendation

*Status: POC complete, demo of the pull request flow · Evaluated release: `v1.2.2`, updated 21 December 2026*

## 1. Recommendation (TL;DR)

Adopt a **unified, zero-license-cost scanner** built from best-of-breed open-source CLI tools, packaged as one
pinned container image and a reusable GitHub Actions workflow (also runnable in Jenkins):

| Layer | Tool |
|---|---|
| C/C++ memory safety, UB, CERT | **clang-tidy / Clang Static Analyzer** + **Cppcheck** (MISRA C:2012 addon, advisory) |
| Python bugs, PEP 8, complexity | **Ruff** · security patterns: **Bandit** · dead code: **Vulture** |
| Bash | **ShellCheck** |
| Taint / data-flow (all languages) | **Opengrep** (LGPL fork of Semgrep CE with free cross-file taint) + custom rules |
| Secrets | **Gitleaks** (+ custom rules for URL credentials and password literals) |
| Duplication | **jscpd** |
| PR results | Own Gandalf comment with `/gandalf accept`, comments on changed lines (REST API, default `GITHUB_TOKEN`, private repos); **reviewdog** optional |

Do **not** use: SonarQube Community Build (no C/C++ analyzer, no PR/branch analysis), CodeQL / GitHub Code Scanning
on private repos (requires a paid GitHub Code Security license — verified), Semgrep CE as-is (registry rules license
restrictions, no cross-file taint), Pysa (archived).

Known gaps that need either acceptance or a paid tool: full MISRA C:2012 / MISRA C++ / CERT compliance reporting
(Cppcheck Premium or similar), Python type-level runtime errors (add mypy/pyright in v1.3), a central dashboard
(optional DefectDojo, free, ingests SARIF).

## 2. Candidate comparison

| Tool | License (commercial / private repos) | Languages | Scan types (from the task) | CI / SARIF | Maintenance (Dec 2026) | Verdict |
|---|---|---|---|---|---|---|
| **Semgrep CE** | Engine LGPL-2.1 ✅; registry rules under *Semgrep Rules License v1.0* (internal use only, no resale) ⚠️ | C, C++, Python, Bash (+30) | Taint (intra-file only in CE; cross-file is paid Pro), security patterns | CLI, GH Actions, Jenkins; native SARIF | v1.188.0 (2026-12-02), 18k★, very active | Replaced by Opengrep |
| **Opengrep** | LGPL-2.1 ✅; community rules fork LGPL-2.1 + Commons Clause (internal use OK, no resale) | C, C++, Python, Bash (+30) | **Cross-file taint** (Python, C++), cross-function taint (C), security patterns | CLI; native SARIF with data-flow traces | v2.1.0 (2026-11-25), 3.5k★, consortium-backed (Aikido, Endor Labs, Orca…) | ✅ **Selected** (taint) |
| **Cppcheck** (OSS) | GPL-3.0 ✅ (tool license does not affect analyzed code) | C, C++ | Memory safety, UB (uninit, overflow, div/0, shifts, OOB), leaks, style, **MISRA C:2012 addon (~130 checks)** | CLI; native SARIF (≥2.16) | 2.22.0 (2026-09-19), 6.8k★, active | ✅ Selected |
| **clang-tidy / Clang SA** | Apache-2.0 w/ LLVM exception ✅ | C, C++ | Path-sensitive memory/UB analysis, `cert-*`, `bugprone-*`, cognitive complexity, dead code | CLI; text → SARIF via our converter | LLVM 18 (Ubuntu 24.04), LLVM ships every ~6 months | ✅ Selected |
| **Bandit** | Apache-2.0 ✅ | Python | Security patterns (no taint) | CLI; native SARIF | 1.9.4 (2026-02), 8.4k★, active | ✅ Selected |
| **Ruff** | MIT ✅ | Python | PEP 8, pyflakes bugs, Bugbear, complexity, naming | CLI; native SARIF | 0.17.6 (2026-11), 52k★, very active | ✅ Selected (added) |
| **Vulture** | MIT ✅ | Python | Dead code | CLI; text → SARIF via our converter | 2.16 (2026-03), 5k★ | ✅ Selected, advisory |
| **ShellCheck** | GPL-3.0 ✅ | Bash/sh | Quoting, word splitting, unsafe expansions, correctness | CLI; JSON → SARIF via our converter | v0.12.0 (2026-12-03), 40k★ | ✅ Selected |
| **Gitleaks** | MIT ✅ | any | Hardcoded secrets (commit range or working tree) | CLI; native SARIF | v8.30.1 (2026-03), 31.6k★ | ✅ Selected (added) |
| **jscpd** | MIT ✅ | any (C, C++, Python, Bash) | Duplicated code | CLI; native SARIF | v5.4.3 (2026-11), 6.7k★ (we pin 4.3.0) | ✅ Selected, advisory (added) |
| **SonarQube Community Build + sonar-cxx** | LGPL-3.0 ✅ | Python, Bash (via plugins); C/C++ **only via sonar-cxx** (imports clang-tidy/Cppcheck reports) | Dashboard, smells, duplication | Needs a server + DB; **no PR/branch analysis in Community** → no PR gate | sonar-cxx 2.3.1 (2026-10), 1.1k★ | ❌ Not selected (ops cost, no PR gate, no native C/C++) |
| CodeQL / GitHub Code Scanning | Free only for public repos; private repos need GitHub Code Security (per committer) | C/C++, Python | Best-in-class taint | Native | Active | ❌ License — **verified**: SARIF upload fails on a private repo (`Code scanning is not enabled`). Measured on 133 known vulnerabilities: 1 found, Gandalf 5 ([comparison](CODEQL-COMPARISON.md)) |
| Pysa (pyre-check) | MIT | Python | Interprocedural taint | CLI | **Archived** | ❌ |

## 3. Coverage of the required scan types

✅ covered · ⚠️ partial · ❌ not covered · Blocking = fails the PR gate; Advisory = annotated only.

| Requirement | C / C++ | Python | Bash |
|---|---|---|---|
| Memory safety (overflow, UAF, null deref, memory/resource leaks) | ✅ clang-analyzer + Cppcheck (+ Opengrep UAF/double-free, `readlink` off-by-one CERT POS30-C) — Blocking | n/a | n/a |
| Undefined behavior / runtime errors (uninit, integer overflow, div/0) | ✅ clang-analyzer + Cppcheck (+ Opengrep: uninitialized `getpwnam_r`/`getgrnam_r` results, wrong error checks) — Blocking | ⚠️ undefined names, Bugbear bug patterns (Ruff) — Blocking; no type checking (add mypy/pyright) | ✅ ShellCheck (unset vars, failing `cd`) — Blocking |
| Taint / data-flow (untrusted input → dangerous call) | ✅ C++ cross-file, ⚠️ C cross-function within a file (Opengrep, custom rules) — Blocking | ✅ cross-file (Opengrep: 4 custom + 58 community taint rules) — Blocking | ⚠️ `curl \| bash`, `eval` of downloaded code (Opengrep) |
| Coding standards | ⚠️ CERT C/C++ subset (clang-tidy `cert-*`), ⚠️ MISRA C:2012 subset via Cppcheck addon (advisory; MISRA C++ not available for free) | ✅ PEP 8 (Ruff `E/W/N`) — Advisory | ✅ ShellCheck style — Advisory |
| Code quality (dead code, duplication, smells, complexity) | ✅ jscpd, cognitive complexity, `misc-unused-*`, dead stores, Cppcheck style — Advisory | ✅ jscpd, Vulture, Ruff `C901/SIM/B` — Advisory | ✅ jscpd; ❌ complexity |
| Hardcoded secrets | ✅ Gitleaks — Blocking | ✅ | ✅ |
| Shell script correctness (quoting, word splitting, unsafe expansions) | — | — | ✅ ShellCheck (SC2115, SC2045, SC2164… Blocking; SC2086 Advisory) |

## 4. How the gate behaves (SonarQube "clean as you code" equivalent)

* Only files changed in the PR are analyzed by per-file tools; Opengrep, jscpd and Vulture run repository-wide
  (needed for cross-file taint, clones of existing code and usage analysis).
* **Only findings that touch lines changed by the PR are reported** — including taint flows whose sink is in old code
  and clones of existing code. Legacy debt never blocks an unrelated PR (checked by the end-to-end test).
* Three levels (v1.3.0): **error** blocks the PR (red annotation) — memory/UB bugs, injection/taint, secrets
  (always error), destructive shell bugs; **warning** is annotated but does not block — medium-risk patterns
  (weak hash, path traversal, unused variable, unquoted expansion); **note** is informational — style, PEP 8,
  complexity, duplication, dead code, MISRA, and anything in test/fuzz/example code (except secrets).
* Results: one Gandalf comment per pull request (problems, ids for `/gandalf accept`), comments on changed lines,
  Markdown job summary, `report.html`, SARIF 2.1.0 artifacts; reviewdog annotations optional; optional upload to GitHub
  Code Scanning for public repos or when a license exists. Jenkins: Warnings NG plugin reads the same SARIF files.

## 5. False-positive measurement

No internal repository was available to the POC, so five representative, mature open-source projects were scanned in
full (`SCAN_SCOPE=full`, workflow [`benchmark.yml`](../.github/workflows/benchmark.yml)) and every finding that
would fail the gate was triaged manually. **Repeat this on one internal repository before rollout.**

| Project (commit) | Language | Full-scan time | All findings | Blocking before tuning (v1.0.0) | Blocking after tuning (v1.0.6) | TP / FP after tuning |
|---|---|---:|---:|---:|---:|---|
| DaveGamble/cJSON (`6d9f244`) | C | 330 s (incl. MISRA) | 387 | 132 | 5 | 1 / 4 (4 = Gitleaks test data) |
| leethomason/tinyxml2 (`8224e42`) | C++ | 54 s | 220 | 12 | 8 | 3 / 5 |
| psf/requests (`76dfda3`) | Python | 23 s | 110 | 14 | 4 | 0 / 4 (test certificates) |
| httpie/cli (`5b604c3`) | Python, Bash | 23 s | 711 | 45 | 8 | 5 / 3 (test certificates) |
| nvm-sh/nvm (`2cc556f`) | Bash | 89 s | 1 881 | n/a (hang, fixed in v1.0.2) | 5 | 2 / 3 |

Per tool, blocking findings after tuning (all five projects):

| Tool | Blocking | True positive | False positive | Main FP cause |
|---|---:|---:|---:|---|
| clang-tidy | 1 | 0 | 1 | `bugprone-sizeof-expression` in a template container |
| Cppcheck | 8 | 4 | 4 | `uninitMemberVar` on an intentionally uninitialized pool buffer |
| Bandit | 1 | 1 | 0 | — (`verify=False`) |
| Ruff | 2 | 2 | 0 | — |
| ShellCheck | 5 | 4 | 1 | SC2148 on a sourced library without a shebang |
| Opengrep | 0 | 0 | 0 | 2 path-traversal FPs found in v1.0.0 → sources narrowed |
| **Total without Gitleaks** | **17** | **11** | **6 (35 %)** | |
| Gitleaks | 13 | 0 | 13 | test fixtures (TLS keys, JWT, Postman token) |

Interpretation:

* Tuning reduced blocking findings on the four repositories measured with v1.0.0 from 203 to 25 (14 without
  Gitleaks) without losing any detection covered by the tests. The remaining FP share (~35 % of a small number) reflects
  mature code with few real defects; the absolute noise is what matters for developers (≈3 blocking findings per
  repository on a full scan).
* In PR mode the effective noise is far lower: only changed lines are evaluated and Gitleaks only scans the PR's
  commits, so existing fixtures are never reported. New fixtures are accepted via `.gitleaksignore`.
* Advisory tools are noisy by nature: Vulture ≈ 75–85 % FP on libraries (public API, Sphinx config, pytest fixtures;
  use `vulture_whitelist.py`); jscpd clones are real but often acceptable. They never block.
* Taint rules were checked on vulnerable and safe variants: no findings on the safe ones
  (constant commands, parameterized SQL, `int()`/`shlex.quote()` sanitizers, outgoing HTTP request objects).

### Known vulnerabilities, compared with CodeQL (December 2026)

Four Debian packages (jq, expat, tiff, ImageMagick), each scanned with and without its security patches, with the real
build. Of 133 vulnerabilities that change source code Gandalf noticed 5 (one of them blocking), CodeQL 1 (a taint flow
Gandalf missed). Neither tool replaces fuzzing and review; Gandalf is not weaker than CodeQL on C/C++ and needs no
licence. Method, findings and scripts: [CODEQL-COMPARISON.md](CODEQL-COMPARISON.md).

### First internal C++ repository (December 2026)

Full scan next to a real build: ~240 C++ translation units, real compile database, build-environment headers and
generated thrift code. Lessons, all fixed in the scanner:

| Problem found | Fix |
|---|---|
| clang-tidy aborted on every file (`LLVM ERROR: Cannot chdir`, exit 134): the out-of-tree build directory is not in the mounted sources | A missing compile-database directory falls back to its generated-sources mirror or nearest existing parent |
| Optional sources not built in this configuration were analyzed with guessed flags | Only translation units of the compile database are analyzed; the rest are listed as not analyzed |
| Generated headers (`gen-cpp/…`) not found | Generated sources laid over the workspace (clang VFS overlay) |
| Build-environment headers analyzed as user code (`-I`) | Passed as `-isystem` |
| Cppcheck member-initialization checks: hundreds of false positives | `uninitMemberVar*`, `selfInitialization`, `duplInheritedMember` reported as note |
| clang-tidy `unchecked-optional-access` (custom optional wrappers) and `signed-char-misuse` (thrift `byte` fields): almost all not actionable | Reported as warning (`CLANG_TIDY_WARNING_RULES`) |
| Files a tool could not parse or compile were silent | Listed as not analyzed with readable logs; summary starts with a warning |

After tuning, about three quarters of the remaining blocking findings were real defects (use-after-move,
uninitialized fields, aliasing casts, committed private keys); the rest were isolated false positives.

Second full scan with the current scanner (21 December), same build data: blocking findings in new code 52 → 14
(4 committed private keys, 5 real code defects, 5 isolated false positives), C++ files clang-tidy could not compile
36 → 26 (11 %, compile errors in the code and its library headers, not in the scanner). Most of the time went to 40
files on which Cppcheck reached its 600 s limit.

## 6. Operations

* Image: 339 MB compressed (403 MB before hardening), base pinned by digest, every tool version pinned and every
  download checksum-verified, semver tags (`1.2.2`, `1.2`, `1`); reusable workflow `@v1`.
* Supply chain: analysis runs as the workspace owner (never root), Trivy scan in every build (0 fixable HIGH/CRITICAL at release; publishing blocked on
  fixable CRITICAL), SBOM + provenance attestations, end-to-end test before publishing, actions pinned by SHA,
  Dependabot. Gitleaks is rebuilt from source because the upstream binary embeds vulnerable Go modules.
* PR runtime on small repositories: ≈45 s per job (scanner step 20–28 s, the rest is checkout, image pull, reviewdog and
  uploads). Full repository scans: 23–330 s (table above).
* Repository-level configuration is respected (`.clang-tidy`, Ruff config, `.gitleaks.toml`, `.opengrep/`, inline
  suppressions). For real C/C++ projects provide `compile_commands.json` from the project build
  (`COMPILE_COMMANDS_DIR`).
* Per-repository settings live in `.scanner.env`, read from the target branch so a pull request cannot weaken its
  own gate (SonarQube keeps quality gates on the server for the same reason); CODEOWNERS protects analyzer
  configuration. Onboarding, suppressions and configuration: [USAGE.md](USAGE.md); updates and releases:
  [MAINTENANCE.md](MAINTENANCE.md).
* Branch protection: rulesets must require the check `static-analysis / Gandalf`. Note that rulesets
  on private repositories require an organization plan (Team/Enterprise).

## 7. Next steps

1. Run pull requests of one or two internal repositories in shadow mode for two weeks (C/C++ with the real build,
   Python), then decide which rules block (`GATE_MODE=enforce`).
2. Decide on MISRA/CERT: advisory subset (free) vs. certified compliance reporting (paid, e.g. Cppcheck Premium).
3. v1.3 candidates: mypy/pyright for Python type errors; DefectDojo for trend dashboards; Jenkins shared-library step.
