# Comparison with CodeQL on known vulnerabilities

Question: does Gandalf notice real security defects, and how does it compare with CodeQL, GitHub's analyzer for
C/C++ (free for open source only)? Measured in December 2026 on four Debian packages whose security
patches are public. Scripts and raw results: [`benchmark/`](../benchmark/).

## Method

* **Packages** (Debian 12 security updates): jq `1.6-2.1+deb12u3`, expat `2.5.0-1+deb12u5`, tiff `4.5.0-6+deb12u5`,
  ImageMagick `8:6.9.11.60+dfsg-1.6+deb12u16`.
* **Two versions of each**: *fixed* as published, *vuln* with the security patches of `debian/patches` reversed
  ([`prepare.sh`](../benchmark/prepare.sh)).
* **Both tools see the real build.** Gandalf records it like in a pull request (`gandalf run`: build environment,
  compile database, headers), CodeQL traces the same `debian/rules build-arch`
  ([`codeql.sh`](../benchmark/codeql.sh)). In every version clang-tidy analyzed all built C/C++ files.
* **CodeQL 2.27.7**, suites `cpp-security-and-quality` and `cpp-security-experimental`, the largest standard set. On
  ImageMagick three experimental queries did not finish in 70 minutes and were left out
  ([`codeql-im.qls`](../benchmark/codeql-im.qls)); `cpp/double-free` ran.
* **A detection** ([`compare.py`](../benchmark/compare.py)) is a finding that is in *vuln*, gone in *fixed*, and at most
  10 lines from code the patch changes. 133 vulnerabilities (CVE or GHSA) change source code: jq 15, expat 29, tiff 16,
  ImageMagick 73.
* Every error and warning detection was checked by hand: does the finding describe the defect the patch fixes?
  Notes were not checked: no one acts on them.

## Result

| Package | Vulnerabilities | Gandalf | CodeQL |
|---|---:|---:|---:|
| jq | 15 | 2 | 0 |
| expat | 29 | 0 | 0 |
| tiff | 16 | 2 | 0 |
| ImageMagick | 73 | 1 | 1 |
| **Total** | **133** | **5** | **1** |

Real detections (error or warning, the finding is about the patched defect):

| Vulnerability | Tool | Finding |
|---|---|---|
| jq CVE-2026-41257 | Gandalf | `src/exec_stack.h:85` bugprone-narrowing-conversions, `size_t` to `int` |
| jq GHSA-ggc9-rpv2 | Gandalf | `src/jv_unicode.c:18` clang-analyzer ArrayBoundV2, access after the end of the region |
| tiff CVE-2025-9900 | Gandalf | `libtiff/tif_getimage.c:621` implicit widening of a multiplication used as a pointer offset |
| tiff CVE-2026-4775 | Gandalf | `libtiff/tif_getimage.c` (4 places) narrowing `uint32_t` to `int32_t` |
| ImageMagick CVE-2026-130656 | Gandalf | `coders/png.c:2877` core.uninitialized.ArraySubscript, **error: blocks** |
| ImageMagick CVE-2026-86424 | CodeQL | `magick/delegate.c:1944` path-injection |

Matches by chance, counted for neither tool: Gandalf 3 (tiff CVE-2026-52490, ImageMagick CVE-2026-109264,
CVE-2026-93586: narrowing conversions next to an unrelated fix), CodeQL 3 (poorly documented function twice, a null
check of an allocation next to an unrelated fix).

Findings in the vulnerable versions, without secrets, duplication and dead code:

| | error | warning | note |
|---|---:|---:|---:|
| Gandalf | 104 | 1 436 | 12 829 |
| CodeQL | 189 | 648 | 4 396 |

After grouping and the blocking policy Gandalf would block 103 problems in new code (jq 20, expat 1, tiff 25,
ImageMagick 57).

## What it means

* **Neither tool finds most known vulnerabilities.** 5 and 1 of 133. Most of these defects are logic errors (a missing
  length check, a wrong limit) that no general rule describes; static analysis is one layer, not a replacement for
  fuzzing, review and sanitizers.
* **Gandalf is not weaker than CodeQL on C/C++**, and finds different things: integer conversions and path-sensitive
  memory errors (clang analyzer) against taint flows (CodeQL). The one CodeQL detection is a taint flow from `read` to a
  file name, which Gandalf's Opengrep rules did not catch.
* **Only one of the real detections blocks.** Narrowing conversions are warnings: there are hundreds of them in old C
  code. They are shown in a pull request and are cheap to check where the change touches sizes.
* **CodeQL needs a licence for private repositories** (GitHub Code Security), which is the reason for Gandalf; see
  [EVALUATION.md](EVALUATION.md).

## Limits

* Four packages, mostly old C parsers; C++ and Python code is not in the measurement.
* The patch-based match misses a finding that stays after the fix (the "near only" lines in the results) and may count a
  finding that the fix removes by chance; hence the manual check.
* Some patches of jq and ImageMagick could not be reversed (`failed.txt` of `prepare.sh`); their vulnerabilities are
  left out.

## Repeating it

```sh
cd benchmark
apt-get source jq=1.6-2.1+deb12u3          # in a Debian 12 container, likewise the other packages
./prepare.sh jq ../jq-1.6                  # jq/fixed and jq/vuln
./scan.sh jq/vuln && ./scan.sh jq/fixed    # Gandalf, workspaces in ws/
./codeql.sh jq/vuln && ./codeql.sh jq/fixed   # CodeQL, results in ws-codeql/ (open source code only)
python3 compare.py jq                      # Gandalf
BENCH_WS=ws-codeql python3 compare.py jq   # CodeQL
```

[`codeql-all.sh`](../benchmark/codeql-all.sh) runs everything for the four packages. CodeQL needs about 7 GB of memory per
ImageMagick version.
